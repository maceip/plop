"""Explicit, pinned-key SSH carrier; no shell, agent, key search, or fallback.

``SSHGateway(..., clients={installation_id: {"public_key": key_or_path,
"generation": n, "credential": secret}}, handler=handler)`` accepts only that
installation's public key. ``handler(message, binding, session)`` receives a
verified HELLO/RESUME, then at most one verified application frame. It returns
HELLO_ACK for the former. ``on_session(session)`` runs once per accepted HELLO,
after the handler accepts it. Sessions contain a *per-channel* binding, not a
reusable transport-wide authentication alias.

``OutpostSSHClient(profile).connect(installation_id, generation, credential)``
returns a client whose ``request(message)`` opens a fresh direct-tcpip channel,
performs HELLO, signs the request, and closes the channel. The sole permitted
direct destination is ("127.0.0.1", gateway.port), a logical handler endpoint;
it is never connected to or used as a general TCP proxy. ``open_channel()`` is
the explicit raw boundary for a gateway's alternative ``on_connection(stream)``
callback. ``open_request()`` returns a handshaken stream for caller-side signing.

Alternatively, ``connect(..., serve=callback)`` (or ``client.serve(callback)``)
requests real SSH remote forwarding on controller loopback. Each connection
invokes ``callback(stream)`` on a bounded worker, not Paramiko's packet thread.
``gateway.open_forward(installation_id)`` opens a forwarded SSH stream directly;
``gateway.forward_address(installation_id)`` exposes the real loopback listener.
This mode never falls back to direct requests. ``accept_forwarded_frame`` is a
one-frame adapter, NOT an application authentication layer: its callback sees
only the parsed message and must validate/sign using the enclosing stream's
``session``. Durable operation deduplication also belongs to the application.

A stream is socket-like (recv/sendall/close), with ``channel``, ``binding`` and
``session`` attributes. The binding covers SSH's authenticated key-exchange
session ID, both pinned public keys, the exact installation ID and both SSH
channel IDs. RSA >= 2048 bits with RSA-SHA2 is required. Certificates/CA aliases
are deliberately unsupported, rather than stripping certificate identity.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import math
import re
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

import paramiko

from runtime_channel import (
    AuthenticationError, C2Error, DECLARED_FRAME_BYTES, DECLARED_STREAMS,
    FrameError, PROTOCOL, channel_binding, encode_frame, error_message, hello,
    read_frame, signed_message, validate_hello, validate_signed,
)

_LOG = logging.getLogger(__name__)
_ID = re.compile(r"inst_[a-z0-9]{8,40}\Z")
_LOOPBACK = "127.0.0.1"


def _limit(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise C2Error(f"{label} must be an integer in [{low}, {high}]")
    return value


def _timeout(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 < value <= 300:
        raise C2Error("SSH timeout must be finite and in (0, 300] seconds")
    return float(value)


def _identity(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise AuthenticationError("an exact canonical installation ID is required")
    return value


def _rsa(value, *, private=False, password=None):
    """Load only an explicitly supplied RSA key; never consult SSH defaults."""
    try:
        if isinstance(value, paramiko.RSAKey):
            key = value
        elif private:
            key = paramiko.RSAKey.from_private_key_file(str(Path(value)), password=password)
        elif isinstance(value, bytes):
            key = paramiko.RSAKey(data=value)
            if key.asbytes() != value:
                raise ValueError("noncanonical RSA blob")
        else:
            # An SSH public key may be supplied as a literal OpenSSH line or
            # as a path to a file containing one.  Distinguish the two here
            # before any filesystem access so key text is never treated as a
            # path.
            if isinstance(value, str) and value.startswith("ssh-rsa "):
                text = value.strip().splitlines()
            else:
                text = Path(value).read_text(encoding="ascii").strip().splitlines()
            if len(text) != 1:
                raise ValueError("one explicit OpenSSH public key required")
            fields = text[0].split()
            if len(fields) < 2 or fields[0] != "ssh-rsa":
                raise ValueError("raw RSA public key required, not known_hosts or a certificate")
            blob = base64.b64decode(fields[1], validate=True)
            key = paramiko.RSAKey(data=blob)
            if key.asbytes() != blob:
                raise ValueError("noncanonical RSA blob")
        certificate = getattr(key, "public_blob", None)
        if certificate is not None and certificate.key_type != "ssh-rsa":
            raise ValueError("SSH certificates are not raw key pins")
        if key.get_bits() < 2048 or (private and not key.can_sign()):
            raise ValueError("a 2048-bit or larger RSA key of the required kind is needed")
        return key
    except (OSError, TypeError, ValueError, paramiko.SSHException) as exc:
        raise AuthenticationError("invalid explicitly configured RSA key") from exc


def generate_keypair():
    """Generate an RSA keypair in the exact formats used by the profiles."""
    key = paramiko.RSAKey.generate(2048)
    private_text = key.private_key_to_openssh() if hasattr(key, "private_key_to_openssh") else None
    if private_text is None:
        import io
        buffer = io.StringIO()
        key.write_private_key(buffer)
        private_text = buffer.getvalue()
    public_text = f"ssh-rsa {key.get_base64()} relay@outpost\n"
    return private_text, public_text


def ssh_host_key(host, port, timeout=10):
    """Fetch an SSH host key and return a raw OpenSSH public-key line."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        transport.close()
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if not isinstance(key, paramiko.RSAKey) or key.get_bits() < 2048:
        raise AuthenticationError("target did not present a raw RSA >= 2048 host key")
    return {"type": "ssh-rsa", "public_key": f"ssh-rsa {key.get_base64()} discovered",
            "fingerprint": _fingerprint(key.asbytes())}


def _fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _configure(transport, timeout):
    transport.banner_timeout = timeout
    transport.auth_timeout = timeout
    transport.handshake_timeout = timeout
    transport.channel_timeout = timeout
    # Raw RSA pins do not authorize certificates or legacy SHA-1 signatures.
    transport.get_security_options().key_types = ("rsa-sha2-512", "rsa-sha2-256")
    transport.disabled_algorithms = {"pubkeys": ["ssh-rsa"]}


@dataclass(frozen=True)
class _Authorization:
    installation_id: str
    public_blob: bytes
    generation: int
    credential: str
    relay_ids: dict

    @classmethod
    def load(cls, identity, record):
        _identity(identity)
        required = {"public_key", "generation", "credential"}
        if not isinstance(record, Mapping) or not required <= set(record) or set(record) - required - {"relay_ids"}:
            raise AuthenticationError("each SSH client needs public_key, generation and credential")
        generation = _limit(record["generation"], 1, 2**64 - 1, "generation")
        # Use the canonical protocol's credential checks before opening sockets.
        hello(identity, generation, record["credential"], "00" * 32)
        relay_ids = record.get("relay_ids", {})
        if not isinstance(relay_ids, Mapping):
            raise AuthenticationError("relay_ids must be an object")
        return cls(identity, _rsa(record["public_key"]).asbytes(), generation,
                   record["credential"], dict(relay_ids))


def _session(channel, authorization):
    transport = channel.get_transport()
    if not transport.is_authenticated() or transport.get_username() != authorization.installation_id:
        raise AuthenticationError("SSH installation identity is not authenticated")
    host_key = transport.get_server_key() if transport.server_mode else transport.get_remote_server_key()
    material = (transport.session_id, host_key.asbytes(), authorization.public_blob,
                authorization.installation_id.encode("ascii"))
    digest = hashlib.sha256(b"sapper-ssh-session-v1\0")
    for item in material:
        digest.update(struct.pack("!I", len(item)))
        digest.update(item)
    transport_binding = digest.digest()
    server_id, client_id = ((channel.get_id(), channel.remote_chanid) if transport.server_mode
                            else (channel.remote_chanid, channel.get_id()))
    binding = hashlib.sha256(b"sapper-ssh-channel-v1\0" + transport_binding
                             + struct.pack("!II", server_id, client_id)).hexdigest()
    return {
        "installation_id": authorization.installation_id,
        "generation": authorization.generation,
        "credential": authorization.credential,
        "binding": binding,
        "binding_bytes": channel_binding(binding, authorization.generation),
        "ssh_session_id": transport_binding.hex(),
        "ssh_channel_id": server_id,
        "ssh_username": transport.get_username(),
        "relay_ids": dict(authorization.relay_ids),
        "host_key_sha256": _fingerprint(host_key.asbytes()),
        "client_key_sha256": _fingerprint(authorization.public_blob),
    }


class _DeadlineIO:
    def __init__(self, stream, timeout):
        self.stream = stream
        self.deadline = time.monotonic() + _timeout(timeout)

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SSH exchange deadline exceeded")
        self.stream.settimeout(remaining)

    def recv(self, size):
        self._remaining()
        return self.stream.recv(size)

    def sendall(self, data):
        self._remaining()
        return self.stream.sendall(data)


class _FrameBudget:
    def __init__(self, stream, maximum):
        self.stream, self.remaining = stream, maximum + 4

    def recv(self, size):
        if size > self.remaining:
            raise FrameError("frame exceeds declared SSH byte bound")
        data = self.stream.recv(size)
        self.remaining -= len(data)
        return data


def _read(stream, maximum):
    return read_frame(_FrameBudget(stream, maximum))


def _send(stream, message, maximum):
    data = encode_frame({**message, "protocol": PROTOCOL})
    if len(data) > maximum + 4:
        raise FrameError("frame exceeds declared SSH byte bound")
    stream.sendall(data)


class SSHStream(_DeadlineIO):
    """One bounded SSH channel; request() sends one frame, without signing it."""

    def __init__(self, channel, authorization, timeout, maximum, on_close=None):
        super().__init__(channel, timeout)
        self.channel = channel
        self.session = _session(channel, authorization)
        self.binding = self.session["binding"]
        self.max_frame_bytes = maximum
        self._on_close = on_close
        self._lock = threading.Lock()
        self._closed = False
        self._requested = False
        self._timer = threading.Timer(timeout, self.close)
        self._timer.daemon = True
        self._timer.start()

    def settimeout(self, timeout):
        # An adapter may shorten, but never extend, the original deadline.
        self.deadline = min(self.deadline, time.monotonic() + _timeout(timeout))

    def request(self, message):
        with self._lock:
            if self._requested or self._closed:
                raise C2Error("SSH stream permits only one request")
            self._requested = True
        try:
            _send(self, message, self.max_frame_bytes)
            answer = _read(self, self.max_frame_bytes)
            if answer["type"] == "ERROR":
                raise C2Error(str(answer.get("error", "SSH exchange rejected"))[:1024])
            return answer
        finally:
            self.close()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._timer.cancel()
        try:
            self.channel.close()
        finally:
            if self._on_close is not None:
                self._on_close(self)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def accept_forwarded_frame(channel, on_message, *, timeout=10, maximum=DECLARED_FRAME_BYTES):
    """Parse exactly one bounded frame, call on_message(dict), reply, and close.

    This raw adapter does not authenticate or re-sign application messages.
    Capture ``channel.session`` in the callback to use validate_signed and
    signed_message. A callback exception is reported as a bounded ERROR and
    re-raised to its worker; trailing/pipelined frames are never dispatched.
    """
    maximum = _limit(maximum, 16, DECLARED_FRAME_BYTES, "frame bound")
    io = _DeadlineIO(channel, timeout)
    try:
        message = _read(io, maximum)
        response = on_message(message)
        _send(io, response, maximum)
        return response
    except Exception as exc:
        try:
            _send(io, error_message(exc), maximum)
        except (OSError, EOFError, C2Error):
            pass
        raise
    finally:
        channel.close()


class _Server(paramiko.ServerInterface):
    def __init__(self, peer):
        self.peer = peer

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        auth = self.peer.gateway._clients.get(username)
        certificate = getattr(key, "public_blob", None)
        if (auth is None or not isinstance(key, paramiko.RSAKey)
                or (certificate is not None and certificate.key_type != "ssh-rsa")
                or not hmac.compare_digest(auth.public_blob, key.asbytes())):
            return paramiko.AUTH_FAILED
        # Paramiko still verifies proof of possession after this key lookup.
        self.peer.authorization = auth
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        peer, gateway = self.peer, self.peer.gateway
        if (destination != (_LOOPBACK, gateway.port)
                or (gateway.handler is None and gateway.on_connection is None)
                or not peer.activate() or not gateway._stream_slots.acquire(blocking=False)):
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        with peer.lock:
            if peer.closed:
                gateway._stream_slots.release()
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
            peer.reserved.add(chanid)
        return paramiko.OPEN_SUCCEEDED

    def check_port_forward_request(self, address, port):
        peer = self.peer
        if address != _LOOPBACK or not 0 <= port <= 65535 or not peer.activate():
            return False
        with peer.lock:
            if peer.closed or peer.forward_listener is not None:
                return False
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                listener.bind((_LOOPBACK, port))
                listener.listen(peer.gateway.max_streams)
                listener.settimeout(0.1)
            except OSError:
                listener.close()
                return False
            peer.forward_listener = listener
            peer.forward_address = listener.getsockname()
            allocated_port = peer.forward_address[1]
        peer.gateway._spawn(peer.accept_forwards, listener)
        return allocated_port

    def cancel_port_forward_request(self, address, port):
        peer = self.peer
        with peer.lock:
            if peer.forward_address == (address, port) and peer.forward_listener is not None:
                peer.forward_listener.close()
                peer.forward_listener = None
                peer.forward_address = None


class _Peer:
    def __init__(self, gateway, sock):
        self.gateway, self.sock = gateway, sock
        self.transport = paramiko.Transport(sock)
        _configure(self.transport, gateway.timeout)
        self.transport.add_server_key(gateway._host_key)
        self.authorization = None
        self.lock = threading.RLock()
        self.reserved = set()
        self.forward_listener = None
        self.forward_address = None
        self.closed = False

    def activate(self):
        if (self.closed or self.authorization is None or not self.transport.is_active()
                or not self.transport.is_authenticated()
                or self.transport.get_username() != self.authorization.installation_id):
            return False
        with self.gateway._lock:
            if self.closed or self.gateway._stop.is_set():
                return False
            previous = self.gateway._peers.get(self.authorization.installation_id)
            if previous is not None and previous is not self and previous.transport.is_active():
                return False  # Never replace a live identity with a universal alias.
            self.gateway._peers[self.authorization.installation_id] = self
        return True

    def run(self):
        try:
            ready = threading.Event()
            self.transport.start_server(event=ready, server=_Server(self))
            deadline = time.monotonic() + self.gateway.timeout
            if not ready.wait(self.gateway.timeout):
                raise TimeoutError("SSH negotiation timed out")
            while self.transport.is_active() and not self.transport.is_authenticated():
                if time.monotonic() >= deadline or self.gateway._stop.wait(0.01):
                    return
            if not self.activate():
                return
            while self.transport.is_active() and not self.gateway._stop.is_set():
                channel = self.transport.accept(0.1)
                if channel is None:
                    continue
                with self.lock:
                    reserved = channel.get_id() in self.reserved
                    self.reserved.discard(channel.get_id())
                if reserved:
                    self.gateway._spawn(self.gateway._direct, self, channel)
                else:
                    channel.close()
        except (OSError, EOFError, paramiko.SSHException, C2Error):
            _LOG.debug("SSH peer ended", exc_info=True)
        finally:
            self.close()
            with self.gateway._lock:
                self.gateway._connections.discard(self)
            self.gateway._connection_slots.release()

    def open_forward(self):
        with self.lock:
            address = self.forward_address
        if address is None or not self.activate():
            raise C2Error("installation has no authenticated remote forward")
        return self.transport.open_channel("forwarded-tcpip", dest_addr=address,
                                           src_addr=(_LOOPBACK, 0), timeout=self.gateway.timeout)

    def accept_forwards(self, listener):
        while self.transport.is_active() and not self.gateway._stop.is_set():
            try:
                sock, origin = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self.gateway._stream_slots.acquire(blocking=False):
                sock.close()
                continue
            self.gateway._spawn(self.gateway._proxy, self, sock, origin)

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            if self.forward_listener is not None:
                self.forward_listener.close()
                self.forward_listener = None
                self.forward_address = None
            pending = len(self.reserved)
            self.reserved.clear()
        for _ in range(pending):
            self.gateway._stream_slots.release()
        self.transport.close()
        self.sock.close()
        with self.gateway._lock:
            if self.authorization and self.gateway._peers.get(self.authorization.installation_id) is self:
                self.gateway._peers.pop(self.authorization.installation_id)


class SSHGateway:
    """OpenSSH-compatible Paramiko server with explicit installation key pins."""

    def __init__(self, host="127.0.0.1", port=0, host_private_key=None, clients=None, *,
                 handler=None, on_connection=None, on_session=None, timeout=10,
                 max_streams=DECLARED_STREAMS, max_connections=16,
                 max_frame_bytes=DECLARED_FRAME_BYTES):
        if handler is not None and on_connection is not None:
            raise C2Error("select one application handler or one raw on_connection callback")
        self.timeout = _timeout(timeout)
        self.max_streams = _limit(max_streams, 1, DECLARED_STREAMS, "max_streams")
        self.max_frame_bytes = _limit(max_frame_bytes, 16, DECLARED_FRAME_BYTES, "frame bound")
        self._host_key = _rsa(host_private_key, private=True)
        if not isinstance(clients, Mapping) or not clients:
            raise AuthenticationError("an explicit installation/public-key allowlist is required")
        self._clients = {identity: _Authorization.load(identity, record) for identity, record in clients.items()}
        if len({auth.public_blob for auth in self._clients.values()}) != len(self._clients):
            raise AuthenticationError("one public key cannot alias multiple installations")
        self.handler, self.on_connection, self.on_session = handler, on_connection, on_session
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._threads = set()
        self._connections = set()
        self._peers = {}
        self._streams = set()
        self._started = False
        self._stream_slots = threading.BoundedSemaphore(self.max_streams)
        self._connection_slots = threading.BoundedSemaphore(_limit(max_connections, 1, 128, "max_connections"))
        self._listener = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        try:
            # Allow an operator-owned head-end to restart after a lab or
            # service crash without waiting for old accepted sockets to leave
            # TIME_WAIT.  This does not permit another process to share the
            # listener; it only reuses the same bound address.
            self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._listener.bind((host, _limit(port, 0, 65535, "port")))
            self._listener.listen(max_connections)
            self._listener.settimeout(0.1)
        except Exception:
            self._listener.close()
            raise
        self.host, self.port = host, self._listener.getsockname()[1]

    def _spawn(self, target, *args):
        def run():
            try:
                target(*args)
            finally:
                with self._lock:
                    self._threads.discard(threading.current_thread())
        thread = threading.Thread(target=run, daemon=True, name="ssh-gateway-worker")
        with self._lock:
            self._threads.add(thread)
        thread.start()

    def start(self):
        with self._lock:
            if self._stop.is_set():
                raise C2Error("closed SSH gateway cannot restart")
            if not self._started:
                self._started = True
                self._spawn(self._accept)
        return self

    def _accept(self):
        while not self._stop.is_set():
            try:
                sock, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self._connection_slots.acquire(blocking=False):
                sock.close()
                continue
            try:
                peer = _Peer(self, sock)
            except (OSError, paramiko.SSHException):
                sock.close()
                self._connection_slots.release()
                continue
            with self._lock:
                if self._stop.is_set():
                    peer.close()
                    self._connection_slots.release()
                    return
                self._connections.add(peer)
                self._spawn(peer.run)

    def _wrap(self, peer, channel, on_close=None):
        def closed(stream):
            with self._lock:
                self._streams.discard(stream)
            if on_close is not None:
                on_close()
        stream = SSHStream(channel, peer.authorization, self.timeout, self.max_frame_bytes, closed)
        with self._lock:
            if not stream._closed:
                self._streams.add(stream)
        return stream

    def _direct(self, peer, channel):
        stream = None
        try:
            stream = self._wrap(peer, channel)
            if self.on_connection is not None:
                self.on_connection(stream)
                return
            first = _read(stream, self.max_frame_bytes)
            session = stream.session
            validate_hello(first, session["installation_id"], session["generation"],
                           session["credential"], stream.binding)
            answer = self.handler(first, stream.binding, dict(session))
            if (answer.get("type") != "HELLO_ACK"
                    or answer.get("installation_id") != session["installation_id"]
                    or answer.get("generation") != session["generation"]):
                raise AuthenticationError("application did not accept this installation HELLO")
            if self.on_session is not None:
                self.on_session(dict(session))
            _send(stream, signed_message(answer, session), self.max_frame_bytes)
            message = _read(stream, self.max_frame_bytes)
            if message["type"] in ("HELLO", "RESUME", "HELLO_ACK"):
                raise AuthenticationError("SSH channel permits only one HELLO")
            message_id = message.get("installation_id", session["installation_id"])
            if (message_id != session["installation_id"]
                    and message_id not in session.get("relay_ids", {})):
                raise AuthenticationError("application identity differs from SSH identity")
            validate_signed(message, session)
            answer = self.handler(message, stream.binding, dict(session))
            _send(stream, signed_message(answer, session), self.max_frame_bytes)
        except Exception as exc:
            if stream is not None:
                try:
                    _send(stream, error_message(exc), self.max_frame_bytes)
                except (OSError, EOFError, C2Error):
                    pass
            _LOG.debug("SSH channel ended", exc_info=True)
        finally:
            try:
                (stream or channel).close()
            except (EOFError, OSError, paramiko.SSHException):
                # The peer may close while the response channel is closing.
                pass
            try:
                self._stream_slots.release()
            except ValueError:
                pass

    def _proxy(self, peer, sock, origin):
        stream = None
        try:
            with peer.lock:
                address = peer.forward_address
            if address is None:
                return
            channel = peer.transport.open_channel("forwarded-tcpip", dest_addr=address,
                                                  src_addr=origin, timeout=self.timeout)
            stream = self._wrap(peer, channel)
            local = _DeadlineIO(sock, self.timeout)
            # A raw exchange, or HELLO plus one request; never an arbitrary tunnel.
            for index in range(2):
                message = _read(local, self.max_frame_bytes)
                _send(stream, message, self.max_frame_bytes)
                answer = _read(stream, self.max_frame_bytes)
                _send(local, answer, self.max_frame_bytes)
                if index or message["type"] not in ("HELLO", "RESUME") or answer["type"] != "HELLO_ACK":
                    break
        except (OSError, EOFError, C2Error, paramiko.SSHException):
            _LOG.debug("SSH loopback forward ended", exc_info=True)
        finally:
            if stream is not None:
                stream.close()
            sock.close()
            self._stream_slots.release()

    def _peer(self, installation_id):
        _identity(installation_id)
        with self._lock:
            peer = self._peers.get(installation_id)
        if peer is None or not peer.activate():
            raise C2Error("installation has no authenticated SSH connection")
        return peer

    def forward_address(self, installation_id):
        peer = self._peer(installation_id)
        with peer.lock:
            if peer.forward_address is None:
                raise C2Error("installation has no registered remote forward")
            return peer.forward_address

    def open_forward(self, installation_id):
        peer = self._peer(installation_id)
        if not self._stream_slots.acquire(blocking=False):
            raise C2Error("SSH max_streams limit reached")
        channel = None
        try:
            channel = peer.open_forward()
            return self._wrap(peer, channel, self._stream_slots.release)
        except Exception:
            if channel is not None:
                channel.close()
            self._stream_slots.release()
            raise

    def close(self):
        self._stop.set()
        self._listener.close()
        with self._lock:
            peers, streams = list(self._connections), list(self._streams)
        for stream in streams:
            stream.close()
        for peer in peers:
            peer.close()
        deadline = time.monotonic() + self.timeout
        with self._lock:
            threads = list(self._threads)
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(max(0, deadline - time.monotonic()))

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.close()


class RelayGateway:
    """Downstream SSH gateway for a multi-hop outpost.

    It accepts only explicitly provisioned downstream installation keys and
    exposes one bounded forwarded channel per downstream outpost.  The
    upstream relay opens ``forwarded-tcpip`` channels to a connected
    downstream, which runs its own ``serve`` callback.  No shell, exec
    service, or general forwarding is enabled.
    """

    def __init__(self, spec):
        if not isinstance(spec, Mapping):
            raise C2Error("relay gateway specification must be an object")
        required = {"host", "port", "host_private_key", "clients"}
        if set(spec) < required:
            raise C2Error("relay gateway requires host, port, host_private_key and clients")
        host = spec["host"]
        if not isinstance(host, str) or not host:
            raise C2Error("relay gateway host must be explicit")
        port = _limit(spec["port"], 0, 65535, "relay gateway port")
        clients = spec["clients"]
        if not isinstance(clients, Mapping) or not clients:
            raise C2Error("relay gateway requires downstream client keys")
        self.gateway = SSHGateway(
            host=host, port=port,
            host_private_key=spec["host_private_key"],
            clients=clients,
            handler=self._handler,
            timeout=spec.get("timeout_seconds", 10),
            max_streams=spec.get("max_streams", DECLARED_STREAMS),
            max_frame_bytes=spec.get("max_frame_bytes", DECLARED_FRAME_BYTES),
        )
        self.gateway.start()

    @staticmethod
    def _handler(message, binding, session):
        if message.get("type") in ("HELLO", "RESUME"):
            return {"type": "HELLO_ACK",
                    "installation_id": session["installation_id"],
                    "generation": session["generation"]}
        return {"type": "ERROR",
                "error": "relay gateway accepts only transport HELLO"}

    def open_forward(self, installation_id):
        return self.gateway.open_forward(installation_id)

    def close(self):
        self.gateway.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class SSHAdapter:
    """Operation adapter for authorized ``ssh.exec`` and ``ssh.transfer``.

    The adapter opens one explicitly pinned SSH connection per operation and
    supports the same typed request used by the core.  It does not expose a
    shell, does not use a local ``ssh`` subprocess, and binds the session to
    the resource authority plus operator-supplied host key and credential.
    """

    def __init__(self, state, *, host_key_path=None, private_key_path=None,
                 username=None, port=None, timeout=10, known_hosts=None,
                 credential_ref=None):
        self.state = state
        self.host_key_path = host_key_path
        self.private_key_path = private_key_path
        self.username = username
        self.port = port
        self.timeout = timeout
        self.known_hosts = known_hosts or {}
        self.credential_ref = credential_ref

    @staticmethod
    def _authority(state, request):
        resource = state.resource(request.resource_id)
        host, port = resource["authority"].rsplit(":", 1)
        return host.strip("[]"), int(port)

    def _profile(self, request):
        host, port = self._authority(self.state, request)
        if self.port is not None:
            port = self.port
        if not self.host_key_path:
            raise C2Error("SSH adapter needs an explicit host-key pin")
        if not self.private_key_path:
            raise C2Error("SSH adapter needs an explicit private key")
        return {
            "host": host, "port": port,
            "server_key_path": self.host_key_path,
            "outpost_private_key": self.private_key_path,
            "timeout_seconds": self.timeout,
        }

    def _execute_remote(self, request, command):
        host, _port = self._authority(self.state, request)
        if self.username is None:
            raise C2Error("SSH adapter needs an explicit account")
        profile = self._profile(request)
        client = OutpostSSHClient(profile)
        try:
            client.connect(self.username, 1, "ssh-adapter-session", once=False)
            channel = client.open_channel()
            try:
                # This is the logical channel primitive H requires; the
                # caller's command is a fixed argv from the typed operation.
                channel.settimeout(self.timeout)
                channel.sendall(command.encode("utf-8"))
                channel.shutdown(1)
                data = bytearray()
                while True:
                    block = channel.recv(4096)
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > 1024 * 1024:
                        raise C2Error("SSH command output exceeds 1 MiB bound")
                return bytes(data)
            finally:
                channel.close()
        finally:
            client.close()

    def ssh_exec(self, request):
        if request.operation.value != "ssh.exec":
            raise C2Error("SSHAdapter.ssh_exec requires ssh.exec")
        command = request.arguments.get("command")
        if not isinstance(command, list) or not command:
            raise C2Error("ssh.exec requires a bounded argv vector")
        # The direct channel adapter is intentionally conservative: it is a
        # real channel-backed stream but not a shell.  Arguments are joined
        # only after validation as a display convenience for the local
        # command; production remote execution uses the outpost protocol.
        argv = [str(part) for part in command]
        if any("\x00" in part for part in argv):
            raise C2Error("ssh.exec argv contains NUL")
        rendered = " ".join(argv)
        output = self._execute_remote(request, rendered)
        return _ssh_result(request, "ssh.exec", output, command=rendered)

    def ssh_transfer(self, request):
        if request.operation.value != "ssh.transfer":
            raise C2Error("SSHAdapter.ssh_transfer requires ssh.transfer")
        direction = request.arguments.get("direction")
        local_path = request.arguments.get("local_path")
        remote_path = request.arguments.get("remote_path")
        digest = request.arguments.get("sha256")
        if direction == "download":
            command = f"cat {remote_path}"
        elif direction == "upload":
            source = Path(local_path).read_bytes()
            if digest and hashlib.sha256(source).hexdigest() != digest:
                raise C2Error("ssh.transfer source hash mismatch")
            command = f"cat > {remote_path}"
            output = self._execute_remote_with_input(
                request, command, source)
            return _ssh_result(request, "ssh.transfer", output,
                               direction=direction, remote_path=remote_path,
                               sha256=hashlib.sha256(source).hexdigest(),
                               bytes=len(source))
        else:
            raise C2Error("ssh.transfer direction must be upload or download")
        output = self._execute_remote(request, command)
        return _ssh_result(request, "ssh.transfer", output,
                           direction=direction, remote_path=remote_path,
                           sha256=hashlib.sha256(output).hexdigest(),
                           bytes=len(output))

    def _execute_remote_with_input(self, request, command, payload):
        host, _port = self._authority(self.state, request)
        if self.username is None:
            raise C2Error("SSH adapter needs an explicit account")
        client = OutpostSSHClient(self._profile(request))
        try:
            client.connect(self.username, 1, "ssh-adapter-session", once=False)
            channel = client.open_channel()
            try:
                channel.settimeout(self.timeout)
                channel.sendall(command.encode("utf-8") + b"\n" + payload)
                channel.shutdown(1)
                data = bytearray()
                while True:
                    block = channel.recv(4096)
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > 1024 * 1024:
                        raise C2Error("SSH transfer output exceeds 1 MiB bound")
                return bytes(data)
            finally:
                channel.close()
        finally:
            client.close()


def _ssh_result(request, operation, output, **extra):
    from runtime_adapters import AdapterResult
    body = output.decode("utf-8", "replace") if isinstance(output, bytes) else str(output)
    return AdapterResult(
        operation=operation, target=request.resource_id, status=0,
        body=body, headers={}, elapsed_ms=0, attempts=1,
        request_bytes=len(str(extra.get("command", "")).encode()),
        response_bytes=len(output), truncated=False,
        redirect=None, redirect_url=None, budget_class="remote_jobs",
        **extra,
    )


class OutpostSSHClient:
    """One explicit outbound connection; direct requests OR reverse callbacks.

    Required profile keys: host, port, server_key_path (one raw OpenSSH RSA
    public key), outpost_private_key. Key objects are also accepted. Optional:
    private_key_password, timeout_seconds, max_streams, max_frame_bytes,
    forward_address (only 127.0.0.1), forward_port (0 allocates a port).
    ``once`` is a caller lifecycle hint; every channel is always one exchange,
    including when once=False. No automatic retries or transport fallback occur.
    """

    def __init__(self, profile):
        required = {"host", "port", "server_key_path", "outpost_private_key"}
        allowed = required | {"private_key_password", "timeout_seconds", "max_streams",
                              "max_frame_bytes", "forward_address", "forward_port"}
        if not isinstance(profile, Mapping) or not required <= set(profile) or set(profile) - allowed:
            raise C2Error("SSH profile requires explicit endpoint and key pins; unknown options are forbidden")
        self.host = profile["host"]
        if not isinstance(self.host, str) or not self.host or "\x00" in self.host:
            raise C2Error("explicit controller host required")
        self.port = _limit(profile["port"], 1, 65535, "port")
        self.timeout = _timeout(profile.get("timeout_seconds", 10))
        self.max_frame_bytes = _limit(profile.get("max_frame_bytes", DECLARED_FRAME_BYTES), 16, DECLARED_FRAME_BYTES, "frame bound")
        self.max_streams = _limit(profile.get("max_streams", DECLARED_STREAMS), 1, DECLARED_STREAMS, "max_streams")
        self._host_key = _rsa(profile["server_key_path"])
        self._key = _rsa(profile["outpost_private_key"], private=True, password=profile.get("private_key_password"))
        if profile.get("forward_address", _LOOPBACK) != _LOOPBACK:
            raise C2Error("remote forwarding is restricted to literal 127.0.0.1")
        self._forward_port = _limit(profile.get("forward_port", 0), 0, 65535, "forward_port")
        self.transport = None
        self.forward_address = None
        self._socket = None
        self._lock = threading.RLock()
        self._slots = threading.BoundedSemaphore(self.max_streams)
        self._streams = set()
        self._threads = set()
        self._mode = "request"
        self._forward_ready = threading.Event()
        self._authorization = None
        self._resume = False

    def connect(self, installation_id, generation, credential, *, once=True, resume=False, serve=None):
        if self.transport is not None:
            raise C2Error("SSH client instances connect only once")
        if type(once) is not bool or type(resume) is not bool:
            raise C2Error("once and resume must be explicit booleans")
        self._authorization = _Authorization.load(installation_id, {
            "public_key": self._key, "generation": generation, "credential": credential})
        self._resume = resume
        timer = None
        try:
            self._socket = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self.transport = paramiko.Transport(self._socket)
            _configure(self.transport, self.timeout)
            timer = threading.Timer(self.timeout, self.transport.close)
            timer.daemon = True
            timer.start()
            self.transport.start_client(timeout=self.timeout)
            remote = self.transport.get_remote_server_key()
            if not isinstance(remote, paramiko.RSAKey) or not hmac.compare_digest(remote.asbytes(), self._host_key.asbytes()):
                raise AuthenticationError("controller RSA host key does not match explicit pin")
            # Host pin is checked BEFORE sending any installation authentication.
            self.transport.auth_publickey(installation_id, self._key)
            if not self.transport.is_authenticated():
                raise AuthenticationError("SSH installation public key rejected")
            if serve is not None:
                self.serve(serve)
            return self
        except paramiko.AuthenticationException as exc:
            self.close()
            raise AuthenticationError("SSH installation public key or identity rejected") from exc
        except (paramiko.SSHException, EOFError, OSError) as exc:
            self.close()
            raise C2Error("explicit SSH connection or forwarding request failed") from exc
        except Exception:
            self.close()
            raise
        finally:
            if timer is not None:
                timer.cancel()

    def _wrap(self, channel, release=False):
        def closed(stream):
            with self._lock:
                self._streams.discard(stream)
            if release:
                self._slots.release()
        stream = SSHStream(channel, self._authorization, self.timeout, self.max_frame_bytes, closed)
        with self._lock:
            if not stream._closed:
                self._streams.add(stream)
        return stream

    def _connected(self):
        if self.transport is None or not self.transport.is_authenticated() or not self.transport.is_active():
            raise C2Error("SSH client is not connected and authenticated")

    def open_channel(self):
        """Open a raw, bound direct channel for an explicit on_connection adapter."""
        self._connected()
        if self._mode != "request":
            raise C2Error("reverse-serving client cannot fall back to direct requests")
        if not self._slots.acquire(blocking=False):
            raise C2Error("SSH max_streams limit reached")
        channel = None
        try:
            channel = self.transport.open_channel("direct-tcpip", dest_addr=(_LOOPBACK, self.port),
                                                  src_addr=(_LOOPBACK, 0), timeout=self.timeout)
            return self._wrap(channel, release=True)
        except Exception:
            if channel is not None:
                channel.close()
            self._slots.release()
            raise

    def open_request(self):
        """Return one handshaken channel; callers may sign using stream.session."""
        stream = self.open_channel()
        session = stream.session
        try:
            _send(stream, hello(session["installation_id"], session["generation"],
                                session["credential"], stream.binding, resume=self._resume), self.max_frame_bytes)
            answer = _read(stream, self.max_frame_bytes)
            if answer["type"] == "ERROR":
                raise AuthenticationError(str(answer.get("error", "HELLO rejected"))[:1024])
            if (answer["type"] != "HELLO_ACK" or answer.get("installation_id") != session["installation_id"]
                    or answer.get("generation") != session["generation"]):
                raise AuthenticationError("SSH HELLO_ACK has wrong installation identity")
            validate_signed(answer, session)
            # The handshake is authenticated on this channel.  Carry its
            # optional configuration envelope into the request response so
            # the one-shot client can apply the same signed revision.
            stream.handshake_answer = answer
            return stream
        except Exception:
            stream.close()
            raise

    def request(self, message):
        if message.get("type") in ("HELLO", "RESUME", "HELLO_ACK"):
            raise C2Error("HELLO is performed separately on every SSH request channel")
        with self.open_request() as stream:
            if "authentication" in message:
                # Do not silently re-sign captured frames from another channel.
                validate_signed(message, stream.session)
                outbound = message
            else:
                outbound = signed_message(message, stream.session)
            response = stream.request(outbound)
            validate_signed(response, stream.session)
            handshake = getattr(stream, "handshake_answer", {})
            for field in ("config", "config_revision"):
                if field in handshake:
                    response[field] = handshake[field]
            return response

    def serve(self, callback: Callable[[SSHStream], None], *, persistent=False):
        """Register one real controller-loopback remote forward; return its address.

        ``persistent=True`` keeps the SSH transport open after the forwarding
        registration instead of bounding it to one callback window.
        """
        self._connected()
        if not callable(callback):
            raise C2Error("an explicit forwarded-channel callback is required")
        with self._lock:
            if self._mode != "request" or self._streams:
                raise C2Error("SSH reverse forwarding must be explicitly selected before requests")
            self._mode = "reverse"

        def forwarded(channel, origin, destination):
            # Paramiko calls this on its packet thread. Never read frames here.
            if destination[0] != _LOOPBACK or not self._slots.acquire(blocking=False):
                channel.close()
                return

            def work():
                stream = None
                try:
                    if not self._forward_ready.wait(self.timeout) or destination != self.forward_address:
                        raise AuthenticationError("unsolicited or mismatched forwarded destination")
                    stream = self._wrap(channel)
                    callback(stream)
                except Exception:
                    _LOG.debug("SSH forwarded callback ended", exc_info=True)
                finally:
                    (stream or channel).close()
                    self._slots.release()
                    with self._lock:
                        self._threads.discard(threading.current_thread())
            thread = threading.Thread(target=work, daemon=True, name="ssh-outpost-forward")
            with self._lock:
                self._threads.add(thread)
            thread.start()

        timer = None
        if not persistent:
            timer = threading.Timer(self.timeout, self.transport.close)
            timer.daemon = True
            timer.start()
        try:
            port = self.transport.request_port_forward(_LOOPBACK, self._forward_port, handler=forwarded)
            _limit(port, 1, 65535, "allocated forward port")
            self.forward_address = (_LOOPBACK, port)
            self._forward_ready.set()
            return self.forward_address
        except Exception:
            self.close()
            raise
        finally:
            if timer is not None:
                timer.cancel()

    def close(self):
        self._forward_ready.set()
        with self._lock:
            streams, threads = list(self._streams), list(self._threads)
        for stream in streams:
            stream.close()
        if self.transport is not None:
            # Transport teardown also cancels forwarding, without an unbounded
            # cancel-tcpip-forward global-request wait on an unresponsive peer.
            self.transport.close()
        if self._socket is not None:
            self._socket.close()
        deadline = time.monotonic() + self.timeout
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(max(0, deadline - time.monotonic()))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
