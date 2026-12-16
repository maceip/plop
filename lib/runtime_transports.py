"""Bounded HTTPS-application and direct-mTLS adapters for one C2 contract.

Both profiles carry the same ``runtime_channel`` frames over TLS 1.3 with
per-installation client certificates. ``https_application`` wraps each frame
in an HTTP/1.1 POST to ``/c2/v1``; ``mutual_tls_direct`` uses the same bounded
length-prefixed frame directly over TLS. Neither profile retries, falls back
to cleartext, or accepts an unverified certificate.
"""
from __future__ import annotations

import http.client
import http.server
import ssl
import threading
from pathlib import Path

from runtime_channel import (
    AuthenticationError, C2Error, MAX_FRAME_BYTES, channel_binding,
    connection_binding, decode_json, encode_frame, encode_json, error_message,
    hello, listen_tls, open_tls, read_frame, signed_message, validate_signed,
)


def _key_path(certificate):
    return Path(str(certificate) + ".key")


class TlsHeadend:
    """A bounded TLS 1.3 endpoint for one of the two IP carriers.

    ``certificate`` is a path to the server certificate. Its private key is
    read from the same path with a ``.key`` suffix, matching the existing
    operator provisioning convention. The HTTP profile requires a client
    certificate signed by ``ca_file``; the application layer still performs
    its own per-installation HELLO/HMAC authentication.
    """

    def __init__(self, host, port, certificate, ca_file, handler, *, https=False):
        self.request_handler = handler
        self.stop_event = threading.Event()
        self.threads = []
        self.https = https
        self._lock = threading.Lock()
        if https:
            self.server = http.server.ThreadingHTTPServer(
                (host, port), self.http_class())
            context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            context.load_cert_chain(str(certificate), str(_key_path(certificate)))
            context.load_verify_locations(str(ca_file))
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["http/1.1"])
            self.server.socket = context.wrap_socket(
                self.server.socket, server_side=True)
        else:
            self.server, self.context = listen_tls(
                host, port, ca_file, certificate, _key_path(certificate))
        self.host = host
        self.port = (self.server.server_address[1] if self.https
                     else self.server.getsockname()[1])

    def http_class(self):
        parent = self

        class RequestHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            sys_version = ""
            server_version = "SapperC2"

            def log_message(self, *args):
                pass

            def do_POST(self):
                self.connection.settimeout(60)
                lengths = self.headers.get_all("Content-Length", [])
                if (self.path != "/c2/v1" or len(lengths) != 1
                        or not lengths[0].isdigit()
                        or not 0 < int(lengths[0]) <= MAX_FRAME_BYTES):
                    self.send_error(400)
                    return
                try:
                    request = decode_json(self.rfile.read(int(lengths[0])))
                    answer = parent.request_handler(
                        request, connection_binding(self.connection))
                    raw = encode_json(answer)
                    self.send_response(200)
                except Exception as exc:
                    raw = encode_json(error_message(exc))
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        return RequestHandler

    def _tls_connection(self, sock):
        try:
            sock = self.context.wrap_socket(sock, server_side=True)
            message = read_frame(sock)
            answer = self.request_handler(message, connection_binding(sock))
            sock.sendall(encode_frame(answer))
            if (message.get("type") in ("HELLO", "RESUME")
                    and answer.get("type") == "HELLO_ACK"):
                message = read_frame(sock)
                answer = self.request_handler(message, connection_binding(sock))
                sock.sendall(encode_frame(answer))
        except (EOFError, ConnectionError, TimeoutError):
            pass
        except Exception as exc:
            try:
                sock.sendall(encode_frame(error_message(exc)))
            except OSError:
                pass
        finally:
            sock.close()

    def _accept(self):
        self.server.settimeout(.2)
        while not self.stop_event.is_set():
            try:
                sock, _ = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._tls_connection, args=(sock,), daemon=True)
            with self._lock:
                self.threads.append(thread)
            thread.start()

    def start(self):
        target = self.server.serve_forever if self.https else self._accept
        thread = threading.Thread(target=target, daemon=True)
        self.threads.append(thread)
        thread.start()
        return self

    def close(self):
        self.stop_event.set()
        if self.https:
            self.server.shutdown()
            self.server.server_close()
        else:
            self.server.close()
        for thread in self.threads:
            thread.join(timeout=3)

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.close()


class OutpostApplicationClient:
    """One authenticated TLS exchange per connection."""

    def __init__(self, profile, *, carrier="mutual_tls_direct"):
        if carrier not in ("mutual_tls_direct", "https_application"):
            raise C2Error("unsupported TLS carrier")
        required = {"host", "port", "client_cert", "client_key", "ca_cert"}
        allowed = required | {"timeout_seconds", "server_name", "path"}
        if not isinstance(profile, dict) or not required <= set(profile) or set(profile) - allowed:
            raise C2Error("TLS profile requires host, port, CA and per-installation cert/key")
        self.profile = profile
        self.carrier = carrier
        self.host = profile["host"]
        self.port = int(profile["port"])
        self.cert = profile["client_cert"]
        self.key = profile["client_key"]
        self.ca = profile["ca_cert"]
        self.server_name = profile.get("server_name", self.host)
        self.path = profile.get("path", "/c2/v1")
        self.timeout = profile.get("timeout_seconds", 20)
        self.installation_id = None
        self.credential = None
        self.generation = None
        self.resumed = False
        self.current_binding = None

    def _open(self):
        sock = open_tls(self.host, self.port, self.ca, self.cert, self.key,
                       server_hostname=self.server_name)
        sock.settimeout(self.timeout)
        return sock

    def _session(self, binding):
        return {"installation_id": self.installation_id,
                "generation": self.generation, "credential": self.credential,
                "binding_bytes": channel_binding(binding, self.generation)}

    def connect(self, installation_id, generation, credential, *, once=True, resume=False):
        if not isinstance(installation_id, str) or not installation_id.startswith("inst_"):
            raise C2Error("explicit installation identity required")
        if type(generation) is not int or generation < 1:
            raise C2Error("positive installation generation required")
        if not isinstance(credential, str):
            raise C2Error("installation credential required")
        self.installation_id = installation_id
        self.generation = generation
        self.credential = credential
        self.resumed = resume
        return self

    def _http_connection(self, sock):
        conn = http.client.HTTPConnection(
            self.server_name, self.port, timeout=self.timeout)
        conn.sock = sock
        return conn

    def _http_exchange(self, conn, message):
        body = encode_json(message)
        conn.request("POST", self.path, body=body, headers={
            "Host": self.server_name,
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        })
        response = conn.getresponse()
        if response.status != 200:
            raise C2Error(f"HTTPS carrier returned HTTP {response.status}")
        raw = response.read(MAX_FRAME_BYTES + 1)
        if len(raw) > MAX_FRAME_BYTES:
            raise C2Error("HTTPS response exceeds frame bound")
        return decode_json(raw)

    def _roundtrip(self, sock, conn, message):
        if self.carrier == "https_application":
            return self._http_exchange(conn, message)
        sock.sendall(encode_frame(message))
        return read_frame(sock)

    def _exchange(self, message):
        """Send one raw frame and read one frame over a fresh TLS connection."""
        sock = self._open()
        try:
            self.current_binding = connection_binding(sock)
            session = self._session(self.current_binding)
            conn = self._http_connection(sock) if self.carrier == "https_application" else None
            answer = self._roundtrip(sock, conn, message)
            if answer["type"] == "ERROR":
                raise C2Error(answer["error"])
            return answer, session
        finally:
            sock.close()

    def _contact(self, message):
        """Perform HELLO and one request on the same TLS connection."""
        sock = self._open()
        try:
            self.current_binding = connection_binding(sock)
            session = self._session(self.current_binding)
            conn = self._http_connection(sock) if self.carrier == "https_application" else None
            request = hello(self.installation_id, self.generation,
                            self.credential, self.current_binding,
                            resume=self.resumed)
            hello_answer = self._roundtrip(sock, conn, request)
            if hello_answer["type"] == "ERROR":
                raise C2Error(hello_answer["error"])
            if (hello_answer.get("type") != "HELLO_ACK"
                    or hello_answer.get("installation_id") != self.installation_id
                    or hello_answer.get("generation") != self.generation):
                raise AuthenticationError(
                    "TLS HELLO_ACK has wrong installation identity")
            validate_signed(hello_answer, session)
            self.resumed = True
            answer = self._roundtrip(
                sock, conn, signed_message(message, session))
            if answer["type"] == "ERROR":
                raise C2Error(answer["error"])
            validate_signed(answer, session)
            # HELLO and the request shared one TLS connection.  The signed
            # HELLO_ACK is the authenticated config envelope; merge it into
            # the signed work response without trusting unverified fields.
            for field in ("config", "config_revision"):
                if field in hello_answer:
                    answer[field] = hello_answer[field]
            return answer
        finally:
            sock.close()

    def handshake(self):
        sock = self._open()
        try:
            self.current_binding = connection_binding(sock)
            session = self._session(self.current_binding)
            conn = self._http_connection(sock) if self.carrier == "https_application" else None
            request = hello(self.installation_id, self.generation,
                            self.credential, self.current_binding,
                            resume=self.resumed)
            answer = self._roundtrip(sock, conn, request)
            if answer["type"] == "ERROR":
                raise C2Error(answer["error"])
            if (answer.get("type") != "HELLO_ACK"
                    or answer.get("installation_id") != self.installation_id
                    or answer.get("generation") != self.generation):
                raise AuthenticationError(
                    "TLS HELLO_ACK has wrong installation identity")
            validate_signed(answer, session)
            self.resumed = True
            return answer
        finally:
            sock.close()

    def establish_handshake(self):
        return self.handshake()

    def request(self, message, installation_id=None, generation=None, credential=None):
        if installation_id is not None:
            self.connect(installation_id, generation, credential)
        if self.installation_id is None:
            raise C2Error("application client must attach installation first")
        return self._contact(message)

    def close(self):
        return None


def connection_exchange(client, message):
    return client.request(message)