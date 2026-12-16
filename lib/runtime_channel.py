#!/usr/bin/env python3
"""Transport-independent bounded channel and stream contract.

The wire protocol is ``sapper-c2/1``.  The carrier frame is a 4-byte
big-endian length followed by a bounded JSON body, matching the canonical
contract used by the existing SSH/TLS adapters.  The body carries type,
installation identity/generation, operation/request digests, stream and
message counters, and (where the caller uses it) an HMAC bound to the
authenticated transport.

The module also exposes the plan's logical frame vocabulary
(``OPEN/OPEN_ACK/DATA/WINDOW/...``) as typed frame helpers and a local
``ChannelState`` for epoch/window/replay enforcement.  Logical frames are
encoded as JSON payloads inside the canonical carrier frame; they are never a
second wire protocol.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass
from typing import Any, Mapping

PROTOCOL = "sapper-c2/1"
MAX_FRAME_BYTES = 1024 * 1024
DECLARED_FRAME_BYTES = 64 * 1024
MAX_STREAMS = 16
DECLARED_STREAMS = MAX_STREAMS
MAX_COUNTER = 0xFFFFFFFF
FRAME_HEADER = struct.Struct("!I")


class C2Error(RuntimeError):
    pass


class AuthenticationError(C2Error):
    pass


class FrameError(C2Error):
    pass


# Logical frame vocabulary required by the plan.  These are semantic types
# inside the canonical JSON carrier, not a second wire format.
FRAME_TYPES = {
    "OPEN": 1, "OPEN_ACK": 2, "DATA": 3, "WINDOW": 4,
    "HALF_CLOSE": 5, "CANCEL": 6, "ACK_CANCEL": 7, "CLOSE": 8,
    "CLOSE_ACK": 9, "ERROR": 10, "HEARTBEAT": 11, "RESUME": 12,
    "REPLAY_REQUEST": 13,
}
TYPE_NAMES = {value: key for key, value in FRAME_TYPES.items()}


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def encode_json(value: Any) -> bytes:
    if not isinstance(value, Mapping):
        raise FrameError("JSON object required")
    body = canonical_json(value).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise FrameError("message exceeds byte bound")
    return body


def decode_json(raw: bytes) -> Any:
    if not isinstance(raw, bytes) or len(raw) > MAX_FRAME_BYTES:
        raise FrameError("invalid bounded frame bytes")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FrameError("invalid JSON frame") from exc
    if not isinstance(value, dict):
        raise FrameError("frame body must be a JSON object")
    return value


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def new_session_secret() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(48)).decode()


def request_digest(request: Any) -> str:
    if not isinstance(request, dict):
        raise FrameError("operation request must be explicit JSON")
    return hashlib.sha256(canonical_json(request).encode("utf-8")).hexdigest()


def _secret(value: str) -> bytes:
    try:
        result = base64.urlsafe_b64decode(value.encode())
    except Exception as exc:
        raise AuthenticationError("installation credential encoding invalid") from exc
    if len(result) < 32:
        raise AuthenticationError("installation credential too short")
    return result


def channel_binding(connection_binding: str, generation: int) -> bytes:
    if (not isinstance(connection_binding, str)
            or len(connection_binding) != 64
            or type(generation) is not int or generation < 1):
        raise AuthenticationError("connection binding or generation invalid")
    try:
        raw = bytes.fromhex(connection_binding)
    except ValueError as exc:
        raise AuthenticationError("connection binding is not hex") from exc
    return hashlib.sha256(
        b"sapper-channel-binding-v1\0" + raw + struct.pack("!Q", generation)
    ).digest()


def connection_binding(sock) -> str:
    """Return the TLS ``tls-unique`` binding as 64 hex characters."""
    key = getattr(sock, "get_channel_binding", lambda _name: None)("tls-unique")
    if not key:
        raise AuthenticationError("transport-bound secret material required")
    return hashlib.sha256(
        b"sapper-c2-transport-binding-v1\0" + key).hexdigest()


def signature(kind: str, installation: str, credential: str,
              binding: bytes) -> str:
    if not isinstance(kind, str) or not kind or not isinstance(installation, str):
        raise FrameError("missing binding labels")
    return hmac.new(
        _secret(credential),
        b"sapper-frame-v1\0" + kind.encode() + b"\0"
        + installation.encode() + b"\0" + binding,
        hashlib.sha256).hexdigest()


def hello(installation: str, generation: int, credential: str,
          binding: str, *, resume: bool = False,
          config_revision: int = 0) -> dict:
    if not isinstance(installation, str) or not installation.startswith("inst_"):
        raise AuthenticationError("installation id invalid")
    if type(config_revision) is not int or config_revision < 0:
        raise AuthenticationError("config revision invalid")
    frame = {
        "protocol": PROTOCOL,
        "type": "RESUME" if resume else "HELLO",
        "installation_id": installation,
        "generation": generation,
        "capacities": {"frame_bytes": DECLARED_FRAME_BYTES,
                       "streams": DECLARED_STREAMS},
        "config_revision": config_revision,
    }
    frame["authentication"] = signature(
        frame["type"], installation, credential,
        channel_binding(binding, generation))
    return frame


def validate_hello(frame: Mapping[str, Any], installation: str,
                   generation: int, credential: str, binding: str, *,
                   expected_request: Any = None) -> None:
    if frame.get("type") not in ("HELLO", "RESUME"):
        raise AuthenticationError("must send HELLO or RESUME before work")
    if frame.get("installation_id") != installation             or frame.get("generation") != generation:
        raise AuthenticationError("installation or generation mismatch")
    if frame.get("capacities") != {"frame_bytes": DECLARED_FRAME_BYTES,
                                  "streams": DECLARED_STREAMS}:
        raise AuthenticationError("incompatible C2 stream/frame bound")
    expected = signature(
        frame["type"], installation, credential,
        channel_binding(binding, generation))
    supplied = frame.get("authentication")
    if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
        raise AuthenticationError("outpost credential or binding rejected")


def signed_message(message: Mapping[str, Any], session: Mapping[str, Any]) -> dict:
    result = {
        **message,
        "protocol": PROTOCOL,
        "installation_id": session["installation_id"],
        "generation": session["generation"],
    }
    result["authentication"] = signature(
        message["type"], session["installation_id"],
        session["credential"], session["binding_bytes"])
    return result


def validate_signed(message: Mapping[str, Any],
                    session: Mapping[str, Any]) -> None:
    expected = signature(
        message.get("type", ""), session["installation_id"],
        session["credential"], session["binding_bytes"])
    supplied = message.get("authentication")
    if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
        raise AuthenticationError(
            "C2 message was not authenticated against established binding")


def error_message(error: BaseException | str) -> dict:
    if isinstance(error, (AuthenticationError, FrameError)):
        text = str(error)
    elif isinstance(error, BaseException):
        text = "authorized exchange failed"
    else:
        text = str(error)
    return {"protocol": PROTOCOL, "type": "ERROR", "error": text[:1024]}


# -- canonical carrier frames -------------------------------------------------
def encode_frame(message: Mapping[str, Any]) -> bytes:
    body = encode_json(message)
    return FRAME_HEADER.pack(len(body)) + body


def read_exact(stream, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        block = stream.recv(size - len(data)) if hasattr(stream, "recv")             else stream.read(size - len(data))
        if not block:
            raise EOFError("transport closed mid-frame")
        data.extend(block)
    return bytes(data)


def read_frame(stream) -> dict:
    size = FRAME_HEADER.unpack(read_exact(stream, FRAME_HEADER.size))[0]
    if not 16 <= size <= MAX_FRAME_BYTES:
        raise FrameError("invalid frame length")
    return decode_json(read_exact(stream, size))


def open_tls(host, port, ca_file, cert_file, key_file,
             server_hostname=None, *, timeout: float = 20):
    """Open a TLS 1.3 mutual-auth connection with explicit trust."""
    context = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_file), str(key_file))
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        stream = context.wrap_socket(
            raw, server_hostname=server_hostname or host)
    except Exception:
        raw.close()
        raise
    stream.settimeout(90)
    return stream


def listen_tls(host, port, ca_file, cert_file, key_file):
    """Create a TLS 1.3 listener requiring an explicitly trusted client cert."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_file), str(key_file))
    context.load_verify_locations(str(ca_file))
    context.verify_mode = ssl.CERT_REQUIRED
    sock = socket.socket(
        socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(32)
    return sock, context


# -- logical stream/frame helpers (same JSON carrier) ------------------------
@dataclass(frozen=True)
class Frame:
    frame_type: str
    channel_epoch: int
    stream_id: int
    sequence: int
    body: bytes
    flags: int = 0

    def encode(self) -> bytes:
        if self.frame_type not in FRAME_TYPES:
            raise FrameError(f"unknown frame type {self.frame_type!r}")
        if not 0 <= self.channel_epoch <= MAX_COUNTER:
            raise FrameError("channel epoch outside 32-bit range")
        if not 0 <= self.stream_id <= MAX_COUNTER:
            raise FrameError("stream id outside 32-bit range")
        if not 0 <= self.sequence <= MAX_COUNTER:
            raise FrameError("message sequence outside 32-bit range")
        if len(self.body) > DECLARED_FRAME_BYTES:
            raise FrameError("logical frame body exceeds 64 KiB")
        return encode_frame({
            "protocol": PROTOCOL, "type": self.frame_type,
            "channel_epoch": self.channel_epoch,
            "stream_id": self.stream_id,
            "message_sequence": self.sequence,
            "flags": self.flags,
            "body": self.body.decode("utf-8", "replace"),
        })

    @classmethod
    def decode(cls, raw: bytes) -> "Frame":
        if len(raw) < FRAME_HEADER.size:
            raise FrameError("short carrier frame")
        size = FRAME_HEADER.unpack(raw[:FRAME_HEADER.size])[0]
        if len(raw) != FRAME_HEADER.size + size:
            raise FrameError("trailing bytes or truncated frame body")
        message = decode_json(raw[FRAME_HEADER.size:])
        try:
            frame_type = message["type"]
            if frame_type not in FRAME_TYPES:
                raise FrameError("unknown logical frame type")
            return cls(
                frame_type,
                int(message.get("channel_epoch", 0)),
                int(message.get("stream_id", 0)),
                int(message.get("message_sequence", 0)),
                str(message.get("body", "")).encode("utf-8"),
                int(message.get("flags", 0)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise FrameError("malformed logical frame") from exc


@dataclass
class StreamWindow:
    """Per-stream and aggregate bounded flow control."""

    stream_id: int
    request_limit: int = DECLARED_FRAME_BYTES
    response_limit: int = DECLARED_FRAME_BYTES
    request_used: int = 0
    response_used: int = 0

    def consume_request(self, amount: int) -> None:
        if type(amount) is not int or amount < 0:
            raise C2Error("request window consumption must be non-negative")
        if self.request_used + amount > self.request_limit:
            raise C2Error("stream request window exhausted")
        self.request_used += amount

    def consume_response(self, amount: int) -> None:
        if type(amount) is not int or amount < 0:
            raise C2Error("response window consumption must be non-negative")
        if self.response_used + amount > self.response_limit:
            raise C2Error("stream response window exhausted")
        self.response_used += amount

    def open_ack(self) -> dict:
        return {"type": "OPEN_ACK", "stream_id": self.stream_id,
                "request_limit": self.request_limit,
                "response_limit": self.response_limit}

    def window_update(self, *, request: int = 0,
                      response: int = 0) -> dict:
        return {
            "type": "WINDOW", "stream_id": self.stream_id,
            "request_window": self.request_limit - self.request_used + request,
            "response_window": self.response_limit - self.response_used + response,
        }


class ChannelState:
    """Replay, epoch and stream accounting for one authenticated channel."""

    def __init__(self, channel_id: str, *, epoch: int = 1,
                 max_streams: int = MAX_STREAMS):
        if not isinstance(channel_id, str) or not channel_id.startswith("ch_"):
            raise C2Error("channel_id must be a ch_ identifier")
        if type(epoch) is not int or epoch < 1:
            raise C2Error("channel epoch must be positive")
        self.channel_id = channel_id
        self.epoch = epoch
        self.max_streams = max_streams
        self.streams: dict[int, StreamWindow] = {}
        self.sent_sequences: set[tuple[int, int]] = set()
        self.received_sequences: set[tuple[int, int]] = set()
        self.closed = False

    def open_stream(self, stream_id: int, *,
                    request_limit: int = DECLARED_FRAME_BYTES,
                    response_limit: int = DECLARED_FRAME_BYTES) -> StreamWindow:
        if self.closed:
            raise C2Error("channel is closed")
        if stream_id in self.streams:
            raise C2Error("stream already open")
        if not 1 <= stream_id <= MAX_COUNTER:
            raise C2Error("stream id must be positive and 32-bit")
        if len(self.streams) >= self.max_streams:
            raise C2Error("concurrent stream limit reached")
        if not 1 <= request_limit <= DECLARED_FRAME_BYTES * 16:
            raise C2Error("invalid request window")
        if not 1 <= response_limit <= DECLARED_FRAME_BYTES * 16:
            raise C2Error("invalid response window")
        window = StreamWindow(stream_id, request_limit, response_limit)
        self.streams[stream_id] = window
        return window

    def record_sent(self, stream_id: int, sequence: int) -> None:
        key = (stream_id, sequence)
        if key in self.sent_sequences:
            raise C2Error("repeated outbound message sequence")
        if sequence < 0 or sequence > MAX_COUNTER:
            raise C2Error("message sequence out of range")
        self.sent_sequences.add(key)

    def record_received(self, stream_id: int, sequence: int,
                        epoch: int) -> None:
        if epoch != self.epoch:
            raise C2Error("stale channel epoch")
        key = (stream_id, sequence)
        if key in self.received_sequences:
            raise C2Error("replayed message sequence")
        if sequence < 0 or sequence > MAX_COUNTER:
            raise C2Error("message sequence out of range")
        self.received_sequences.add(key)

    def close_stream(self, stream_id: int) -> None:
        if stream_id not in self.streams:
            raise C2Error("unknown stream")
        del self.streams[stream_id]

    def close(self) -> None:
        self.closed = True
        self.streams.clear()

    def snapshot(self) -> dict:
        return {
            "channel_id": self.channel_id, "epoch": self.epoch,
            "max_streams": self.max_streams,
            "open_streams": sorted(self.streams),
            "sent_messages": len(self.sent_sequences),
            "received_messages": len(self.received_sequences),
            "closed": self.closed,
        }


__all__ = [
    "AuthenticationError", "C2Error", "ChannelState", "DECLARED_FRAME_BYTES",
    "DECLARED_STREAMS", "FRAME_TYPES", "Frame", "FrameError",
    "MAX_FRAME_BYTES", "MAX_STREAMS", "PROTOCOL", "StreamWindow",
    "canonical_json", "channel_binding", "connection_binding",
    "decode_json", "encode_frame", "encode_json", "error_message",
    "hello", "listen_tls", "new_id", "new_session_secret", "open_tls",
    "read_exact", "read_frame", "request_digest", "signature",
    "signed_message", "validate_hello", "validate_signed",
]
