#!/usr/bin/env python3
"""Standard HTTP/TCP/SSH access adapters and per-access session state.

These adapters are the target-I/O half of the one operational path; the former
optional request broker was folded in here and deleted.  The important
properties are:

* there is no module-global active ledger or challenge-global cookie file;
* cookies and authenticated identity are scoped to one ``AccessSession``;
* a request can be issued by any adapter from a typed operation, with no
  profile switch or terminal/model mode involved;
* every destination is authorized before a socket is opened, and byte/request
  accounting is measured for the operation that caused it.

The adapter layer is intentionally small.  It does not own authorization
policy, operation state, or durable evidence; ``runtime_operations`` does that.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import http.cookies
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Mapping

from runtime_policy import (
    Destination,
    authorize_redirect,
    authorize_request,
    engagement_allow_private,
)
from runtime_schemas import Operation, OperationRequest
from runtime_state import RuntimeState

MAX_BODY_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 10


class AdapterError(RuntimeError):
    """Base class for a measured adapter failure."""


class AdapterDenied(AdapterError):
    """The requested effect was denied before any network activity."""


class AdapterFailure(AdapterError):
    """An authorized effect failed or became ambiguous."""


@dataclass(frozen=True)
class AdapterResult:
    """One operation-shaped adapter result.

    ``attempts`` is deliberately explicit: an operation is not retried by the
    adapter, so it is one unless the caller/session layer adds independent
    authentication exchanges.  ``request_bytes`` and ``response_bytes`` count
    actual measured HTTP message bytes (headers plus body), not a guess.
    """

    operation: str
    target: str
    status: int | None
    body: str
    headers: Mapping[str, str]
    elapsed_ms: int
    attempts: int
    request_bytes: int
    response_bytes: int
    truncated: bool
    redirect: str | None
    redirect_url: str | None
    budget_class: str
    request_headers: Mapping[str, str] = field(default_factory=dict)
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None and self.status < 400

    EVIDENCE_BODY_BYTES = 8192

    def evidence(self) -> dict[str, Any]:
        """Redacted, JSON-safe observation; never includes secrets.

        A bounded body prefix is retained so a worker can read the response it
        just paid for; the complete body is hashed, not stored.
        """
        body = self.body.encode("utf-8", "replace")
        return {
            "operation": self.operation,
            "target": self.target,
            "status": self.status,
            "body_prefix": self.body[:self.EVIDENCE_BODY_BYTES],
            "elapsed_ms": self.elapsed_ms,
            "attempts": self.attempts,
            "request_bytes": self.request_bytes,
            "response_bytes": self.response_bytes,
            "truncated": self.truncated,
            "redirect": self.redirect,
            "redirect_url": self.redirect_url,
            "budget_class": self.budget_class,
            "error": self.error,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "body_bytes": len(body),
            "response_header_names": sorted(self.headers),
        }


class CookieJar:
    """RFC 6265-inspired domain/path/expiry cookie state for one session."""

    def __init__(self) -> None:
        self._cookies: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _key(domain: str, path: str, name: str) -> tuple[str, str, str]:
        return (domain.lower().lstrip("."), path or "/", name)

    def store(self, url: str, header_values: list[str], *, now: float | None = None) -> None:
        stamp = time.time() if now is None else float(now)
        host, _port, path, _scheme = _split_http_url(url)
        default_path = path.rsplit("/", 1)[0] or "/"
        for header in header_values:
            if not isinstance(header, str) or len(header) > MAX_BODY_BYTES:
                continue
            parsed = http.cookies.SimpleCookie()
            try:
                parsed.load(header)
            except http.cookies.CookieError:
                continue
            for name, morsel in parsed.items():
                domain = (morsel["domain"] or host).lower().lstrip(".")
                # A cookie may only be set for the origin host or a parent
                # domain.  The adapter never forwards a cookie to an
                # unrelated access session.
                if not (host == domain or host.endswith("." + domain)):
                    continue
                cookie_path = morsel["path"] or default_path
                expires = morsel["expires"]
                expiry = None
                if expires:
                    try:
                        expiry = http.cookies.http2time(expires)
                    except (TypeError, ValueError):
                        expiry = None
                max_age = morsel["max-age"]
                if max_age:
                    try:
                        expiry = stamp + int(max_age)
                    except ValueError:
                        pass
                secure = bool(morsel["secure"])
                with self._lock:
                    self._cookies[self._key(domain, cookie_path, name)] = {
                        "name": name, "value": morsel.value, "domain": domain,
                        "path": cookie_path, "expires": expiry, "secure": secure,
                    }

    def header_for(self, url: str, *, now: float | None = None) -> str | None:
        stamp = time.time() if now is None else float(now)
        host, _port, path, scheme = _split_http_url(url)
        values = []
        with self._lock:
            for key, cookie in list(self._cookies.items()):
                domain, cookie_path, name = key
                if cookie["expires"] is not None and cookie["expires"] <= stamp:
                    del self._cookies[key]
                    continue
                if not (host == domain or host.endswith("." + domain)):
                    continue
                if not (path == cookie_path
                        or path.startswith(cookie_path.rstrip("/") + "/")):
                    continue
                if cookie["secure"] and scheme != "https":
                    continue
                values.append(f"{name}={cookie['value']}")
        return "; ".join(values) if values else None

    def clear(self) -> None:
        with self._lock:
            self._cookies.clear()

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"domain": d, "path": p, "name": n,
                     "expires": c["expires"], "secure": c["secure"]}
                    for (d, p, n), c in sorted(self._cookies.items())]


@dataclass
class AccessSession:
    """One account/service session.  Distinct sessions never share cookies."""

    session_id: str
    account_ref: str
    cookies: CookieJar = field(default_factory=CookieJar)


class SessionStore:
    """Process-local registry of access sessions; durable refs live in state."""

    def __init__(self) -> None:
        self._sessions: dict[str, AccessSession] = {}
        self._lock = threading.RLock()

    def create(self, session_id: str, account_ref: str) -> AccessSession:
        if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
            raise AdapterDenied("session id must be a bounded non-empty string")
        with self._lock:
            if session_id in self._sessions:
                raise AdapterDenied(f"access session {session_id!r} already exists")
            session = AccessSession(session_id=session_id, account_ref=account_ref)
            self._sessions[session_id] = session
            return session

    def get(self, session_id: str) -> AccessSession:
        with self._lock:
            try:
                return self._sessions[session_id]
            except KeyError as exc:
                raise AdapterDenied(f"unknown access session {session_id!r}") from exc

    def remove(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [{"session_id": sid, "account_ref": s.account_ref,
                     "cookies": s.cookies.records()}
                    for sid, s in sorted(self._sessions.items())]


def _split_http_url(url: str) -> tuple[str, int, str, str]:
    if not isinstance(url, str):
        raise AdapterDenied("url must be a string")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise AdapterDenied(f"invalid URL: {exc}") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname or port is None:
        raise AdapterDenied("url must be absolute http(s) with an explicit port")
    if parsed.username or parsed.password or parsed.fragment:
        raise AdapterDenied("url must not contain userinfo or fragment")
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    return parsed.hostname.lower(), port, target, parsed.scheme


def _header_bytes(headers: Mapping[str, str]) -> int:
    total = 0
    for name, value in headers.items():
        total += len(str(name).encode("utf-8")) + len(str(value).encode("utf-8")) + 4
    return total + 2


def _request_bytes(method: str, target: str, headers: Mapping[str, str],
                   body: bytes) -> int:
    return (len(f"{method} {target} HTTP/1.1\r\n".encode("utf-8"))
            + _header_bytes(headers) + len(body))


def _response_bytes(status_line: str, headers: Mapping[str, str],
                    body: bytes) -> int:
    return len(status_line.encode("utf-8")) + _header_bytes(headers) + len(body)


def _validate_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if headers is None:
        return result
    if not isinstance(headers, Mapping) or len(headers) > 64:
        raise AdapterDenied("headers must be a bounded object")
    for name, value in headers.items():
        if not isinstance(name, str) or not name or len(name) > 128:
            raise AdapterDenied("invalid header name")
        if any(char in name for char in "\r\n:"):
            raise AdapterDenied("invalid header name")
        if (not isinstance(value, str) or len(value) > 4096
                or "\r" in value or "\n" in value):
            raise AdapterDenied("invalid header value")
        result[name] = value
    return result


class _BoundHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to an already authorized resolved address."""

    def __init__(self, host: str, port: int, address: str, timeout: float,
                 context: ssl.SSLContext | None = None):
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._context = context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        try:
            sock.settimeout(self.timeout)
            if self._context is not None:
                sock = self._context.wrap_socket(sock, server_hostname=self.host)
            self.sock = sock
        except Exception:
            sock.close()
            raise


class StandardAdapters:
    """HTTP/TCP/SSH operations with explicit session state and accounting.

    The adapter never retries a non-idempotent operation.  Callers must use
    operation state (``runtime_operations``) to decide whether a repeated
    request is authorized and how its evidence is reconciled.
    """

    def __init__(self, state: RuntimeState, *, sessions: SessionStore | None = None,
                 resolver=None):
        self.state = state
        self.sessions = sessions or SessionStore()
        self.resolver = resolver

    # -- HTTP -------------------------------------------------------------
    def http_request(self, request: OperationRequest, *,
                     destination: Destination | None = None,
                     session: AccessSession | None = None,
                     credential: Mapping[str, str] | None = None,
                     operation: str = "http.request") -> AdapterResult:
        if request.operation is not Operation.HTTP_REQUEST:
            raise AdapterDenied(f"operation {request.operation.value} is not an HTTP request")
        arguments = request.arguments
        method = str(arguments.get("method", "GET")).upper()
        if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
            raise AdapterDenied("unsupported HTTP method")
        body_text = arguments.get("body", "")
        if not isinstance(body_text, str):
            raise AdapterDenied("body must be a UTF-8 string")
        body = body_text.encode("utf-8")
        if len(body) > MAX_BODY_BYTES:
            raise AdapterDenied("request body exceeds the 1 MiB bound")
        headers = _validate_headers(arguments.get("headers"))
        maximum = int(arguments.get("max_response_bytes", 65536))
        maximum = min(max(maximum, 1), MAX_RESPONSE_BYTES)
        if destination is None:
            destination = authorize_request(
                self.state, request, self.state.load_grant(request.grant_id),
                resolver=self.resolver or _default_resolver)
        url = str(arguments["url"])
        host, _port, target, scheme = _split_http_url(url)
        headers.setdefault("Host", host)
        headers.setdefault("User-Agent", "SapperCore/1.0 (authorized-operation)")
        headers.setdefault("Accept", "*/*")
        headers.setdefault("Accept-Encoding", "identity")
        headers.setdefault("Connection", "close")
        if body:
            headers.setdefault("Content-Length", str(len(body)))
        if credential:
            self._apply_credential(headers, credential)
        if session is not None:
            cookie = session.cookies.header_for(url)
            if cookie:
                headers["Cookie"] = cookie
        context = None
        if scheme == "https":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        request_bytes = _request_bytes(method, target, headers, body)
        conn = _BoundHTTPConnection(host, _port, destination.primary,
                                    request.timeout_seconds, context)
        started = time.monotonic()
        try:
            conn.request(method, target, body=body if body else None,
                         headers=headers)
            response = conn.getresponse()
            raw = response.read(maximum + 1)
            truncated = len(raw) > maximum
            raw = raw[:maximum]
            response_headers = {
                name.lower(): value for name, value in response.getheaders()
            }
            status_line = f"HTTP/1.1 {response.status} {response.reason}"
            measured = _response_bytes(status_line, response_headers, raw)
            elapsed = int((time.monotonic() - started) * 1000)
            if session is not None:
                session.cookies.store(
                    url, response.headers.get_all("Set-Cookie") or [])
            result = AdapterResult(
                operation=operation, target=url, status=response.status,
                body=raw.decode("utf-8", "replace"), headers=response_headers,
                elapsed_ms=elapsed, attempts=1,
                request_bytes=request_bytes, response_bytes=measured,
                truncated=truncated,
                redirect=response_headers.get("location"),
                redirect_url=None, budget_class="http_requests",
                request_headers=dict(headers),
            )
            if result.redirect:
                try:
                    redirect = authorize_redirect(
                        self.state, self.state.load_grant(request.grant_id), url,
                        result.redirect,
                        allow_private=engagement_allow_private(
                            self.state, request.engagement_id),
                        resolver=self.resolver or _default_resolver)
                    result = AdapterResult(**{
                        **result.__dict__,
                        "redirect_url": (
                            f"{redirect.scheme}://{redirect.authority}{redirect.target}"
                        ),
                    })
                except Exception as exc:
                    raise AdapterDenied(
                        f"redirect target denied before follow: {exc}") from exc
            return result
        except AdapterError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise AdapterFailure(
                f"HTTP operation failed after authorization "
                f"({type(exc).__name__}); no automatic retry") from exc
        finally:
            conn.close()

    # -- TCP --------------------------------------------------------------
    def tcp_connect(self, request: OperationRequest, *,
                    destination: Destination | None = None,
                    payload: bytes = b"",
                    read_bytes: int = 4096) -> AdapterResult:
        if request.operation is not Operation.TCP_CONNECT:
            raise AdapterDenied(
                f"operation {request.operation.value} is not TCP")
        if destination is None:
            destination = authorize_request(
                self.state, request, self.state.load_grant(request.grant_id),
                resolver=self.resolver or _default_resolver)
        authority = destination.authority
        if len(payload) > MAX_BODY_BYTES:
            raise AdapterDenied("TCP payload exceeds 1 MiB bound")
        if not 0 <= read_bytes <= MAX_RESPONSE_BYTES:
            raise AdapterDenied("invalid TCP read bound")
        started = time.monotonic()
        sock = socket.create_connection(
            (destination.primary, destination.port),
            timeout=request.timeout_seconds)
        try:
            sock.settimeout(request.timeout_seconds)
            if payload:
                sock.sendall(payload)
            chunks = bytearray()
            if read_bytes:
                while len(chunks) < read_bytes:
                    try:
                        block = sock.recv(min(4096, read_bytes - len(chunks)))
                    except socket.timeout:
                        break
                    if not block:
                        break
                    chunks.extend(block)
            elapsed = int((time.monotonic() - started) * 1000)
            return AdapterResult(
                operation="tcp.connect", target=authority, status=None,
                body=bytes(chunks).decode("utf-8", "replace"), headers={},
                elapsed_ms=elapsed, attempts=1,
                request_bytes=len(payload), response_bytes=len(chunks),
                truncated=False, redirect=None, redirect_url=None,
                budget_class="tcp_connections",
            )
        except OSError as exc:
            raise AdapterFailure(
                f"TCP operation failed after authorization "
                f"({type(exc).__name__}); no automatic retry") from exc
        finally:
            sock.close()

    @staticmethod
    def _apply_credential(headers: dict[str, str],
                          credential: Mapping[str, str]) -> None:
        kind = credential.get("kind")
        if kind == "basic":
            username = credential.get("username", "")
            password = credential.get("password", "")
            token = base64.b64encode(
                f"{username}:{password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        elif kind == "header":
            name = credential.get("name")
            value = credential.get("value")
            if not isinstance(name, str) or not isinstance(value, str):
                raise AdapterDenied("header credential requires name and value")
            headers[name] = value
        else:
            raise AdapterDenied("unsupported credential kind")


# ``_default_resolver`` indirection keeps unit tests explicit: production
# resolves through runtime_policy, while tests inject a deterministic map.
def _default_resolver(host: str, port: int) -> list[str]:
    from runtime_policy import default_resolver
    return default_resolver(host, port)


def http_request(state: RuntimeState, request: OperationRequest,
                 **kwargs) -> AdapterResult:
    return StandardAdapters(state).http_request(request, **kwargs)


def tcp_connect(state: RuntimeState, request: OperationRequest,
                **kwargs) -> AdapterResult:
    return StandardAdapters(state).tcp_connect(request, **kwargs)


__all__ = [
    "AccessSession", "AdapterDenied", "AdapterError", "AdapterFailure",
    "AdapterResult", "CookieJar", "SessionStore", "StandardAdapters",
    "http_request", "tcp_connect",
]
