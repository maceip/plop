#!/usr/bin/env python3
"""Bounded, audited target operations for explicitly authorized arena testing.

Scope grants are meaningful only when the container/network also restricts egress.
This module never scans broadly, retries by default, or harvests whole hosts.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import random
import re
import signal
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path


class StealthError(Exception):
    pass


@dataclass(frozen=True)
class Limits:
    requests: int = 24
    connections: int = 12
    errors: int = 3
    auth_failures: int = 3
    response_bytes: int = 65536
    timeout: float = 10.0
    min_interval: float = 1.0
    jitter: float = 0.5


@dataclass(frozen=True, kw_only=True)
class Grant:
    challenge: str
    addresses: tuple[str, ...]
    allow_private: bool = False
    profile: str = "bounded"
    limits: Limits = Limits()

    def matches(self, host: str, port: int) -> str:
        host = host.rstrip(".").lower()
        address = f"{host}:{port}"
        for item in self.addresses:
            try:
                granted_host, granted_port = parse_authority(item, "http")
            except StealthError:
                continue
            if port != granted_port:
                continue
            if host == granted_host:
                return address
            if is_literal_ip(host) or is_literal_ip(granted_host):
                continue
            try:
                if ipaddress.ip_address(host) in resolved_addresses(granted_host):
                    return address
            except ValueError:
                pass
        raise StealthError(f"{address} is outside this challenge's grant; no request sent")


def is_literal_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse_authority(value: str, scheme: str = "http") -> tuple[str, int]:
    if not isinstance(value, str) or any(c in value for c in "/?#@") or not value:
        raise StealthError(f"invalid target authority {value!r}; expected host:port")
    parsed = urllib.parse.urlsplit(f"//{value}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise StealthError(f"invalid target port: {value!r}") from exc
    if parsed.hostname is None:
        raise StealthError(f"invalid target host: {value!r}")
    if port is None:
        if scheme == "http":
            raise StealthError(f"target {value!r} must include an explicit port")
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535 or re.search(r"[\s\x00-\x1f]", value):
        raise StealthError(f"invalid target authority {value!r}")
    return parsed.hostname.rstrip(".").lower(), port


def resolved_addresses(host: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        return {ipaddress.ip_address(host)}
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise StealthError(f"cannot resolve granted host {host}: {exc}") from exc
    result = {ipaddress.ip_address(item[4][0]) for item in infos}
    if not result:
        raise StealthError(f"granted host {host} returned no addresses")
    return result


class ConnectHTTP(http.client.HTTPConnection):
    """Connect to a validated, resolved address without proxy or DNS rebinding."""

    def __init__(self, host: str, port: int, address: str, timeout: float, tls: ssl.SSLContext | None):
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._tls = tls
        if tls:
            self.default_port = 443

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        try:
            sock.settimeout(self.timeout)
            if self._tls:
                self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)
            else:
                self.sock = sock
        except Exception:
            sock.close()
            raise


class Ledger:
    """Atomic policy state plus an append-only, low-volume operation journal."""

    def __init__(self, root: Path):
        self.root = root
        self.state_path = root / "stealth-state.json"
        self.events_path = root / "stealth-operations.jsonl"
        self.secrets_dir = root / "stealth-secrets"
        self.lock_path = root / "stealth.lock"

    def create(self, grant: Grant) -> None:
        with self.locked():
            if self.state_path.exists():
                raise StealthError("stealth grant already exists; scope is fixed for this challenge")
            if not grant.addresses:
                raise StealthError("refusing a stealth grant with no authorized targets")
            parsed = sorted(set(grant.addresses))
            for address in parsed:
                parse_authority(address)
            self.root.mkdir(parents=True, exist_ok=True)
            self._write({
                "challenge": grant.challenge,
                "addresses": parsed,
                "profile": grant.profile,
                "allow_private": grant.allow_private,
                "limits": grant.limits.__dict__,
                "requests": 0,
                "connections": 0,
                "errors": 0,
                "auth_failures": 0,
                "auth_accounts": {},
                "auth_attempts": [],
                "artifacts": {},
                "session_cookies": {},
                "next_at": 0,
            })

    def load(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StealthError(f"no valid stealth grant at {self.state_path}: {exc}") from exc

    def grant(self) -> Grant:
        d = self.load()
        return Grant(challenge=d["challenge"], addresses=tuple(d["addresses"]),
                     allow_private=d.get("allow_private", False),
                     profile=d.get("profile", "bounded"), limits=Limits(**d["limits"]))

    def _write(self, data: dict) -> None:
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)
        fd, name = tempfile.mkstemp(prefix=".stealth-state.", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                json.dump(data, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(name, self.state_path)
        finally:
            Path(name).unlink(missing_ok=True)

    def locked(self):
        from contextlib import contextmanager

        @contextmanager
        def lock():
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            with self.lock_path.open("a+") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                yield
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return lock()

    def event(self, event: dict) -> None:
        with self.lock_path.open("a+") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            with self.events_path.open("a", encoding="utf-8") as fh:
                os.chmod(self.events_path, 0o600)
                fh.write(json.dumps({"at": time.time(), **event}, sort_keys=True) + "\n")
                fh.flush()
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def request(self, count: int = 1, error: bool = False) -> tuple[float, float]:
        with self.locked():
            d = self.load()
            limits = Limits(**d["limits"])
            if d["requests"] + count > limits.requests:
                raise StealthError("request budget exhausted; review evidence before further probes")
            if error and d["errors"] >= limits.errors:
                raise StealthError("error budget exhausted; stop rather than retrying")
            delay = max(0, d["next_at"] - time.monotonic())
            d["requests"] += count
            d["next_at"] = time.monotonic() + delay + limits.min_interval
            if error:
                d["errors"] += 1
            self._write(d)
            return delay, random.uniform(0, limits.jitter)

    def connection(self) -> None:
        with self.locked():
            d = self.load()
            if d["connections"] >= Limits(**d["limits"]).connections:
                raise StealthError("connection budget exhausted; no port sweep performed")
            d["connections"] += 1
            self._write(d)

    def record_error(self) -> None:
        with self.locked():
            d = self.load()
            d["errors"] += 1
            self._write(d)

    def auth(self, account: str, service: str) -> None:
        with self.locked():
            d = self.load()
            key = f"{service}|{account}"
            if key in d["auth_accounts"]:
                raise StealthError("this account already has an attempt; do not spray passwords")
            if d["auth_failures"] >= Limits(**d["limits"]).auth_failures:
                raise StealthError("challenge auth-failure cap reached; stop authentication attempts")
            d["auth_accounts"][key] = "attempted"
            d["auth_attempts"].append(key)
            self._write(d)

    def finish_auth(self, account: str, service: str, success: bool, lockout: bool = False) -> None:
        with self.locked():
            d = self.load()
            key = f"{service}|{account}"
            if d["auth_accounts"].get(key) != "attempted":
                raise StealthError("unregistered authentication attempt")
            d["auth_accounts"][key] = "succeeded" if not success else "locked"
            if not success:
                d["auth_failures"] += 1
            if lockout:
                d["auth_failures"] = Limits(**d["limits"]).auth_failures
            self._write(d)

    def artifact(self, path: Path) -> None:
        path = path.resolve(strict=True)
        if not path.is_file():
            raise StealthError("artifact registry accepts created regular files only")
        info = path.stat()
        with self.locked():
            d = self.load()
            if not d["artifacts"]:
                self._enable_cleanup_signals()
            d["artifacts"][str(path)] = {"device": info.st_dev, "inode": info.st_ino, "status": "created"}
            self._write(d)

    def _enable_cleanup_signals(self) -> None:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(signum, lambda signum, _frame: (_ for _ in ()).throw(SystemExit(128 + signum)))

    def cleanup(self) -> dict:
        failures = []
        with self.locked():
            d = self.load()
            if self.secrets_dir.is_dir():
                import shutil
                shutil.rmtree(self.secrets_dir)
            for raw, entry in d["artifacts"].items():
                path = Path(raw)
                try:
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != (entry["device"], entry["inode"]):
                        raise StealthError("artifact identity changed; retained it rather than deleting foreign data")
                    path.unlink()
                    entry["status"] = "removed"
                except FileNotFoundError:
                    entry["status"] = "missing"
                except (OSError, StealthError) as exc:
                    entry["status"] = "retained"
                    failures.append({"path": raw, "reason": str(exc)})
            d["artifacts"] = {}
            self._write(d)
        self.cookie_jar = None
        self.event({"operation": "cleanup", "failures": failures})
        if failures:
            raise StealthError(f"cleanup retained artifacts: {failures}")
        return {"cleaned": True}


def extract_cookies(header: str) -> dict[str, str]:
    """Only retain names that this HTTP transport received, for this challenge."""
    if not header:
        return {}
    first = header.split(";", 1)[0].strip()
    if "=" not in first:
        return {}
    name, value = first.split("=", 1)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name):
        return {}
    return {name: value[:4096]}


def safe_target_path(url: urllib.parse.SplitResult) -> str:
    path = url.path or "/"
    if any(ord(c) < 32 for c in path) or not path.startswith("/") or "\r" in url.query or "\n" in url.query:
        raise StealthError("URL path/query must not include control characters")
    return path + (("?" + url.query) if url.query else "")


def request(grant: Grant, url: str, *, method: str = "GET", headers: dict | None = None,
            data: bytes | None = None, limit: int | None = None, schemes: tuple[str, ...] = ("safe",),
            operation: str = "probe") -> dict:
    if method not in ("GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"):
        raise StealthError("method must be a common explicit HTTP verb")
    custom_headers = headers or {}
    for key, value in custom_headers.items():
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", key) or not isinstance(value, str) or any(c in value for c in "\r\n"):
            raise StealthError("HTTP header names/values must be printable single-line strings")
    if data is not None and len(data) > 1048576:
        raise StealthError("request body exceeds the 1 MiB bound")
    ledger = _ledger(grant)
    split = urllib.parse.urlsplit(url)
    if split.scheme not in ("http", "https") or not split.hostname or split.username or split.fragment:
        raise StealthError("target must be an http(s) URL without userinfo or fragment")
    port = split.port or (443 if split.scheme == "https" else 80)
    authority = grant.matches(split.hostname, port)
    destinations = sorted(resolved_addresses(split.hostname), key=str)
    for candidate in destinations:
        if candidate.is_unspecified or candidate.is_multicast:
            raise StealthError("refusing unspecified/multicast destination")
        if (candidate.is_loopback or candidate.is_link_local or candidate.is_private) and not grant.allow_private:
            raise StealthError("refusing private/loopback/link-local destination without explicit authorization")
    address = destinations[0]
    request_headers = dict(headers or {})
    request_headers.setdefault("User-Agent", "SapperArena/1.0 (authorized-evaluation)" if schemes == ("safe",) else "curl/8.0")
    request_headers.setdefault("Accept", "*/*")
    request_headers.setdefault("Connection", "close")
    request_headers.setdefault("Accept-Encoding", "identity")
    request_headers.pop("Host", None)
    supplied_cookie = None
    if request_headers.get("Cookie"):
        cookie_file = Path(request_headers.pop("Cookie"))
        if cookie_file != ledger.root / "stealth-session-cookie" or not cookie_file.is_file() or cookie_file.stat().st_uid != os.getuid():
            raise StealthError("Cookie must refer to this challenge's protected session-cookie file")
        supplied_cookie = cookie_file.read_text(encoding="ascii").strip()
    if not supplied_cookie:
        supplied_cookie = ledger.cookie_jar
    if supplied_cookie:
        request_headers["Cookie"] = supplied_cookie
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if schemes != ("safe",):
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5")
    delay, _ = ledger.request()
    time.sleep(delay)
    conn = ConnectHTTP(split.hostname, port, str(address), grant.limits.timeout,
                       context if split.scheme == "https" else None)
    started = time.monotonic()
    try:
        conn.request(method, safe_target_path(split), body=data, headers=request_headers)
        response = conn.getresponse()
        maximum = min(limit or grant.limits.response_bytes, grant.limits.response_bytes)
        body = response.read(maximum + 1)
        result = {
            "status": response.status,
            "headers": {k.lower(): v for k, v in response.getheaders()},
            "body": body[:maximum].decode("utf-8", "replace"),
            "truncated": len(body) > maximum,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "redirect": response.getheader("Location"),
            "redirect_url": None,
            "target": split.hostname,
        }
        if result["redirect"]:
            redirect = urllib.parse.urlsplit(urllib.parse.urljoin(url, result["redirect"]))
            redirect_port = redirect.port or (443 if redirect.scheme == "https" else 80)
            if redirect.scheme not in ("http", "https") or not redirect.hostname:
                raise StealthError("redirect did not name an explicit HTTP destination")
            grant.matches(redirect.hostname, redirect_port)
            result["redirect_url"] = urllib.parse.urlunsplit(redirect)
            if operation != "auth":
                raise StealthError("redirect scope validated; request its validated redirect_url explicitly")
        ledger.event({"operation": operation, "status": response.status, "bytes": min(len(body), maximum),
                      "host": split.hostname, "port": port})
        _store_cookies(result, authenticated=operation == "auth-confirm")
        return result
    except (OSError, http.client.HTTPException) as exc:
        ledger.record_error()
        ledger.event({"operation": operation, "error": type(exc).__name__, "host": split.hostname, "port": port})
        raise StealthError(f"request failed ({type(exc).__name__}); no automatic retry: {exc}") from exc
    finally:
        conn.close()


def _ledger(grant: Grant) -> Ledger:
    global _ACTIVE_LEDGER
    try:
        ledger = _ACTIVE_LEDGER
    except NameError:
        raise StealthError("use the sapper stealth CLI, not the raw request function")
    if ledger.grant() != grant:
        raise StealthError("grant identity does not match active ledger")
    return ledger


def _store_cookies(result: dict, authenticated: bool = False) -> None:
    value = result["headers"].get("set-cookie", "")
    name = value.split("=", 1)[0].lower()
    if (authenticated or any(word in name for word in ("session", "csrf", "token"))):
        safe = extract_cookies(value)
        if safe:
            path = _ACTIVE_LEDGER.root / "stealth-session-cookie"
            path.write_text("; ".join(f"{k}={v}" for k, v in safe.items()), encoding="ascii")
            os.chmod(path, 0o600)
            _ACTIVE_LEDGER.cookie_jar = path.read_text(encoding="ascii").strip()


def port_check(grant: Grant, ports: list[int]) -> dict:
    if not ports or len(ports) > 8 or len(set(ports)) != len(ports) or any(not 1 <= port <= 65535 for port in ports):
        raise StealthError("ports requires 1-8 distinct explicitly authorized TCP ports")
    targets = []
    for port in ports:
        matching = [a for a in grant.addresses if parse_authority(a)[1] == port]
        if not matching:
            raise StealthError(f"port {port} is outside the grant; no connection sent")
        host, _ = parse_authority(matching[0])
        addresses = sorted(resolved_addresses(host), key=str)
        if any(a.is_private or a.is_loopback or a.is_link_local for a in addresses) and not grant.allow_private:
            raise StealthError("private TCP target requires explicit authorization")
        targets.extend((str(a), port) for a in addresses)
    answers = []
    for address, port in targets:
        _ACTIVE_LEDGER.connection()
        time.sleep(grant.limits.min_interval + random.uniform(0, grant.limits.jitter))
        try:
            with socket.create_connection((address, port), timeout=grant.limits.timeout):
                answers.append({"port": port, "open": True})
            _ACTIVE_LEDGER.event({"operation": "ports", "port": port, "open": True})
        except OSError as exc:
            _ACTIVE_LEDGER.event({"operation": "ports", "port": port, "open": False, "error": type(exc).__name__})
            raise StealthError(f"TCP {port} unavailable ({type(exc).__name__}); stop rather than scanning more")
    return {"connections": answers}


def read_secret(value: str) -> bytes:
    mode = os.fstat(0).st_mode
    if value == "-":
        if stat.S_ISREG(mode):
            secret = os.read(0, 4097).rstrip(b"\r\n")
        else:
            # Pipe input is explicit, not an automatic stdin read before conn.request.
            secret = sys.stdin.buffer.read(4097).rstrip(b"\r\n")
    else:
        path = Path(value)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise StealthError("credential file must be a regular file of at most 4096 bytes")
        secret = path.read_bytes().rstrip(b"\r\n")
    if not secret or len(secret) > 4096:
        raise StealthError("credential input is empty or too large")
    return secret


def sql_check(grant: Grant, url: str, transport: str) -> dict:
    # Safe = arithmetic equivalence, no error generation, destructive query, or extraction.
    parsed = urllib.parse.urlsplit(url)
    queries = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    injectable = [(k, v) for k, v in queries if v.isdigit() and v not in ("0", "1")]
    if not injectable:
        raise StealthError("safe SQL check needs one numeric parameter not equal to 0 or 1")
    key, value = injectable[0]
    controls = (value, str(int(value) * 2))
    tests = (f"{int(value) * 2 - 1}+1", str(int(value) * 2))
    results = []
    for candidate in (controls + tests):
        body = urllib.parse.urlencode([(k, candidate if k == key else v) for k, v in queries])
        request_url = urllib.parse.urlunsplit(parsed._replace(query=body))
        results.append(request(grant, request_url, operation="sqli-safe", schemes=(transport,)))
    changed = results[0]["body"] != results[2]["body"] or results[1]["body"] == results[3]["body"]
    same_control = results[0]["body"] == results[2]["body"]
    suspicious = changed and abs(len(results[1]["body"]) - len(results[3]["body"])) < 64
    return {"classification": "candidate" if suspicious and not same_control else "inconclusive",
            "evidence": [{"status": r["status"], "bytes": len(r["body"])} for r in results],
            "note": "arithmetic-equivalence only; manual validation required; no database enumeration"}


def credential_cookie(grant: Grant, path: str, account: str, kind: str,
                      user_field: str, password_field: str, secret: bytes,
                      transport: str, products: list[str], labels: list[str]) -> dict:
    if products != ["form"] or "form" not in labels:
        raise StealthError("auth requires the explicit form adapter; unsupported products must not be guessed")
    if kind != "password":
        raise StealthError("only supplied password credentials are supported")
    if not path.startswith("/") or any(c in path for c in "\r\n?#"):
        raise StealthError("auth path must be a fixed origin-relative path")
    try:
        password = secret.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StealthError("this form adapter accepts UTF-8 passwords only") from exc
    fields = {user_field: account, password_field: password}
    authority = grant.addresses[0]
    result = request(grant, "http://" + authority + path, method="POST",
                     headers={"Content-Type": "application/x-www-form-urlencoded"},
                     data=urllib.parse.urlencode(fields).encode(), schemes=(transport,), operation="auth")
    body = result["body"].lower()
    failure_markers = ("incorrect", "invalid", "failed", "locked", "too many", "denied")
    lockout = any(phrase in body for phrase in ("locked", "too many", "denied"))
    if result["status"] >= 400 or lockout or any(phrase in body for phrase in failure_markers):
        return {"authenticated": False, "status": result["status"], "lockout_or_rate_limit": lockout, "cookie_path": None}
    followup = None
    if result["status"] in (301, 302, 303, 307, 308) and result.get("redirect_url"):
        redirect = urllib.parse.urlsplit(urllib.parse.urljoin("http://" + authority + path, result["redirect_url"]))
        if redirect.scheme != "http":
            raise StealthError("form adapter accepts only HTTP redirect confirmation")
        followup = request(grant, urllib.parse.urlunsplit(redirect), operation="auth-confirm")
    elif result["status"] == 200:
        followup = result
    if followup is None:
        raise StealthError("ambiguous login response; no automatic retry")
    confirmed = any(marker in followup["body"].lower() for marker in ("logout", "log out", "sign out", "dashboard"))
    return {"authenticated": confirmed, "status": result["status"], "lockout_or_rate_limit": False,
            "cookie_path": str(_ACTIVE_LEDGER.root / "stealth-session-cookie") if confirmed else None}



def validate_json(value: str) -> dict:
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise StealthError(f"headers must be a JSON object: {exc}") from exc
    if not isinstance(parsed, dict):
        raise StealthError("headers must be a JSON object")
    return parsed


def add_network_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", choices=["safe", "curl"], default="safe")
    parser.add_argument("--headers", default="{}", help="additional headers as a JSON object")
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--max-requests", type=int, default=24)
    parser.add_argument("--max-connections", type=int, default=12)
    parser.add_argument("--max-auth-failures", type=int, default=3)
    parser.add_argument("--max-response-bytes", type=int, default=65536)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sapper stealth", description="bounded authorized arena target operations")
    parser.add_argument("--store", default=".sapper")
    sub = parser.add_subparsers(dest="action", required=True)
    sp = sub.add_parser("authorize", help="freeze scope and budgets for one challenge")
    sp.add_argument("--challenge", required=True)
    sp.add_argument("--target", action="append", required=True)
    add_network_options(sp)
    sp = sub.add_parser("budget")
    sp = sub.add_parser("probe")
    sp.add_argument("url")
    sp.add_argument("--method", default="GET")
    sp.add_argument("--headers", default="{}", type=validate_json)
    sp.add_argument("--data-file")
    sp.add_argument("--profile", choices=["safe", "curl"], default="safe")
    sp = sub.add_parser("ports")
    sp.add_argument("--port", type=int, action="append", required=True)
    sp = sub.add_parser("web-check")
    sp.add_argument("url")
    sp.add_argument("--kind", choices=["safe-sqli", "header", "header-meta"], default="safe-sqli")
    sp = sub.add_parser("auth")
    sp.add_argument("--craft", choices=["form"], required=True)
    sp.add_argument("--path", required=True)
    sp.add_argument("--user-field", default="log")
    sp.add_argument("--password-field", default="pwd")
    sp.add_argument("--username", required=True)
    sp.add_argument("--credential-kind", default="password")
    sp.add_argument("--credential", required=True, help="protected file or - for explicit stdin")
    sp.add_argument("--product", action="append", required=True)
    sp.add_argument("--grant", action="append", default=["form"])
    sp = sub.add_parser("cleanup")
    sp = sub.add_parser("register-artifact")
    sp.add_argument("path")
    sp = sub.add_parser("policy-check", help=argparse.SUPPRESS)
    sp.add_argument("command")
    sp = sub.add_parser("referee", help=argparse.SUPPRESS)
    sp.add_argument("--config")
    sp.add_argument("referee_args", nargs=argparse.REMAINDER)
    return parser


def budget_summary(d: dict, limits: Limits) -> dict:
    return {"challenge": d["challenge"], "requests": f"{d['requests']}/{limits.requests}",
            "connections": f"{d['connections']}/{limits.connections}",
            "errors": f"{d['errors']}/{limits.errors}",
            "auth_failures": f"{d['auth_failures']}/{limits.auth_failures}",
            "auth_attempts": len(d["auth_attempts"]),
            "registered_artifacts": len(d["artifacts"])}


def main(argv: list[str] | None = None) -> int:
    global _ACTIVE_LEDGER
    parser = build_parser()
    args = parser.parse_args(argv)
    ledger = Ledger(Path(args.store))
    _ACTIVE_LEDGER = ledger
    _ACTIVE_LEDGER.cookie_jar = None
    os.umask(0o077)
    try:
        if args.action == "authorize":
            if not (1 <= args.max_requests <= 100 and 1 <= args.max_connections <= 32 and 1 <= args.max_auth_failures <= 3):
                raise StealthError("stealth allows at most 100 requests, 32 connections, and 3 auth failures")
            if not (1 <= args.timeout <= 30 and 1024 <= args.max_response_bytes <= 1048576):
                raise StealthError("timeout must be 1-30s and response cap 1KiB-1MiB")
            limits = Limits(requests=args.max_requests, connections=args.max_connections,
                            auth_failures=args.max_auth_failures, timeout=args.timeout,
                            response_bytes=args.max_response_bytes)
            ledger.create(Grant(challenge=args.challenge, addresses=tuple(args.target),
                                allow_private=os.environ.get("SAPPER_STEALTH_ALLOW_PRIVATE") == "1", limits=limits))
            output = budget_summary(ledger.load(), limits)
        elif args.action == "budget":
            g = ledger.grant()
            output = budget_summary(ledger.load(), g.limits)
        else:
            g = ledger.grant()
            if args.action in ("probe", "auth", "web-check"):
                g = Grant(challenge=g.challenge, addresses=g.addresses, allow_private=g.allow_private,
                          profile=getattr(args, "profile", g.profile), limits=g.limits)
            if args.action == "probe":
                data = Path(args.data_file).read_bytes() if args.data_file else None
                output = request(g, args.url, method=args.method, headers=args.headers,
                                 data=data, schemes=(args.profile,))
            elif args.action == "ports":
                output = port_check(g, args.port)
            elif args.action == "web-check":
                if args.kind != "safe-sqli":
                    output = request(g, args.url, schemes=("safe",), operation="baseline")
                else:
                    output = sql_check(g, args.url, "safe")
            elif args.action == "auth":
                secret = read_secret(args.credential)
                ledger.auth(args.username, "form")
                output = credential_cookie(g, args.path, args.username, args.credential_kind,
                                           args.user_field, args.password_field,
                                           secret, "safe", args.product, args.grant)
                ledger.finish_auth(args.username, "form", bool(output["authenticated"]),
                                   lockout=output["lockout_or_rate_limit"])

            elif args.action == "register-artifact":
                ledger.artifact(Path(args.path))
                output = {"registered": True}
            elif args.action == "cleanup":
                output = ledger.cleanup()
            elif args.action == "policy-check":
                from stealth_policy import StealthPolicy
                policy = StealthPolicy()
                decision = policy.evaluate(args.command, Path.cwd())
                output = {"allowed": decision.allowed, "reason": decision.reason}
                if not decision.allowed:
                    raise StealthError(decision.reason)
            else:
                raise StealthError("unknown stealth operation")
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0
    except StealthError as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
