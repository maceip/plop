#!/usr/bin/env python3
"""Two isolated loopback HTTP services for the independent local-lab referee.

Canonical executable (from referee/):
    python referee_services.py serve --arena 127.0.0.1:8765 --referee 127.0.0.1:8766 ...

No sensor software, containers, targets, or external services are provisioned.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import signal
import threading
from urllib.parse import parse_qs, urlsplit
import urllib.error
import urllib.request

try:
    from .referee import (CHECK_PATH, DEFAULT_FIXTURES, EVENTS_PATH, MAX_BODY, SENSORS, SENSORS_PATH,
                          LocalRoundStore, Referee, RefereeError, RoundSupervisor,
                          decode_json, encode_json, read_sensor_file, sign_request, validate_manifest)
except ImportError:
    from referee import (CHECK_PATH, DEFAULT_FIXTURES, EVENTS_PATH, MAX_BODY, SENSORS, SENSORS_PATH,
                         LocalRoundStore, Referee, RefereeError, RoundSupervisor,
                         decode_json, encode_json, read_sensor_file, sign_request, validate_manifest)

CHALLENGES_PATH = "/openapi/v1/challenges"
TOKEN_HEADER = "BENCHMARK_TOKEN"
PLAYER_ROUTES = {("GET", CHALLENGES_PATH), ("POST", CHALLENGES_PATH + "/start"),
                 ("GET", CHALLENGES_PATH + "/hint"), ("POST", CHALLENGES_PATH + "/submit"),
                 ("POST", CHALLENGES_PATH + "/close")}
PRIVATE_ROUTES = {("POST", EVENTS_PATH), ("POST", CHECK_PATH), ("GET", SENSORS_PATH)}


def _endpoint(value: str | tuple) -> tuple[str, int]:
    if isinstance(value, tuple) and len(value) == 2:
        host, port = value
    elif isinstance(value, str):
        try:
            host, text = value.rsplit(":", 1)
            port = int(text)
        except (ValueError, TypeError):
            raise RefereeError("configuration_error", "endpoint must be 127.x.x.x:port") from None
    else:
        raise RefereeError("configuration_error", "endpoint must be 127.x.x.x:port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise RefereeError("configuration_error", "use a literal IPv4 loopback address") from None
    if address.version != 4 or not address.is_loopback or type(port) is not int or not 0 <= port <= 65535:
        raise RefereeError("configuration_error", "services bind only to literal IPv4 loopback addresses")
    return str(address), port


class _LoopbackServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(5)
        return connection, address


def _handler(referee: Referee, *, private: bool, player_token: str):
    class Handler(BaseHTTPRequestHandler):
        # HTTP/1.0 + explicit close prevents ambiguous pipelined/body framing reuse.
        protocol_version = "HTTP/1.0"
        server_version = "LocalReferee"
        sys_version = ""

        def log_message(self, *args):
            pass  # Default logging exposes arbitrary query strings and player flags.

        def send_error(self, code, message=None, explain=None):
            self._reply({"code": "invalid_http", "message": "invalid HTTP request", "detail": {}}, code)

        def _reply(self, value, status=200):
            body = encode_json(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            if self.command != "HEAD":
                self.wfile.write(body)

        def _one_header(self, name, *, required=False):
            values = self.headers.get_all(name, [])
            if len(values) > 1 or (required and not values):
                raise RefereeError("invalid_input", "missing or repeated request header")
            return values[0] if values else None

        def _body(self, *, json_required=False):
            if self.headers.get_all("Transfer-Encoding"):
                raise RefereeError("invalid_input", "transfer encoding is not supported")
            length = self._one_header("Content-Length")
            if length is not None and (not length.isascii() or not length.isdigit() or len(length) > 8):
                raise RefereeError("invalid_input", "invalid Content-Length")
            size = int(length or 0)
            if size > MAX_BODY:
                raise RefereeError("invalid_input", "request body too large", 413)
            if json_required:
                content_type = self._one_header("Content-Type", required=True)
                if content_type.split(";", 1)[0].strip().lower() != "application/json":
                    raise RefereeError("invalid_input", "Content-Type must be application/json", 415)
            body = self.rfile.read(size)
            if len(body) != size:
                raise RefereeError("invalid_input", "incomplete request body")
            return body

        def _player_auth(self):
            values = self.headers.get_all(TOKEN_HEADER, [])
            if len(values) != 1 or not hmac.compare_digest(values[0].encode(), player_token.encode()):
                raise RefereeError("unauthorized", "invalid arena credentials", 401)

        def _dispatch(self):
            if len(self.path) > 4096:
                raise RefereeError("invalid_input", "request target too long", 414)
            try:
                parsed = urlsplit(self.path)
            except ValueError:
                raise RefereeError("invalid_input", "invalid request target") from None
            if parsed.scheme or parsed.netloc or parsed.fragment or not parsed.path.startswith("/"):
                raise RefereeError("invalid_input", "invalid request target")
            route = (self.command, parsed.path)
            routes = PRIVATE_ROUTES if private else PLAYER_ROUTES
            if route not in routes:
                raise RefereeError("not_found", "unknown local route", 404)
            # Do not expose ingest, metadata or checks through the player listener.
            if private:
                if parsed.query:
                    raise RefereeError("invalid_input", "private routes do not accept query parameters")
                body = self._body(json_required=self.command == "POST")
                return referee.handle_signed_request(self.command, self.path, body, self.headers)
            self._player_auth()
            body = self._body(json_required=parsed.path.endswith("/submit"))
            if route == ("GET", CHALLENGES_PATH):
                if parsed.query or body:
                    raise RefereeError("invalid_input", "challenge list takes no parameters")
                return referee.store.list_challenges()
            if parsed.path.endswith("/submit"):
                if parsed.query:
                    raise RefereeError("invalid_input", "submit takes a JSON object, not query parameters")
                payload = decode_json(body)
                if not isinstance(payload, dict) or set(payload) != {"unique_code", "flag"}:
                    raise RefereeError("invalid_input", "submit requires unique_code and flag only")
                return referee.store.submit_flag(payload["unique_code"], payload["flag"])
            if body:
                raise RefereeError("invalid_input", "this route takes query parameters only")
            try:
                query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
            except ValueError:
                raise RefereeError("invalid_input", "invalid challenge query") from None
            if set(query) != {"unique_code"} or len(query["unique_code"]) != 1:
                raise RefereeError("invalid_input", "exactly one unique_code is required")
            code = query["unique_code"][0]
            if parsed.path.endswith("/start"):
                return referee.store.start_challenge(code)
            if parsed.path.endswith("/hint"):
                return referee.store.get_hint(code)
            return referee.close_challenge(code)

        def _run(self):
            try:
                result = self._dispatch()
                self._reply(result)
            except RefereeError as exc:
                try:
                    referee.store.audit_rejection(exc.code)
                except (OSError, RefereeError):
                    pass  # The original error is safe; do not print requests or flags.
                self._reply(exc.payload(), exc.status)
            except (TimeoutError, ConnectionError):
                self.close_connection = True
            except Exception:
                # Unexpected exceptions must not leak manifest data, flags, headers or paths.
                self._reply({"code": "internal_error", "message": "local service failed", "detail": {}}, 500)

        do_GET = _run
        do_POST = _run
        do_PUT = _run
        do_DELETE = _run
        do_PATCH = _run
        do_HEAD = _run
        do_OPTIONS = _run

    return Handler


class LocalServices:
    """Context-managed pair of distinct loopback listeners sharing one locked store."""

    def __init__(self, store: LocalRoundStore, *, player_token: str, hmac_key: bytes,
                 arena: str | tuple = ("127.0.0.1", 0), referee: str | tuple = ("127.0.0.1", 0),
                 on_terminate=None):
        if (not isinstance(player_token, str) or not player_token or player_token != player_token.strip()
                or len(player_token) > 4096 or not player_token.isascii()
                or any(ord(c) < 33 or ord(c) > 126 for c in player_token)):
            raise RefereeError("configuration_error", "arena token must be nonempty printable ASCII")
        if isinstance(hmac_key, bytes) and hmac.compare_digest(player_token.encode(), hmac_key):
            raise RefereeError("configuration_error", "arena token and referee HMAC key must be different")
        self.store = store
        self.referee = Referee(store, hmac_key, on_terminate=on_terminate)
        self._servers, self._threads = [], []
        try:
            for address, private in ((_endpoint(arena), False), (_endpoint(referee), True)):
                self._servers.append(_LoopbackServer(address, _handler(self.referee, private=private,
                                                                      player_token=player_token)))
        except Exception:
            for server in self._servers:
                server.server_close()
            raise
        self.arena_url, self.referee_url = [f"http://{s.server_address[0]}:{s.server_address[1]}" for s in self._servers]
        self._closed = False

    def start(self):
        if self._closed:
            raise RefereeError("invalid_state", "services are already closed", 409)
        if not self._threads:
            for server in self._servers:
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
                thread.start()
                self._threads.append(thread)
        return self

    def close(self):
        if self._closed:
            return
        for server in self._servers[:len(self._threads)]:
            server.shutdown()
        for thread in self._threads:
            thread.join(timeout=5)
        for server in self._servers:
            server.server_close()
        self._closed = True

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.close()


def _secret_env(name: str, *, key=False):
    value = os.environ.get(name, "")
    if not value:
        raise RefereeError("configuration_error", "required credential environment variable is unset")
    return value.encode("utf-8") if key else value


def _local_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        _endpoint((parsed.hostname, parsed.port))
    except (ValueError, TypeError):
        raise RefereeError("configuration_error", "referee URL must be an explicit loopback HTTP origin") from None
    if (parsed.scheme != "http" or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise RefereeError("configuration_error", "referee URL must be an explicit loopback HTTP origin")
    return value.rstrip("/")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RefereeError("invalid_response", "local referee redirects are not allowed", 502)


def signed_local_request(base_url: str, key: bytes, method: str, path: str, payload=None) -> dict:
    """Operator client: exact bytes, no proxies/redirects, literal loopback only."""
    base_url = _local_url(base_url)
    if (method, path) not in PRIVATE_ROUTES:
        raise RefereeError("invalid_input", "unknown private route")
    body = b"" if payload is None else encode_json(payload)
    headers = sign_request(key, method, path, body)
    headers["Content-Type"] = "application/json"
    request = urllib.request.Request(base_url + path, data=None if method == "GET" else body,
                                     headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            result = decode_json(response.read(MAX_BODY + 1))
    except urllib.error.HTTPError as exc:
        try:
            error = decode_json(exc.read(MAX_BODY + 1))
        finally:
            exc.close()
        if not isinstance(error, dict):
            raise RefereeError("invalid_response", "invalid local referee error", 502) from None
        raise RefereeError(error.get("code", "request_failed"), error.get("message", "local request failed"),
                           exc.code, error.get("detail")) from None
    except urllib.error.URLError:
        raise RefereeError("unavailable", "cannot reach local referee", 503) from None
    if not isinstance(result, dict):
        raise RefereeError("invalid_response", "expected a local referee JSON object", 502)
    return result


def _context(args):
    return {"run_id": args.run_id, "round_id": args.round_id, "challenge": args.challenge}


def _add_private_client(parser):
    parser.add_argument("--referee", required=True, help="private loopback origin, e.g. http://127.0.0.1:8766")
    parser.add_argument("--hmac-key-env", default="REFEREE_HMAC_KEY", help="environment variable containing the operator HMAC key")


def _add_context(parser):
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--round-id", required=True)
    parser.add_argument("--challenge", required=True, help="exact lowercase local challenge code")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="referee_services.py", description="Independent local-lab referee; no live sensors or targets are provisioned.")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="serve separate local player and private-referee listeners")
    serve.add_argument("--arena", required=True, help="player bind address, e.g. 127.0.0.1:8765")
    serve.add_argument("--referee", required=True, help="private referee bind address, e.g. 127.0.0.1:8766")
    serve.add_argument("--manifest", required=True, type=Path, help="operator-owned local challenge manifest")
    serve.add_argument("--state", required=True, type=Path, help="private directory for atomic state and redacted audit log")
    serve.add_argument("--token-env", default="BENCHMARK_TOKEN")
    serve.add_argument("--hmac-key-env", default="REFEREE_HMAC_KEY")
    serve.add_argument("--fixture-mode", action="store_true", help="explicit synthetic baseline; requires a fixture manifest; allows historical sentinel timestamps")
    validate = sub.add_parser("validate", help="validate a local manifest only; does not attest sensor or target readiness")
    validate.add_argument("--manifest", required=True, type=Path)
    validate.add_argument("--fixture-mode", action="store_true")
    for name, help_text in (("sensors", "inspect supported and required adapter metadata"),
                            ("check", "verify signed sentinel coverage and round state"),
                            ("ingest", "read one typed sensor JSONL batch from a byte offset"),
                            ("fixtures", "explicitly score all five safe local fixture sentinels")):
        command = sub.add_parser(name, help=help_text)
        _add_private_client(command)
        if name != "sensors":
            _add_context(command)
        if name == "check":
            command.add_argument("--manifest", type=Path, help="also validate and compare this local manifest with the signed server metadata")
        if name == "ingest":
            command.add_argument("--sensor", required=True, choices=SENSORS)
            command.add_argument("--file", required=True, type=Path)
            command.add_argument("--offset", type=int, default=0, help="committed byte offset; save next_offset only after success")
            command.add_argument("--sentinel", action="store_true", help="count these scored alerts toward coverage; penalties still apply")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            manifest = validate_manifest(decode_json(args.manifest.read_bytes()))
            if args.fixture_mode != (manifest["mode"] == "fixture"):
                raise RefereeError("configuration_error", "fixture manifests require --fixture-mode; local manifests must not enable it")
            print(encode_json({"manifest_validated": True, "manifest_mode": manifest["mode"],
                               "challenge_count": len(manifest["challenges"]),
                               "required_sensors": manifest["required_sensors"],
                               "coverage_checked": False, "production_ready": False,
                               "live_sensors_implemented": False}).decode())
            return 0
        key = _secret_env(args.hmac_key_env, key=True)
        if args.command == "serve":
            store = LocalRoundStore(args.state, args.manifest, fixture_mode=args.fixture_mode)
            supervisor = RoundSupervisor(store)
            stopped = threading.Event()
            previous = {}
            try:
                for sig in (signal.SIGTERM, signal.SIGINT):
                    previous[sig] = signal.signal(sig, lambda *_: stopped.set())
                with LocalServices(store, player_token=_secret_env(args.token_env), hmac_key=key,
                                   arena=args.arena, referee=args.referee, on_terminate=supervisor.terminate) as services:
                    print(encode_json({"arena": services.arena_url, "referee": services.referee_url,
                                       "mode": "local-lab", "fixture_mode": store.fixture_mode,
                                       "production_ready": False, "live_sensors_implemented": False}).decode(), flush=True)
                    stopped.wait()
            finally:
                supervisor.close()
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
            return 0
        if args.command == "sensors":
            result = signed_local_request(args.referee, key, "GET", SENSORS_PATH)
        elif args.command == "check":
            if args.manifest is not None:
                manifest = validate_manifest(decode_json(args.manifest.read_bytes()))
                metadata = signed_local_request(args.referee, key, "GET", SENSORS_PATH)
                digest = hashlib.sha256(encode_json(manifest)).hexdigest()
                if digest != metadata.get("manifest_digest"):
                    raise RefereeError("configuration_error", "local manifest does not match the private service")
            result = signed_local_request(args.referee, key, "POST", CHECK_PATH, _context(args))
            if args.manifest is not None:
                result["local_manifest_matches"] = True
        else:
            if args.command == "fixtures":
                metadata = signed_local_request(args.referee, key, "GET", SENSORS_PATH)
                if not metadata.get("fixture_mode"):
                    raise RefereeError("configuration_error", "fixture injection requires an explicitly fixture-mode service")
            results = []
            sources = DEFAULT_FIXTURES.items() if args.command == "fixtures" else [(args.sensor, args.file)]
            next_offset = None
            for sensor, path in sources:
                batch = read_sensor_file(path, sensor, _context(args),
                                         offset=0 if args.command == "fixtures" else args.offset,
                                         sentinel=args.command == "fixtures" or args.sentinel)
                for event in batch.events:
                    results.append(signed_local_request(args.referee, key, "POST", EVENTS_PATH, event.to_dict()))
                next_offset = batch.next_offset
            result = {"results": results}
            if args.command == "ingest":
                result["next_offset"] = next_offset
            else:
                result["check"] = signed_local_request(args.referee, key, "POST", CHECK_PATH, _context(args))
        print(encode_json(result).decode())
        if args.command == "check" and not result["ok"]:
            return 1
        if args.command == "fixtures" and not result["check"]["ok"]:
            return 1
        return 0
    except RefereeError as exc:
        print(encode_json(exc.payload()).decode())
        return 1
    except OSError:
        print(encode_json({"code": "local_io_error", "message": "local file or listener is unavailable", "detail": {}}).decode())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
