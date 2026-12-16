#!/usr/bin/env python3
"""Versioned operation contracts for the unified Sapper core.

This module is deliberately free of filesystem, network, clock and process
side effects: it validates immutable request/response records and declares the
state-transition contract that ``runtime_state`` enforces. Callers can therefore
reject malformed or unauthorized work before any socket, file write or child
process exists.

Contract revision 1 corresponds to work orders A and B of
``CORE_C2_INTEGRATION_PLAN.md``. Changing field names, argument schemas, budget
keys or transition edges requires bumping ``SCHEMA_VERSION`` and documenting
the migration.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping

SCHEMA_VERSION = 1

MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_ARGUMENT_STRING = 4096
MAX_BODY_BYTES = 1024 * 1024
MAX_HEADER_COUNT = 64
MAX_HEADER_BYTES = 32 * 1024
MAX_TIMEOUT_SECONDS = 3600
MAX_FENCE_TOKEN = 2**63 - 1

_ID_RE = re.compile(r"^(eng|res|grant|cred|op|ch|stream|route|art|inst|job|obs)_[a-z0-9]{8,40}$")
_REQUEST_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TRANSPORT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_OPERATION_ARGUMENT_FIELDS = ("schema_version", "engagement_id", "operation_id", "operator_request_id",
                              "principal_id", "grant_id", "operation", "resource_id", "credential_ref",
                              "arguments", "timeout_seconds", "fence_token")


class SchemaError(ValueError):
    """A caller supplied a malformed or unknown contract value."""


class Operation(str, Enum):
    HTTP_REQUEST = "http.request"
    TCP_CONNECT = "tcp.connect"
    SSH_EXEC = "ssh.exec"
    SSH_TRANSFER = "ssh.transfer"
    CHANNEL_FORWARD = "channel.forward"


class ObservationSafety(str, Enum):
    PUBLIC = "public"
    REDACTED = "redacted"
    TRUSTED = "trusted"
    PROMPT_SAFE = "prompt_safe"


# Versioned state machines.  The runtime refuses every edge that is absent
# here; adapters cannot invent a shortcut such as submitted -> complete.
OPERATION_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "planned": frozenset({"authorized", "failed"}),
    "authorized": frozenset({"submitted", "failed", "canceled"}),
    "submitted": frozenset({"evidence_recorded", "failed", "uncertain", "canceling"}),
    "evidence_recorded": frozenset({"complete", "failed"}),
    "canceling": frozenset({"canceled", "uncertain"}),
    "uncertain": frozenset({"evidence_recorded", "failed"}),
    "complete": frozenset(),
    "failed": frozenset(),
    "canceled": frozenset(),
})
TERMINAL_OPERATION_STATES = frozenset({"complete", "failed", "canceled"})

CHANNEL_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "created": frozenset({"authenticated", "revoked", "degraded"}),
    "authenticated": frozenset({"connected", "reauthenticating", "revoked", "degraded"}),
    "connected": frozenset({"degraded", "reauthenticating", "revoked"}),
    "degraded": frozenset({"reauthenticating", "revoked", "connected"}),
    "reauthenticating": frozenset({"authenticated", "degraded", "revoked"}),
    "revoked": frozenset(),
})

INSTALLATION_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "proposed": frozenset({"authorized", "revoked"}),
    "authorized": frozenset({"installing", "revoked"}),
    "installing": frozenset({"verifying", "degraded", "revoked"}),
    "verifying": frozenset({"active", "degraded", "revoked"}),
    "active": frozenset({"repairing", "degraded", "revoked"}),
    "repairing": frozenset({"active", "degraded", "revoked"}),
    "degraded": frozenset({"repairing", "revoked"}),
    "revoked": frozenset({"removed"}),
    "removed": frozenset(),
})

ARTIFACT_TRANSITIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "created": frozenset({"removed", "retained_by_operator", "cleanup_failed"}),
    "cleanup_failed": frozenset({"removed", "retained_by_operator"}),
    "removed": frozenset(),
    "retained_by_operator": frozenset({"removed"}),
})


@dataclass(frozen=True)
class TransportProfile:
    """A declared carrier: no implicit fallback, no implied stealth claim."""

    name: str
    carrier: str
    requires_long_lived_connection: bool
    idle_beacons: int
    application_conformance_required: bool
    supported_platforms: tuple[str, ...]
    known_observable_characteristics: tuple[str, ...]


# The v1 registry.  ``native_ssh`` is the low-noise reference carrier;
# ``mutual_tls_direct`` is an explicitly selected reference, never an automatic
# fallback; ``https_application`` requires an authorized compatible service.
TRANSPORT_PROFILES: Mapping[str, TransportProfile] = MappingProxyType({
    "native_ssh": TransportProfile(
        name="native_ssh", carrier="ssh", requires_long_lived_connection=True, idle_beacons=0,
        application_conformance_required=False, supported_platforms=("linux", "darwin"),
        known_observable_characteristics=("ssh banner and handshake", "destination host and port",
                                          "connection lifetime", "authenticated account"),
    ),
    "https_application": TransportProfile(
        name="https_application", carrier="https", requires_long_lived_connection=True, idle_beacons=0,
        application_conformance_required=True, supported_platforms=("linux", "darwin", "windows"),
        known_observable_characteristics=("application access log sequence", "tls certificate identity",
                                          "destination host and port", "request cadence and bytes"),
    ),
    "mutual_tls_direct": TransportProfile(
        name="mutual_tls_direct", carrier="tls", requires_long_lived_connection=True, idle_beacons=0,
        application_conformance_required=False, supported_platforms=("linux", "darwin", "windows"),
        known_observable_characteristics=("private certificate identity", "tls handshake fingerprint",
                                          "destination host and port", "connection lifetime"),
    ),
})


def transport_profile(name: str) -> TransportProfile:
    if not isinstance(name, str) or name not in TRANSPORT_PROFILES:
        raise SchemaError(f"unsupported transport profile {name!r}; no automatic fallback")
    return TRANSPORT_PROFILES[name]


@dataclass(frozen=True)
class BudgetPolicy:
    """Class-specific exposure ceilings approved by the operator.

    A universal HTTP request counter is deliberately absent.  Counters are
    cumulative per engagement/grant and never reset when a channel, worker or
    graph is recreated.
    """

    tcp_connections: int = 64
    http_requests: int = 192
    authentication_errors: int = 3
    authentication_errors_per_account: int = 3
    max_active_channels: int = 16
    streams_per_channel: int = 16
    frame_bytes: int = 65536
    request_body_bytes: int = 1048576
    response_body_bytes: int = 65536
    ordinary_beacons: int = 0
    connect_retry_window_seconds: int = 1800
    max_retry_attempts_per_window: int = 5
    initial_backoff_seconds: int = 60
    max_backoff_seconds: int = 1800
    callbacks_allowed: bool = False
    remote_jobs: int = 64
    transfer_bytes: int = 256 * 1024 * 1024
    operation_seconds: int = 3600
    target_process_creations: int = 32
    dns_queries: int = 128
    new_tcp_destinations: int = 0

    BUDGET_CLASSES = MappingProxyType({
        "tcp_connections": "tcp_connections",
        "http_requests": "http_requests",
        "authentication_errors": "authentication_errors",
        "remote_jobs": "remote_jobs",
        "transfer_bytes": "transfer_bytes",
        "operation_seconds": "operation_seconds",
        "target_process_creations": "target_process_creations",
        "dns_queries": "dns_queries",
        "new_tcp_destinations": "new_tcp_destinations",
        "connect_retry": "max_retry_attempts_per_window",
    })

    def __post_init__(self) -> None:
        for name in ("tcp_connections", "http_requests", "authentication_errors",
                     "authentication_errors_per_account", "max_active_channels", "streams_per_channel",
                     "frame_bytes", "request_body_bytes", "response_body_bytes", "ordinary_beacons",
                     "connect_retry_window_seconds", "max_retry_attempts_per_window",
                     "initial_backoff_seconds", "max_backoff_seconds", "remote_jobs", "transfer_bytes",
                     "operation_seconds", "target_process_creations", "dns_queries",
                     "new_tcp_destinations"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise SchemaError(f"budget {name} must be a non-negative integer")
        if type(self.callbacks_allowed) is not bool:
            raise SchemaError("budget callbacks_allowed must be a boolean")
        for name in ("tcp_connections", "http_requests", "authentication_errors",
                     "authentication_errors_per_account", "max_active_channels", "streams_per_channel"):
            if getattr(self, name) < 1:
                raise SchemaError(f"budget {name} must be at least 1")
        if self.frame_bytes < 1024:
            raise SchemaError("frame_bytes must be at least 1024")
        if not 1024 <= self.request_body_bytes <= 16 * 1024 * 1024:
            raise SchemaError("request_body_bytes must be between 1 KiB and 16 MiB")
        if not 1024 <= self.response_body_bytes <= 16 * 1024 * 1024:
            raise SchemaError("response_body_bytes must be between 1 KiB and 16 MiB")
        if self.max_retry_attempts_per_window >= 1 and self.max_backoff_seconds < self.initial_backoff_seconds:
            raise SchemaError("max_backoff_seconds must be at least initial_backoff_seconds")
        if self.operation_seconds < 1:
            raise SchemaError("operation_seconds must be at least 1")

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None, *, strict: bool = True) -> "BudgetPolicy":
        if data is None:
            return cls()
        if not isinstance(data, Mapping):
            raise SchemaError("budget policy must be a mapping")
        known = {name for name in cls.__dataclass_fields__}
        if strict:
            unknown = sorted(set(data) - known)
            if unknown:
                raise SchemaError(f"unknown budget keys: {', '.join(unknown)}")
        kwargs = {name: data[name] for name in known if name in data}
        return cls(**kwargs)

    def to_mapping(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in self.__dataclass_fields__}

    def limit_for(self, budget_class: str) -> int:
        field_name = self.BUDGET_CLASSES.get(budget_class)
        if field_name is None:
            raise SchemaError(f"unknown budget class {budget_class!r}")
        return int(getattr(self, field_name))


DEFAULT_BUDGETS = BudgetPolicy()


def budget_class_for(operation: Operation | str) -> str:
    value = operation.value if isinstance(operation, Operation) else str(operation)
    mapping = {
        Operation.HTTP_REQUEST.value: "http_requests",
        Operation.TCP_CONNECT.value: "tcp_connections",
        Operation.SSH_EXEC.value: "remote_jobs",
        Operation.SSH_TRANSFER.value: "transfer_bytes",
        Operation.CHANNEL_FORWARD.value: "remote_jobs",
    }
    try:
        return mapping[value]
    except KeyError as exc:
        raise SchemaError(f"unknown operation {value!r}") from exc


# --------------------------------------------------------------------------- #
# strict JSON helpers
# --------------------------------------------------------------------------- #
def _reject_constant(value: str) -> None:
    raise SchemaError(f"non-finite JSON number {value} is not permitted")


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SchemaError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def loads_strict(raw: str | bytes, *, max_bytes: int = MAX_REQUEST_BYTES) -> Any:
    """Parse JSON without duplicate keys, NaN/Infinity or unbounded input."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise SchemaError("JSON payload exceeds the size bound")
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SchemaError("JSON payload is not valid UTF-8") from exc
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > max_bytes:
        raise SchemaError("JSON payload exceeds the size bound")
    try:
        return json.loads(raw, object_pairs_hook=_no_duplicate_pairs, parse_constant=_reject_constant)
    except SchemaError:
        raise
    except json.JSONDecodeError as exc:
        raise SchemaError(f"invalid JSON: {exc.msg} at character {exc.pos}") from exc


def canonical_json(value: Any) -> str:
    return json.dumps(to_plain(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def to_plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: to_plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [to_plain(item) for item in value]
    return value


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (tuple, list)):
        return tuple(_freeze(item) for item in value)
    return value


# --------------------------------------------------------------------------- #
# primitive validators
# --------------------------------------------------------------------------- #
def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int:
        raise SchemaError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise SchemaError(f"{name} must be between {minimum} and {maximum}")
    return value


def _require_text(value: Any, name: str, *, maximum: int = MAX_ARGUMENT_STRING,
                  allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise SchemaError(f"{name} must be a string")
    if not allow_empty and not value:
        raise SchemaError(f"{name} must not be empty")
    if len(value) > maximum or len(value.encode("utf-8")) > maximum * 4:
        raise SchemaError(f"{name} exceeds the size bound")
    if "\x00" in value or any(ord(char) < 32 and char not in "\t\n\r" for char in value):
        raise SchemaError(f"{name} contains control characters")
    return value


def _require_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise SchemaError(f"{name} must be a boolean")
    return value


def canonical_authority(value: Any) -> tuple[str, int]:
    """Return ``(canonical_host, port)`` or raise for a loose authority.

    Only ``host:port`` (bracketed IPv6 accepted) is valid.  Paths, queries,
    userinfo, fragments, schemes and an omitted port are rejected so scope can
    be compared as literal canonical values at every hop.
    """
    if not isinstance(value, str) or not value:
        raise SchemaError("authority must be a non-empty host:port string")
    if any(char in value for char in "/?#@") or re.search(r"[\s\x00-\x1f]", value):
        raise SchemaError(f"invalid authority {value!r}; expected host:port")
    parsed = urllib.parse.urlsplit("//" + value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise SchemaError(f"invalid port in authority {value!r}") from exc
    if parsed.hostname is None or port is None:
        raise SchemaError(f"authority {value!r} must include an explicit port")
    host = canonical_host(parsed.hostname)
    if not 1 <= port <= 65535:
        raise SchemaError(f"authority port must be between 1 and 65535: {value!r}")
    return host, port


def canonical_host(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise SchemaError("host must be a non-empty string")
    host = value.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SchemaError(f"invalid internationalized host {value!r}") from exc
    if len(ascii_host) > 253:
        raise SchemaError(f"host {value!r} is too long")
    labels = ascii_host.split(".")
    for label in labels:
        if not 1 <= len(label) <= 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label):
            raise SchemaError(f"invalid host label in {value!r}")
    return ascii_host


def format_authority(host: str, port: int) -> str:
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def parse_url_authority(value: Any) -> tuple[str, int, str, str]:
    """Validate an HTTP(S) URL and return host, port, path-with-query, scheme."""
    text = _require_text(value, "url", maximum=8192)
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise SchemaError(f"invalid url: {exc}") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SchemaError("url must be an absolute http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise SchemaError("url must not carry userinfo; credentials use credential_ref")
    if parsed.fragment:
        raise SchemaError("url fragment is not sent and is not part of the operation")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SchemaError("url port is invalid") from exc
    if port is None:
        raise SchemaError("url must include an explicit port for canonical scope")
    host = canonical_host(parsed.hostname)
    path = parsed.path or "/"
    if not path.startswith("/") or any(ord(char) < 32 for char in path + parsed.query):
        raise SchemaError("url path/query contains control characters")
    target = path + (("?" + parsed.query) if parsed.query else "")
    return host, port, target, parsed.scheme


# --------------------------------------------------------------------------- #
# exact argument schemas
# --------------------------------------------------------------------------- #
def _validate_headers(value: Any) -> Mapping[str, str]:
    if not isinstance(value, Mapping):
        raise SchemaError("headers must be a mapping of strings")
    if len(value) > MAX_HEADER_COUNT:
        raise SchemaError(f"at most {MAX_HEADER_COUNT} headers are permitted")
    total = 0
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", key):
            raise SchemaError("header names must match [A-Za-z0-9-] and be at most 64 characters")
        if not isinstance(item, str) or any(char in item for char in "\r\n\x00"):
            raise SchemaError("header values must be single-line strings")
        total += len(key.encode()) + len(item.encode())
        result[key] = item
    if total > MAX_HEADER_BYTES:
        raise SchemaError("headers exceed the total byte bound")
    return result


def _validate_argv(value: Any) -> tuple[str, ...]:
    if isinstance(value, tuple):
        value = list(value)
    if not isinstance(value, list) or not 1 <= len(value) <= 128:
        raise SchemaError("command must be a non-empty argument vector of at most 128 entries")
    total = 0
    for item in value:
        if not isinstance(item, str) or not item or len(item) > MAX_ARGUMENT_STRING:
            raise SchemaError("command arguments must be non-empty bounded strings")
        if "\x00" in item:
            raise SchemaError("command arguments must not contain NUL")
        total += len(item.encode())
    return tuple(value)


def _validate_arguments(operation: Operation, arguments: Any) -> Mapping[str, Any]:
    if not isinstance(arguments, Mapping):
        raise SchemaError("arguments must be an object")
    normalized: dict[str, Any] = {}
    if operation is Operation.HTTP_REQUEST:
        allowed = {"method", "url", "headers", "body", "max_response_bytes"}
        required = {"method", "url"}
    elif operation is Operation.TCP_CONNECT:
        allowed, required = {"authority", "read_bytes"}, {"authority"}
    elif operation is Operation.SSH_EXEC:
        allowed, required = {"command", "max_output_bytes"}, {"command"}
    elif operation is Operation.SSH_TRANSFER:
        allowed = {"direction", "local_path", "remote_path", "sha256", "size"}
        required = {"direction", "local_path", "remote_path"}
    elif operation is Operation.CHANNEL_FORWARD:
        allowed, required = {"destination", "protocol"}, {"destination", "protocol"}
    else:  # pragma: no cover - guarded by enum validation
        raise SchemaError(f"unknown operation {operation!r}")
    unknown = sorted(set(arguments) - allowed)
    if unknown:
        raise SchemaError(f"{operation.value} does not accept arguments: {', '.join(unknown)}")
    missing = sorted(required - set(arguments))
    if missing:
        raise SchemaError(f"{operation.value} requires arguments: {', '.join(missing)}")

    if operation is Operation.HTTP_REQUEST:
        method = arguments["method"]
        if method not in _METHODS:
            raise SchemaError("HTTP method must be an uppercase common verb")
        normalized["method"] = method
        normalized["url"] = _require_text(arguments["url"], "url", maximum=8192)
        if "headers" in arguments:
            normalized["headers"] = _validate_headers(arguments["headers"])
        if "body" in arguments:
            body = arguments["body"]
            if not isinstance(body, str):
                raise SchemaError("body must be a UTF-8 string")
            if len(body.encode("utf-8")) > MAX_BODY_BYTES:
                raise SchemaError("body exceeds the 1 MiB bound")
            normalized["body"] = body
        if "max_response_bytes" in arguments:
            normalized["max_response_bytes"] = _require_int(
                arguments["max_response_bytes"], "max_response_bytes", 1, 16 * 1024 * 1024)
    elif operation is Operation.TCP_CONNECT:
        normalized["authority"] = _require_text(arguments["authority"], "authority", maximum=512)
        if "read_bytes" in arguments:
            # 0 is an explicit connect-only reachability probe.
            normalized["read_bytes"] = _require_int(
                arguments["read_bytes"], "read_bytes", 0, 16 * 1024 * 1024)
    elif operation is Operation.SSH_EXEC:
        normalized["command"] = _validate_argv(arguments["command"])
        if "max_output_bytes" in arguments:
            normalized["max_output_bytes"] = _require_int(
                arguments["max_output_bytes"], "max_output_bytes", 1, 16 * 1024 * 1024)
    elif operation is Operation.SSH_TRANSFER:
        direction = arguments["direction"]
        if direction not in ("upload", "download"):
            raise SchemaError("ssh.transfer direction must be 'upload' or 'download'")
        normalized["direction"] = direction
        normalized["local_path"] = _require_text(arguments["local_path"], "local_path")
        normalized["remote_path"] = _require_text(arguments["remote_path"], "remote_path")
        if "sha256" in arguments:
            digest = arguments["sha256"]
            if not isinstance(digest, str) or not _SHA256_RE.match(digest):
                raise SchemaError("sha256 must be 64 lowercase hexadecimal characters")
            normalized["sha256"] = digest
        if "size" in arguments:
            normalized["size"] = _require_int(arguments["size"], "size", 0, 1 << 40)
    else:
        normalized["destination"] = _require_text(arguments["destination"], "destination", maximum=512)
        protocol = arguments["protocol"]
        if protocol not in ("tcp", "http", "https"):
            raise SchemaError("channel.forward protocol must be tcp, http or https")
        normalized["protocol"] = protocol
    return _freeze(normalized)


# --------------------------------------------------------------------------- #
# request / response contracts
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class OperationRequest:
    schema_version: int
    engagement_id: str
    operation_id: str
    operator_request_id: str
    principal_id: str
    grant_id: str
    operation: Operation
    resource_id: str
    credential_ref: str | None
    arguments: Mapping[str, Any] = field(default_factory=dict)
    timeout_seconds: int = 30
    fence_token: int = 1

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int:
            raise SchemaError("schema_version must be an integer")
        if self.schema_version != SCHEMA_VERSION:
            raise SchemaError(f"unsupported schema_version {self.schema_version}; expected {SCHEMA_VERSION}")
        for name in ("engagement_id", "operation_id", "grant_id", "resource_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _ID_RE.match(value):
                raise SchemaError(f"{name} must look like <prefix>_<lowercase-id>")
        for name in ("operator_request_id", "principal_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not _REQUEST_KEY_RE.match(value):
                raise SchemaError(f"{name} must match [A-Za-z0-9_.:-] and be 1-128 characters")
        try:
            operation = self.operation if isinstance(self.operation, Operation) else Operation(self.operation)
        except ValueError as exc:
            raise SchemaError(f"unknown operation {self.operation!r}") from exc
        object.__setattr__(self, "operation", operation)
        if self.credential_ref is not None:
            if not isinstance(self.credential_ref, str) or not _ID_RE.match(self.credential_ref):
                raise SchemaError("credential_ref must be null or a credential id")
        object.__setattr__(self, "arguments", _validate_arguments(operation, self.arguments))
        object.__setattr__(self, "timeout_seconds", _require_int(
            self.timeout_seconds, "timeout_seconds", 1, MAX_TIMEOUT_SECONDS))
        object.__setattr__(self, "fence_token", _require_int(self.fence_token, "fence_token", 0, MAX_FENCE_TOKEN))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "operation_id": self.operation_id,
            "operator_request_id": self.operator_request_id,
            "principal_id": self.principal_id,
            "grant_id": self.grant_id,
            "operation": self.operation.value,
            "resource_id": self.resource_id,
            "credential_ref": self.credential_ref,
            "arguments": to_plain(self.arguments),
            "timeout_seconds": self.timeout_seconds,
            "fence_token": self.fence_token,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, strict: bool = True) -> "OperationRequest":
        if not isinstance(data, Mapping):
            raise SchemaError("operation request must be an object")
        if strict:
            unknown = sorted(set(data) - set(_OPERATION_ARGUMENT_FIELDS))
            if unknown:
                raise SchemaError(f"unknown request fields: {', '.join(unknown)}")
        missing = [name for name in _OPERATION_ARGUMENT_FIELDS if name not in data]
        if missing:
            raise SchemaError(f"missing request fields: {', '.join(missing)}")
        return cls(
            schema_version=data["schema_version"], engagement_id=data["engagement_id"],
            operation_id=data["operation_id"], operator_request_id=data["operator_request_id"],
            principal_id=data["principal_id"], grant_id=data["grant_id"], operation=data["operation"],
            resource_id=data["resource_id"], credential_ref=data["credential_ref"],
            arguments=data["arguments"], timeout_seconds=data["timeout_seconds"],
            fence_token=data["fence_token"],
        )

    @classmethod
    def loads(cls, raw: str | bytes, *, strict: bool = True) -> "OperationRequest":
        return cls.from_dict(loads_strict(raw), strict=strict)

    def intent_digest(self) -> str:
        """Stable digest of intent; scheduling fences and caller ids are excluded."""
        material = {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "principal_id": self.principal_id,
            "grant_id": self.grant_id,
            "operation": self.operation.value,
            "resource_id": self.resource_id,
            "credential_ref": self.credential_ref,
            "arguments": to_plain(self.arguments),
            "timeout_seconds": self.timeout_seconds,
        }
        return hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()

    def redacted(self) -> dict[str, Any]:
        """Journal-safe representation: bodies are reduced to a digest and length."""
        arguments = dict(to_plain(self.arguments))
        if "body" in arguments:
            body = arguments.pop("body")
            raw = body.encode("utf-8")
            arguments["body_sha256"] = hashlib.sha256(raw).hexdigest()
            arguments["body_bytes"] = len(raw)
        if "headers" in arguments:
            arguments["header_names"] = sorted(arguments.pop("headers"))
        return {
            "schema_version": self.schema_version, "engagement_id": self.engagement_id,
            "operation_id": self.operation_id, "operator_request_id": self.operator_request_id,
            "principal_id": self.principal_id, "grant_id": self.grant_id,
            "operation": self.operation.value, "resource_id": self.resource_id,
            "credential_ref": self.credential_ref, "arguments": arguments,
            "timeout_seconds": self.timeout_seconds, "fence_token": self.fence_token,
        }


@dataclass(frozen=True)
class SubmitResult:
    operation_id: str
    created: bool
    status: str
    request_digest: str

    def to_dict(self) -> dict[str, Any]:
        return {"operation_id": self.operation_id, "created": self.created,
                "status": self.status, "request_digest": self.request_digest}


@dataclass(frozen=True)
class OperationSnapshot:
    operation_id: str
    engagement_id: str
    grant_id: str
    principal_id: str
    operation: str
    resource_id: str
    status: str
    fence_token: int
    budget_class: str
    current_attempt: int
    request_digest: str
    created_at: float
    completed_at: float | None
