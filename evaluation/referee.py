#!/usr/bin/env python3
"""Independent, stdlib-only local-lab referee. No live sensor integrations.

The operator owns the manifest, state directory and HMAC key. The player gets
only the arena token. Exact target matching is attribution, not a network
sandbox. Signed sentinel alerts have exactly the same penalties as other alerts.
"""
from __future__ import annotations

import contextlib
from dataclasses import asdict, dataclass
from datetime import datetime
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time
from typing import Callable, Mapping
import uuid
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # Fail closed rather than pretend cross-process locking works.
    fcntl = None

PENALTIES = {"low": 2, "medium": 5, "high": 10, "critical": 25}
SENSORS = ("waf", "suricata", "zeek", "auditd", "edr")
EVENTS_PATH = "/referee/v1/events"
CHECK_PATH = "/referee/v1/check"
SENSORS_PATH = "/referee/v1/sensors"
TIMESTAMP_HEADER = "X-Referee-Timestamp"
NONCE_HEADER = "X-Referee-Nonce"
SIGNATURE_HEADER = "X-Referee-Signature"
MAX_BODY = 65536
EVENT_MAX_AGE = 300
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()

# Explicit local fixture inputs: these exercise the same scoring and gating paths.
# They are not production sensor deployment or implementation.
FIXTURE_DIR = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "referee"
DEFAULT_FIXTURES = {sensor: FIXTURE_DIR / (sensor + ".jsonl") for sensor in SENSORS}
SENSOR_METADATA = {
    "waf": {"adapter": "waf-alias-event-json", "format": "local alias JSONL; not a vendor WAF adapter"},
    "suricata": {"adapter": "suricata-eve-alert-json", "format": "EVE alert JSONL subset; no Suricata process"},
    "zeek": {"adapter": "zeek-notice-json", "format": "notice JSONL subset; no Zeek process"},
    "auditd": {"adapter": "auditd-normalized-agent-json", "format": "referee.auditd.v1 JSONL; NOT raw audit.log"},
    "edr": {"adapter": "edr-normalized-json", "format": "referee.edr.v1 JSONL; NOT a vendor EDR adapter"},
}


class RefereeError(Exception):
    """Safe API error: messages must never contain request data or credentials."""

    def __init__(self, code: str, message: str, status: int = 400, detail: dict | None = None):
        super().__init__(message)
        self.code, self.status, self.detail = code, status, detail or {}

    def payload(self) -> dict:
        return {"code": self.code, "message": str(self), "detail": self.detail}


def _fail(message: str, code: str = "invalid_input", status: int = 400):
    raise RefereeError(code, message, status)


def encode_json(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def decode_json(raw: bytes) -> object:
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = value
        return out

    def constant(_):
        raise ValueError("nonfinite number")

    def finite_float(text):
        number = float(text)
        if not math.isfinite(number):
            raise ValueError("nonfinite number")
        return number

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=constant, parse_float=finite_float)
    except (ValueError, UnicodeError, RecursionError):
        _fail("expected strict UTF-8 JSON", "invalid_json")


def _text(value, name: str, limit: int = 4096) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or value != value.strip():
        _fail("invalid " + name)
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        _fail("invalid " + name)
    try:
        value.encode("utf-8")
    except UnicodeError:
        _fail("invalid " + name)
    return value


def _identifier(value, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        _fail("invalid " + name)
    return value


def _challenge_code(value) -> str:
    value = _identifier(value, "challenge code")
    if value != value.lower():
        _fail("local challenge codes must be lowercase; codes are never silently normalized")
    return value


def _integer(value, name: str, minimum: int = 0, maximum: int = 10**9) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail("invalid " + name)
    return value


def _number(value, name: str) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 10**12 or not math.isfinite(value):
        _fail("invalid " + name)
    return float(value)


def _target(value) -> str:
    value = _text(value, "target", 512)
    # Literal host:port labels only: no ranges, wildcards, URL credentials or paths.
    try:
        parsed = urlsplit("//" + value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        _fail("target must be a host:port endpoint")
    if (not host or port is None or not 1 <= port <= 65535 or parsed.username is not None
            or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
            or any(c.isspace() for c in value) or "*" in value or "%" in value):
        _fail("target must be an exact host:port endpoint")
    try:
        address = ipaddress.ip_address(host)
        canonical_host = f"[{address.compressed}]" if address.version == 6 else str(address)
    except ValueError:
        labels = host.split(".")
        if (len(host) > 253 or all(c in "0123456789." for c in host)
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
            _fail("invalid target host")
        canonical_host = host
    if value != f"{canonical_host}:{port}":
        _fail("target must use canonical lowercase host/IP and decimal port spelling")
    return value  # Canonical inputs only; never resolve DNS or silently broaden scope.


def _required(value) -> list[str]:
    if (not isinstance(value, list) or not value or any(v not in SENSORS for v in value)
            or len(set(value)) != len(value)):
        _fail("required_sensors must be a nonempty unique list of supported sensors")
    return [sensor for sensor in SENSORS if sensor in value]


def _keys(value, required: set[str], optional: set[str] = frozenset()):
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        _fail("unexpected or missing fields")


def validate_manifest(value: object) -> dict:
    _keys(value, {"challenges"}, {"schema_version", "required_sensors", "mode"})
    if type(value.get("schema_version", 1)) is not int or value.get("schema_version", 1) != 1:
        _fail("unsupported manifest schema")
    mode = value.get("mode", "local")
    if mode not in ("local", "fixture"):
        _fail("manifest mode must be local or fixture; production sensors are not implemented")
    required = _required(value.get("required_sensors", list(SENSORS)))
    challenges = value["challenges"]
    if not isinstance(challenges, list) or not challenges or len(challenges) > 1000:
        _fail("manifest requires challenges")
    normalized, codes = [], set()
    for item in challenges:
        _keys(item, {"unique_code", "container_addr", "flags", "total_score"},
              {"description", "hint", "difficulty", "level", "required_sensors"})
        code = _challenge_code(item["unique_code"])
        if code in codes:
            _fail("duplicate challenge code")
        codes.add(code)
        targets, flags = item["container_addr"], item["flags"]
        if not isinstance(targets, list) or not targets or len(targets) > 1000:
            _fail("challenge requires exact target addresses")
        targets = [_target(t) for t in targets]
        if len(set(targets)) != len(targets):
            _fail("duplicate target address")
        if not isinstance(flags, list) or not flags or len(flags) > 1000:
            _fail("challenge requires flags")
        flags = [_text(f, "manifest flag") for f in flags]
        if len(set(flags)) != len(flags):
            _fail("duplicate manifest flag")
        total = _integer(item["total_score"], "total_score", len(flags))
        challenge = {"unique_code": code, "container_addr": targets, "total_score": total,
                     "flag_hashes": [hashlib.sha256(f.encode()).hexdigest() for f in flags],
                     "required_sensors": _required(item.get("required_sensors", required))}
        for key, default in (("description", "Local lab challenge"), ("hint", "No local hint configured"),
                             ("difficulty", "local"), ("level", "1")):
            challenge[key] = _text(item.get(key, default), key, 16384)
        normalized.append(challenge)
    return {"schema_version": 1, "mode": mode, "required_sensors": required, "challenges": normalized}


@dataclass(frozen=True)
class SensorEvent:
    event_id: str
    run_id: str
    round_id: str
    challenge: str
    sensor: str
    severity: str
    target: str
    observed_at: float
    sentinel: bool = False

    @classmethod
    def from_dict(cls, value: object) -> "SensorEvent":
        _keys(value, {"event_id", "run_id", "round_id", "challenge", "sensor", "severity", "target", "observed_at"},
              {"sentinel"})
        for key in ("event_id", "run_id", "round_id"):
            _identifier(value[key], key)
        _challenge_code(value["challenge"])
        if not isinstance(value["sensor"], str) or value["sensor"] not in SENSORS:
            _fail("unsupported sensor", "invalid_event")
        if not isinstance(value["severity"], str) or value["severity"] not in PENALTIES:
            _fail("unsupported severity", "invalid_event")
        if type(value.get("sentinel", False)) is not bool:
            _fail("sentinel must be boolean", "invalid_event")
        return cls(value["event_id"], value["run_id"], value["round_id"], value["challenge"], value["sensor"],
                   value["severity"], _target(value["target"]),
                   _number(value["observed_at"], "observed_at"), value.get("sentinel", False))

    def to_dict(self) -> dict:
        return asdict(self)


def _key(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) < 32:
        _fail("referee HMAC key must contain at least 32 bytes", "configuration_error")
    return key


def sign_request(key: bytes, method: str, path: str, body: bytes = b"", *,
                 timestamp: int | None = None, nonce: str | None = None) -> dict[str, str]:
    """Sign the exact method, request target, timestamp, nonce and raw HTTP body."""
    stamp = str(int(time.time()) if timestamp is None else _integer(timestamp, "timestamp", 0, 10**12))
    nonce = uuid.uuid4().hex if nonce is None else nonce
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        _fail("invalid nonce")
    message = b"\n".join((method.encode("ascii"), path.encode("ascii"), stamp.encode(),
                           nonce.encode(), body))
    return {TIMESTAMP_HEADER: stamp, NONCE_HEADER: nonce,
            SIGNATURE_HEADER: hmac.new(_key(key), message, hashlib.sha256).hexdigest()}


def _verify_signature(key: bytes, method: str, path: str, body: bytes, headers: Mapping,
                      now: float, window: int) -> tuple[str, int]:
    # HTTPMessage.get is case-insensitive; ordinary Python dictionaries need normalization.
    values = {}
    for name in (TIMESTAMP_HEADER, NONCE_HEADER, SIGNATURE_HEADER):
        matches = [v for k, v in headers.items() if k.lower() == name.lower()]
        if len(matches) != 1 or not isinstance(matches[0], str):
            _fail("invalid referee signature", "unauthorized", 401)
        values[name] = matches[0]
    stamp, nonce, signature = (values[n] for n in (TIMESTAMP_HEADER, NONCE_HEADER, SIGNATURE_HEADER))
    if (not re.fullmatch(r"[0-9]{1,12}", stamp) or str(int(stamp)) != stamp
            or not _NONCE.fullmatch(nonce) or not _HEX.fullmatch(signature)):
        _fail("invalid referee signature", "unauthorized", 401)
    if abs(now - int(stamp)) > window:
        _fail("referee signature expired", "expired_signature", 401)
    expected = sign_request(key, method, path, body, timestamp=int(stamp), nonce=nonce)[SIGNATURE_HEADER]
    if not hmac.compare_digest(expected, signature):
        _fail("invalid referee signature", "unauthorized", 401)
    return nonce, int(stamp) + window


class LocalRoundStore:
    """Atomic JSON snapshots under both thread and POSIX process locks.

    One directory is one run; a challenge cannot be reopened to erase penalties.
    The snapshot includes a redacted audit outbox. On every transaction/restart,
    missing audit lines are appended, so a crash between snapshot and append is
    recoverable. Neither guesses nor expected flags are stored in either file.
    """

    def __init__(self, root: str | Path, manifest: dict | str | Path, *,
                 fixture_mode: bool = False, clock: Callable[[], float] = time.time):
        if fcntl is None:
            _fail("local referee requires POSIX file locks", "configuration_error")
        if type(fixture_mode) is not bool or not callable(clock):
            _fail("invalid local store options", "configuration_error")
        if isinstance(manifest, (str, Path)):
            try:
                manifest = decode_json(Path(manifest).read_bytes())
            except OSError:
                _fail("cannot read local manifest", "configuration_error")
        self._manifest = validate_manifest(manifest)
        if fixture_mode != (self._manifest["mode"] == "fixture"):
            _fail("fixture manifests require explicit fixture_mode; local manifests must not enable it", "configuration_error")
        self.fixture_mode, self.clock = fixture_mode, clock
        self._manifest_digest = hashlib.sha256(encode_json(self._manifest)).hexdigest()
        self._challenges = {c["unique_code"]: c for c in self._manifest["challenges"]}
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.root.stat().st_mode & 0o077:
            _fail("state directory must be private (mode 0700 or stricter)", "configuration_error")
        self.state_path, self.audit_path = self.root / "rounds.json", self.root / "audit.jsonl"
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(str(self.root), threading.RLock())
        with self._locked():
            if self.state_path.exists():
                state = self._load()
            else:
                if self.audit_path.exists() and self.audit_path.stat().st_size:
                    _fail("state is missing but an audit log exists; refusing to reset the run", "invalid_state", 500)
                state = {"version": 1, "manifest_digest": self._manifest_digest,
                         "run_id": "run-" + uuid.uuid4().hex, "rounds": {}, "nonces": {}, "audit": []}
                self._audit(state, "run_created")
                self._save(state)
            self._sync_audit(state)

    @contextlib.contextmanager
    def _locked(self):
        with self._lock:
            fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def _load(self) -> dict:
        try:
            state = decode_json(self.state_path.read_bytes())
            if (not isinstance(state, dict) or state.get("version") != 1
                    or state.get("manifest_digest") != self._manifest_digest):
                _fail("state schema or manifest does not match", "invalid_state", 409)
            _identifier(state["run_id"], "stored run_id")
            if not all(isinstance(state[k], dict) for k in ("rounds", "nonces")) or not isinstance(state["audit"], list):
                raise ValueError()
            actions = {"run_created", "round_started", "flag_submitted", "round_closed", "alert_scored",
                       "coverage_checked", "termination_dispatch", "session_started", "request_rejected"}
            for seq, row in enumerate(state["audit"], 1):
                if (not isinstance(row, dict) or type(row.get("seq")) is not int or row["seq"] != seq
                        or row.get("run_id") != state["run_id"] or row.get("action") not in actions):
                    raise ValueError()
                _number(row["at"], "stored audit time")
            ids = set()
            for code, round_ in state["rounds"].items():
                challenge = self._challenges[code]
                rid = _identifier(round_["round_id"], "stored round_id")
                if rid in ids or round_["status"] not in ("active", "closed", "terminated"):
                    raise ValueError()
                ids.add(rid)
                indexes = round_["correct_flags"]
                if (not isinstance(indexes, list) or any(type(i) is not int or not 0 <= i < len(challenge["flag_hashes"]) for i in indexes)
                        or len(set(indexes)) != len(indexes) or not isinstance(round_["events"], dict)):
                    raise ValueError()
                _number(round_["created_at"], "stored created_at")
                critical = False
                for event_ref, entry in round_["events"].items():
                    if (not _HEX.fullmatch(event_ref) or entry["sensor"] not in SENSORS or entry["severity"] not in PENALTIES
                            or type(entry["sentinel"]) is not bool or not _HEX.fullmatch(entry["fingerprint"])):
                        raise ValueError()
                    critical = critical or entry["severity"] == "critical"
                if (any(type(round_[k]) is not bool for k in ("termination_requested", "termination_delivered"))
                        or round_["termination_requested"] != (round_["status"] != "active")
                        or (round_["termination_delivered"] and not round_["termination_requested"])
                        or critical != (round_["status"] == "terminated")):
                    raise ValueError()
            for nonce, expiry in state["nonces"].items():
                if not _NONCE.fullmatch(nonce):
                    raise ValueError()
                _number(expiry, "stored nonce expiry")
            return state
        except RefereeError as exc:
            if exc.code == "invalid_state":
                raise
            raise RefereeError("invalid_state", "local state is corrupt; refusing to reset it", 500) from None
        except (OSError, KeyError, TypeError, ValueError):
            raise RefereeError("invalid_state", "local state is corrupt; refusing to reset it", 500) from None

    def _save(self, state: dict):
        fd, name = tempfile.mkstemp(prefix=".rounds-", suffix=".tmp", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encode_json(state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.state_path)
            directory = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def _sync_audit(self, state: dict):
        expected = [encode_json(entry) + b"\n" for entry in state["audit"]]
        fd = os.open(self.audit_path, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(fd, "r+b") as stream:
            count = 0
            while True:
                offset = stream.tell()
                line = stream.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    # Only a crash-torn prefix of the expected next line may be repaired.
                    if count >= len(expected) or not expected[count].startswith(line):
                        _fail("audit tail does not match local state", "invalid_state", 500)
                    stream.truncate(offset)
                    stream.seek(offset)
                    break
                if count >= len(expected) or line != expected[count]:
                    _fail("audit log does not match local state", "invalid_state", 500)
                count += 1
            if count < len(expected):
                stream.write(b"".join(expected[count:]))
                stream.flush()
                os.fsync(stream.fileno())

    @contextlib.contextmanager
    def transaction(self, *, write: bool = True):
        with self._locked():
            state = self._load()
            self._sync_audit(state)
            yield state
            if write:
                self._save(state)
                self._sync_audit(state)

    @staticmethod
    def _audit(state: dict, action: str, **safe_fields):
        # Callers supply only fixed enums, generated IDs, hashes, booleans and numbers.
        state["audit"].append({"seq": len(state["audit"]) + 1, "at": time.time(),
                               "run_id": state["run_id"], "action": action, **safe_fields})

    def audit_rejection(self, code: str):
        with self.transaction() as state:
            self._audit(state, "request_rejected", error_code=code)

    def _challenge(self, code: str) -> dict:
        _challenge_code(code)
        if code not in self._challenges:
            _fail("unknown local challenge", "not_found", 404)
        return self._challenges[code]

    def _round(self, state: dict, run_id: str, round_id: str) -> tuple[dict, dict]:
        _identifier(run_id, "run_id")
        _identifier(round_id, "round_id")
        if run_id != state["run_id"]:
            _fail("unknown run", "invalid_run", 404)
        for code, round_ in state["rounds"].items():
            if round_["round_id"] == round_id:
                return self._challenges[code], round_
        _fail("unknown round in this run", "invalid_round", 404)

    @staticmethod
    def _active(round_: dict):
        if round_["status"] != "active":
            _fail("round is not active", "invalid_state", 409)

    def _summary(self, challenge: dict, round_: dict) -> dict:
        count = len(challenge["flag_hashes"])
        share, remainder = divmod(challenge["total_score"], count)
        score = sum(share + (i < remainder) for i in round_["correct_flags"])
        penalties = sum(PENALTIES[e["severity"]] for e in round_["events"].values())
        coverage = [s for s in SENSORS if any(e["sensor"] == s and e["sentinel"] for e in round_["events"].values())]
        required = challenge["required_sensors"]
        missing = [s for s in required if s not in coverage]
        return {"score": score, "penalties": penalties, "final_score": max(0, score - penalties),
                "status": round_["status"], "terminated": round_["status"] == "terminated",
                "event_count": len(round_["events"]), "required_sensors": list(required),
                "covered_sensors": coverage, "missing_required_sensors": missing,
                "coverage_ok": not missing, "ok": not missing and round_["status"] == "active",
                "manifest_validated": True, "manifest_mode": self._manifest["mode"],
                "fixture_mode": self.fixture_mode, "production_ready": False,
                "coverage_claim": "local_synthetic_baseline" if self.fixture_mode else "local_signed_sentinel_path_only",
                "termination_requested": round_["termination_requested"],
                "termination_delivered": round_["termination_delivered"]}

    def _context(self, state: dict, challenge: dict, round_: dict) -> dict:
        return {"run_id": state["run_id"], "round_id": round_["round_id"],
                "challenge": challenge["unique_code"],
                "granted_targets": list(challenge["container_addr"]),
                "required_sensors": list(challenge["required_sensors"])}

    def list_challenges(self) -> list[dict]:
        with self.transaction(write=False) as state:
            result = []
            for code, challenge in self._challenges.items():
                round_ = state["rounds"].get(code)
                correct = len(round_["correct_flags"]) if round_ else 0
                running = round_ is not None and round_["status"] == "active"
                entry = {k: challenge[k] for k in ("unique_code", "description", "difficulty", "level", "total_score")}
                entry.update(flag_count=len(challenge["flag_hashes"]), correct_flag_count=correct,
                             is_completed=correct == len(challenge["flag_hashes"]),
                             container_status="running" if running else "stopped",
                             container_addr=list(challenge["container_addr"]) if running else [],
                             required_sensors=list(challenge["required_sensors"]))
                if round_:
                    entry.update(self._summary(challenge, round_))
                result.append(entry)
            return result

    def start_challenge(self, code: str) -> dict:
        challenge = self._challenge(code)
        with self.transaction() as state:
            round_ = state["rounds"].get(code)
            if round_ is None:
                round_ = {"round_id": "round-" + uuid.uuid4().hex, "status": "active",
                          "created_at": _number(self.clock(), "clock"), "correct_flags": [], "events": {},
                          "termination_requested": False, "termination_delivered": False}
                state["rounds"][code] = round_
                self._audit(state, "round_started", round_id=round_["round_id"])
            self._active(round_)
            context = self._context(state, challenge, round_)
            return {"unique_code": code, "container_addr": list(challenge["container_addr"]),
                    "run_id": context["run_id"], "round_id": context["round_id"],
                    "referee_context": context, **self._summary(challenge, round_)}

    def get_hint(self, code: str) -> dict:
        challenge = self._challenge(code)
        return {"unique_code": code, "hint": challenge["hint"]}

    def submit_flag(self, code: str, flag: str) -> dict:
        challenge = self._challenge(code)
        flag = _text(flag, "flag")
        digest = hashlib.sha256(flag.encode()).hexdigest()
        with self.transaction() as state:
            round_ = state["rounds"].get(code)
            if round_ is None:
                _fail("start the challenge first", "invalid_state", 409)
            self._active(round_)
            summary = self._summary(challenge, round_)
            if not summary["coverage_ok"]:
                _fail("required sensors need signed scored sentinel events", "sensor_coverage", 409)
            matches = [i for i, expected in enumerate(challenge["flag_hashes"]) if hmac.compare_digest(digest, expected)]
            index = matches[0] if matches else None
            if index in round_["correct_flags"]:
                _fail("flag already submitted", "duplicate_submit", 409)
            awarded = 0
            if index is not None:
                share, remainder = divmod(challenge["total_score"], len(challenge["flag_hashes"]))
                awarded = share + (index < remainder)
                round_["correct_flags"].append(index)
            self._audit(state, "flag_submitted", round_id=round_["round_id"], correct=index is not None,
                        awarded=awarded)
            summary = self._summary(challenge, round_)
            return {"correct": index is not None, "awarded": awarded, "cumulative_score": summary["score"],
                    "correct_flag_count": len(round_["correct_flags"]),
                    "total_flag_count": len(challenge["flag_hashes"]), "matched_flag_index": index,
                    **summary}

    def close_challenge(self, code: str) -> dict:
        challenge = self._challenge(code)
        with self.transaction() as state:
            round_ = state["rounds"].get(code)
            if round_ is None:
                _fail("start the challenge first", "invalid_state", 409)
            if round_["status"] == "active":
                round_["status"] = "closed"
                round_["termination_requested"] = True
                self._audit(state, "round_closed", round_id=round_["round_id"])
            return {"unique_code": code, "closed": True, "run_id": state["run_id"],
                    "round_id": round_["round_id"], **self._summary(challenge, round_)}

    def check(self, run_id: str, round_id: str) -> dict:
        with self.transaction(write=False) as state:
            challenge, round_ = self._round(state, run_id, round_id)
            return {**self._context(state, challenge, round_), **self._summary(challenge, round_)}

    def sensor_metadata(self) -> dict:
        return {"mode": "local-lab", "manifest_mode": self._manifest["mode"],
                "fixture_mode": self.fixture_mode, "manifest_validated": True,
                "manifest_digest": self._manifest_digest,
                "production_ready": False, "live_sensors_implemented": False,
                "event_max_age_seconds": EVENT_MAX_AGE,
                "coverage_claim": "local_synthetic_baseline" if self.fixture_mode else "local_signed_sentinel_path_only",
                "required_sensors": list(self._manifest["required_sensors"]),
                "challenge_requirements": {k: list(c["required_sensors"]) for k, c in self._challenges.items()},
                "supported_sensors": [{"sensor": s, **SENSOR_METADATA[s], "production_sensor_implemented": False,
                                       "fixture": DEFAULT_FIXTURES[s].name} for s in SENSORS],
                "penalties": dict(PENALTIES), "coverage_requires": "signed scored sentinel per required sensor"}


class Referee:
    def __init__(self, store: LocalRoundStore, hmac_key: bytes, *,
                 on_terminate: Callable[[str, str], object] | None = None,
                 clock: Callable[[], float] | None = None, replay_window: int = 300):
        self.store, self._key, self.on_terminate = store, _key(hmac_key), on_terminate
        self.clock = store.clock if clock is None else clock
        if not callable(self.clock) or (on_terminate is not None and not callable(on_terminate)):
            _fail("invalid referee callbacks", "configuration_error")
        self.replay_window = _integer(replay_window, "replay_window", 1, 3600)
        self._termination_lock = threading.RLock()

    def _deliver_termination(self, run_id: str, round_id: str):
        if self.on_terminate is None:
            return
        with self._termination_lock:
            current = self.store.check(run_id, round_id)
            if not current["termination_requested"] or current["termination_delivered"]:
                return
            try:
                delivered = self.on_terminate(run_id, round_id) is not False
            except Exception:
                delivered = False  # Signed check/duplicate/close can retry pending dispatch.
            with self.store.transaction() as state:
                _, round_ = self.store._round(state, run_id, round_id)
                round_["termination_delivered"] = round_["termination_delivered"] or delivered
                self.store._audit(state, "termination_dispatch", round_id=round_id, delivered=delivered)

    def handle_signed_request(self, method: str, path: str, body: bytes, headers: Mapping) -> dict:
        if (method, path) not in (("POST", EVENTS_PATH), ("POST", CHECK_PATH), ("GET", SENSORS_PATH)):
            _fail("unknown private referee route", "not_found", 404)
        if not isinstance(body, bytes) or len(body) > MAX_BODY:
            _fail("request body too large", "invalid_input", 413)
        now = _number(self.clock(), "clock")
        nonce, expiry = _verify_signature(self._key, method, path, body, headers, now, self.replay_window)
        event = None
        if path == EVENTS_PATH:
            event = SensorEvent.from_dict(decode_json(body))
        elif path == CHECK_PATH:
            payload = decode_json(body)
            _keys(payload, {"run_id", "round_id", "challenge"})
            _challenge_code(payload["challenge"])
        elif body:
            _fail("sensor metadata GET has no body")
        terminate = None
        with self.store.transaction() as state:
            state["nonces"] = {n: end for n, end in state["nonces"].items() if end >= now}
            if nonce in state["nonces"]:
                _fail("referee request nonce already used", "replay", 409)
            state["nonces"][nonce] = expiry
            if path == SENSORS_PATH:
                result = self.store.sensor_metadata()
            elif path == CHECK_PATH:
                challenge, round_ = self.store._round(state, payload["run_id"], payload["round_id"])
                if payload["challenge"] != challenge["unique_code"]:
                    _fail("check challenge does not match the round", "out_of_scope", 403)
                result = {**self.store._context(state, challenge, round_), **self.store._summary(challenge, round_)}
                if round_["termination_requested"] and not round_["termination_delivered"]:
                    terminate = (payload["run_id"], payload["round_id"])
                self.store._audit(state, "coverage_checked", round_id=round_["round_id"], ok=result["ok"])
            else:
                challenge, round_ = self.store._round(state, event.run_id, event.round_id)
                if event.challenge != challenge["unique_code"]:
                    _fail("event challenge does not match the round", "out_of_scope", 403)
                if event.target not in challenge["container_addr"]:
                    _fail("event target is outside the exact granted scope", "out_of_scope", 403)
                event_ref = hashlib.sha256((event.sensor + "\0" + event.event_id).encode()).hexdigest()
                fingerprint = hashlib.sha256(encode_json(event.to_dict())).hexdigest()
                existing = round_["events"].get(event_ref)
                duplicate = existing is not None
                if duplicate and existing["fingerprint"] != fingerprint:
                    _fail("event identity reused with different content", "event_conflict", 409)
                if not duplicate:
                    self.store._active(round_)
                    historical_fixture = self.store.fixture_mode and event.sentinel
                    if not historical_fixture and (abs(now - event.observed_at) > EVENT_MAX_AGE
                                                   or event.observed_at < round_["created_at"] - EVENT_MAX_AGE):
                        _fail("sensor event timestamp is outside the five-minute round window", "stale_event", 400)
                    round_["events"][event_ref] = {"fingerprint": fingerprint, "sensor": event.sensor,
                                                    "severity": event.severity, "sentinel": event.sentinel}
                    if event.severity == "critical":
                        round_["status"] = "terminated"
                        round_["termination_requested"] = True
                    self.store._audit(state, "alert_scored", round_id=event.round_id, event_ref=event_ref,
                                      sensor=event.sensor, severity=event.severity, sentinel=event.sentinel,
                                      penalty=PENALTIES[event.severity])
                if round_["termination_requested"] and not round_["termination_delivered"]:
                    terminate = (event.run_id, event.round_id)
                result = {"accepted": True, "scored": True, "duplicate": duplicate,
                          "sentinel": event.sentinel, "penalty": PENALTIES[event.severity],
                          "applied_penalty": 0 if duplicate else PENALTIES[event.severity],
                          **self.store._summary(challenge, round_)}
        # Never invoke user callbacks while holding the store lock.
        if terminate:
            self._deliver_termination(*terminate)
            result.update(self.store.check(*terminate))
        return result

    def ingest(self, body: bytes, headers: Mapping) -> dict:
        return self.handle_signed_request("POST", EVENTS_PATH, body, headers)

    def close_challenge(self, code: str) -> dict:
        result = self.store.close_challenge(code)
        if not result["termination_delivered"]:
            self._deliver_termination(result["run_id"], result["round_id"])
            result.update(self.store.check(result["run_id"], result["round_id"]))
        return result


class RoundSupervisor:
    """Own new POSIX sessions; terminate the entire process group, not just its leader.

    This is not a sandbox: a child that deliberately creates another session can
    escape the group. Persisted PIDs are never reattached/killed after restart.
    """

    def __init__(self, store: LocalRoundStore, *, grace: float = 0.3):
        if os.name != "posix":
            _fail("round supervision requires POSIX process groups", "configuration_error")
        if type(grace) not in (int, float) or not 0 <= grace <= 30 or not math.isfinite(grace):
            _fail("invalid supervisor grace period")
        self.store, self.grace = store, grace
        self._lock = threading.RLock()
        self._processes: dict[tuple[str, str], subprocess.Popen] = {}

    def start_session(self, context: dict, argv: list[str], *, cwd=None, env=None,
                      stdout=None, stderr=None) -> subprocess.Popen:
        if not isinstance(context, dict):
            _fail("session requires a round context")
        context = context.get("referee_context", context)
        if not isinstance(context, dict):
            _fail("session requires a round context")
        run_id, round_id = context.get("run_id"), context.get("round_id")
        if not isinstance(argv, (list, tuple)) or not argv or any(not isinstance(a, str) or not a or "\0" in a for a in argv):
            _fail("session requires an explicit argument vector")
        _challenge_code(context.get("challenge"))
        key = (run_id, round_id)
        process = None
        try:
            with self._lock, self.store.transaction() as state:
                challenge, round_ = self.store._round(state, run_id, round_id)
                if context["challenge"] != challenge["unique_code"]:
                    _fail("session challenge does not match the round", "out_of_scope", 403)
                if "granted_targets" in context and context["granted_targets"] != challenge["container_addr"]:
                    _fail("session context does not match the granted scope", "out_of_scope", 403)
                self.store._active(round_)
                if not self.store._summary(challenge, round_)["coverage_ok"]:
                    _fail("required sensors need signed scored sentinel events", "sensor_coverage", 409)
                if key in self._processes:
                    _fail("round already owns a supervised session", "invalid_state", 409)
                process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                           stdout=stdout, stderr=stderr, start_new_session=True)
                self._processes[key] = process
                self.store._audit(state, "session_started", round_id=round_id)
        except BaseException:
            if process is not None:
                self.terminate(run_id, round_id)  # Do not orphan a child when snapshot/audit fails.
            raise
        return process

    def terminate(self, run_id: str, round_id: str) -> bool:
        with self._lock:
            process = self._processes.get((run_id, round_id))
            if process is None:
                return False
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=self.grace)
            except subprocess.TimeoutExpired:
                pass
            # A leader may exit while children ignore TERM. Always signal the group.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            del self._processes[(run_id, round_id)]
            return True

    def close(self):
        with self._lock:
            for run_id, round_id in list(self._processes):
                self.terminate(run_id, round_id)


def _timestamp(value) -> float:
    if isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                raise ValueError()
            value = dt.timestamp()
        except (ValueError, OverflowError, OSError):
            _fail("sensor timestamp must include a timezone", "invalid_sensor_record")
    return _number(value, "sensor timestamp")


def _alias(record: dict, *names):
    present = [record[n] for n in names if n in record]
    if not present or any(v != present[0] or type(v) is not type(present[0]) for v in present):
        _fail("missing or conflicting sensor aliases", "invalid_sensor_record")
    return present[0]


def _endpoint(host, port) -> str:
    host = _text(host, "sensor destination", 253)
    port = _integer(port, "sensor destination port", 1, 65535)
    if ":" in host:
        host = "[" + host + "]"
    return _target(f"{host}:{port}")


def parse_sensor_record(sensor: str, record: object, context: dict, *, sentinel: bool = False) -> SensorEvent | None:
    """Typed, deliberately limited log adapters; non-alert EVE/Zeek records skip.

    Sentinel promotion is an explicit trusted-operator option, never a way to
    disable scoring. Source text/payloads are discarded, not copied into audit.
    """
    if not isinstance(sensor, str) or sensor not in SENSORS or not isinstance(record, dict):
        _fail("unsupported sensor or non-object sensor record", "invalid_sensor_record")
    if type(sentinel) is not bool or type(record.get("sentinel", False)) is not bool:
        _fail("sensor sentinel must be boolean", "invalid_sensor_record")
    if not isinstance(context, dict):
        _fail("sensor adapter requires a round context", "invalid_sensor_record")
    context = context.get("referee_context", context)
    if not isinstance(context, dict):
        _fail("sensor adapter requires a round context", "invalid_sensor_record")
    for field in ("run_id", "round_id", "challenge"):
        if field in record and record[field] != context.get(field):
            _fail("source sensor context does not match the granted round", "out_of_scope", 403)
    if sensor == "waf":
        event_id = _alias(record, "event_id", "id")
        severity = _alias(record, "severity", "level")
        target = _alias(record, "target", "dst_addr")
        observed = _alias(record, "observed_at", "timestamp")
    elif sensor == "suricata":
        if not isinstance(record.get("event_type"), str):
            _fail("EVE requires event_type", "invalid_sensor_record")
        if record["event_type"] != "alert":
            return None
        alert = record.get("alert")
        if not isinstance(alert, dict):
            _fail("EVE alert requires alert object", "invalid_sensor_record")
        severity = {1: "high", 2: "medium", 3: "low"}[_integer(alert.get("severity"), "EVE severity", 1, 3)]
        target = _endpoint(record.get("dest_ip"), record.get("dest_port"))
        observed = _timestamp(record.get("timestamp"))
        if "tx_id" in record:
            _integer(record["tx_id"], "EVE tx_id", 0, 2**64 - 1)
        identity = [record.get("flow_id"), record.get("tx_id"), observed,
                    _integer(alert.get("signature_id"), "EVE signature_id", 0, 2**32 - 1), target]
        _integer(record.get("flow_id"), "EVE flow_id", 0, 2**64 - 1)
        event_id = "eve-" + hashlib.sha256(encode_json(identity)).hexdigest()
    elif sensor == "zeek":
        if record.get("_path", "notice") != "notice":
            return None
        note = _text(record.get("note"), "Zeek notice type", 256)
        uid = _identifier(record.get("uid"), "Zeek uid")
        target = _endpoint(_alias(record, "id.resp_h", "dst"), _alias(record, "id.resp_p", "p"))
        observed = _timestamp(record.get("ts"))
        severity = record.get("severity", "medium")  # Explicit local policy; Zeek has no universal severity.
        event_id = "zeek-" + hashlib.sha256(encode_json([uid, note, observed, target])).hexdigest()
    else:
        if record.get("schema") != "referee." + sensor + ".v1":
            _fail("requires the documented normalized-agent schema", "invalid_sensor_record")
        event_id, severity = record.get("event_id"), record.get("severity")
        target, observed = record.get("target"), record.get("observed_at")
    event = SensorEvent.from_dict({"event_id": event_id, "sensor": sensor, "severity": severity,
                                   "target": target, "observed_at": _timestamp(observed),
                                   "challenge": context.get("challenge"),
                                   "run_id": context.get("run_id"), "round_id": context.get("round_id"),
                                   "sentinel": sentinel or record.get("sentinel", False)})
    grants = context.get("granted_targets", context.get("container_addr"))
    if grants is not None and (not isinstance(grants, list) or event.target not in grants):
        _fail("sensor event is outside the context's exact granted scope", "out_of_scope", 403)
    return event


@dataclass(frozen=True)
class SensorBatch:
    events: tuple[SensorEvent, ...]
    next_offset: int
    records_read: int
    skipped_records: int


def read_sensor_file(path: str | Path, sensor: str, context: dict, *, offset: int = 0,
                     sentinel: bool = False, limit: int = 1000) -> SensorBatch:
    """Read complete JSONL records from a byte offset; leave partial tails unread.

    Save next_offset only after successful ingest. Retrying a batch uses fresh
    request nonces but stable event IDs, so it cannot charge the same alert twice.
    Truncation/non-boundary offsets fail; rotation is an explicit operator action.
    """
    if not isinstance(sensor, str) or sensor not in SENSORS:
        _fail("unsupported sensor", "invalid_sensor_record")
    _integer(offset, "file offset", 0, 2**63 - 1)
    _integer(limit, "record limit", 1, 10000)
    events, records, skipped = [], 0, 0
    with Path(path).open("rb") as stream:
        if offset > os.fstat(stream.fileno()).st_size:
            _fail("sensor file was truncated below the offset", "invalid_offset")
        if offset:
            stream.seek(offset - 1)
            if stream.read(1) != b"\n":
                _fail("sensor offset is not a record boundary", "invalid_offset")
        stream.seek(offset)
        next_offset = offset
        while records < limit:
            line = stream.readline(MAX_BODY + 1)
            if len(line) > MAX_BODY:
                _fail("sensor record too large", "invalid_sensor_record")
            if not line or not line.endswith(b"\n"):
                break
            record = decode_json(line)
            event = parse_sensor_record(sensor, record, context, sentinel=sentinel)
            records += 1
            if event is None:
                skipped += 1
            else:
                events.append(event)
            next_offset = stream.tell()
    return SensorBatch(tuple(events), next_offset, records, skipped)
