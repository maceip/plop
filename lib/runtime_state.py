#!/usr/bin/env python3
"""One transactional store for engagement, grant, operation and access state.

SQLite is used as a single embedded transactional core store: foreign keys
are enforced per connection, schema creation is atomic and the engagement
state lives outside a fact-graph store so ``sapper init --force`` cannot erase
it.  Every mutation that models can observe goes through an explicit transition
or budget transaction; a stale lease/fence cannot overwrite a newer worker.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from runtime_schemas import (
    ARTIFACT_TRANSITIONS,
    CHANNEL_TRANSITIONS,
    INSTALLATION_TRANSITIONS,
    OPERATION_TRANSITIONS,
    SCHEMA_VERSION,
    TERMINAL_OPERATION_STATES,
    BudgetPolicy,
    Operation,
    OperationRequest,
    SchemaError,
    SubmitResult,
    canonical_json,
    budget_class_for,
)

DEFAULT_RUNTIME_DIR = ".sapper-control"
DB_NAME = "runtime-state.sqlite3"
MAX_BUDGET_AMOUNT = 1 << 40


class StateError(RuntimeError):
    """A durable-state access failed and must be surfaced, not swallowed."""


class AuthorizationError(StateError):
    """The request is not authorized by the stored engagement/grant."""


class IdempotencyConflict(StateError):
    """A caller reused its request id for a different request digest."""


class BudgetExhausted(StateError):
    """A class-specific exposure budget has no remaining capacity."""


class LeaseError(StateError):
    """A lease/fence token is stale, missing or expired."""


class StateIntegrityError(StateError):
    """The database failed startup integrity validation."""


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def _now(now: float | None) -> float:
    return time.time() if now is None else float(now)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    authorization_json TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    status TEXT NOT NULL,
    expires_at REAL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    authority TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT 'linux',
    fingerprint TEXT,
    source TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'proposed',
    UNIQUE (engagement_id, authority)
);
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    resource_pattern_json TEXT NOT NULL,
    actions_json TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    discovery_allowed INTEGER NOT NULL DEFAULT 0,
    forwarding_allowed INTEGER NOT NULL DEFAULT 0,
    persistence_allowed INTEGER NOT NULL DEFAULT 0,
    transport_policy_json TEXT NOT NULL,
    approval_ref TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    secret_ref TEXT NOT NULL,
    account_ref TEXT NOT NULL,
    expires_at REAL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS operations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE RESTRICT,
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE RESTRICT,
    principal_id TEXT NOT NULL,
    operator_request_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    request_json TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    fence_token INTEGER NOT NULL,
    budget_class TEXT NOT NULL,
    current_attempt INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    completed_at REAL,
    uncertainty_reason TEXT,
    UNIQUE (principal_id, operator_request_id)
);
CREATE TABLE IF NOT EXISTS attempts (
    id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    sequence INTEGER NOT NULL,
    dispatch_json_hash TEXT NOT NULL,
    dispatch_state TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    result_ref TEXT,
    error_code TEXT,
    uncertain INTEGER NOT NULL DEFAULT 0,
    UNIQUE (operation_id, sequence)
);
CREATE TABLE IF NOT EXISTS channels (
    id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    credential_id TEXT REFERENCES credentials(id) ON DELETE SET NULL,
    host_fingerprint TEXT,
    account TEXT,
    privileges TEXT,
    transport_profile TEXT NOT NULL,
    endpoint_ref TEXT,
    epoch INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL,
    last_proof_at REAL,
    expires_at REAL,
    capabilities_json TEXT NOT NULL DEFAULT '{}',
    exposure_counters_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS streams (
    id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    stream_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    request_limit INTEGER NOT NULL,
    response_limit INTEGER NOT NULL,
    bytes_used INTEGER NOT NULL DEFAULT 0,
    opened_at REAL NOT NULL,
    closed_at REAL,
    UNIQUE (channel_id, stream_id)
);
CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    via_channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    resource_pattern_json TEXT NOT NULL,
    state TEXT NOT NULL,
    lease_epoch INTEGER NOT NULL,
    egress_policy_json TEXT NOT NULL,
    created_at REAL NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    operation_id TEXT REFERENCES operations(id) ON DELETE SET NULL,
    endpoint_ref TEXT,
    kind TEXT NOT NULL,
    remote_locator_ref TEXT,
    fingerprint TEXT,
    disposition TEXT NOT NULL,
    removal_result TEXT,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS installations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    agent_instance_id TEXT NOT NULL,
    platform_adapter TEXT NOT NULL,
    service_identity TEXT,
    manifest_ref TEXT,
    credential_ref TEXT,
    desired_state TEXT NOT NULL,
    observed_state TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    last_verified_at REAL,
    bootstrap_attempts INTEGER NOT NULL DEFAULT 0,
    expires_at REAL,
    revoked_at REAL,
    created_at REAL NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS remote_jobs (
    id TEXT PRIMARY KEY,
    agent_instance_id TEXT NOT NULL,
    operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    attempt_sequence INTEGER NOT NULL,
    request_digest TEXT NOT NULL,
    state TEXT NOT NULL,
    expiry REAL,
    result_ref TEXT
);
CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    operation_id TEXT REFERENCES operations(id) ON DELETE CASCADE,
    attempt_id TEXT REFERENCES attempts(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    digest_ref TEXT NOT NULL,
    timestamp REAL NOT NULL,
    structured_json TEXT NOT NULL,
    safety_label TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
    owner_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    fence_token INTEGER NOT NULL,
    heartbeat_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY (owner_id, object_id)
);
CREATE TABLE IF NOT EXISTS budget_usage (
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    budget_class TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    window_started_at REAL,
    window_used INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL,
    PRIMARY KEY (grant_id, budget_class)
);
CREATE TABLE IF NOT EXISTS migration_log (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_operations_status ON operations(status);
CREATE INDEX IF NOT EXISTS idx_attempts_operation ON attempts(operation_id);
CREATE INDEX IF NOT EXISTS idx_observations_operation ON observations(operation_id);
CREATE TABLE IF NOT EXISTS transport_retry_windows (
    grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    window_started_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (grant_id, endpoint)
);
CREATE TABLE IF NOT EXISTS request_queue (
    operation_id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL REFERENCES installations(id) ON DELETE CASCADE,
    request_json TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    frame_type TEXT NOT NULL,
    state TEXT NOT NULL,
    result_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    acked_at REAL,
    cancel_requested_at REAL,
    canceled_acked_at REAL
);
CREATE INDEX IF NOT EXISTS request_queue_pending ON request_queue(installation_id, state);
CREATE TABLE IF NOT EXISTS installation_runtime (
    installation_id TEXT PRIMARY KEY REFERENCES installations(id) ON DELETE CASCADE,
    config_revision INTEGER NOT NULL DEFAULT 0,
    config_acked INTEGER NOT NULL DEFAULT 0,
    pause_until REAL NOT NULL DEFAULT 0,
    last_authenticated_at REAL,
    last_contact_profile TEXT,
    last_result_at REAL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS installation_registrations (
    installation_id TEXT PRIMARY KEY REFERENCES installations(id) ON DELETE CASCADE,
    registration_json TEXT NOT NULL,
    core_json TEXT NOT NULL,
    updated_at REAL NOT NULL
);
"""


@dataclass(frozen=True)
class GrantRecord:
    id: str
    engagement_id: str
    addresses: tuple[str, ...]
    actions: tuple[str, ...]
    budgets: BudgetPolicy
    discovery_allowed: bool
    forwarding_allowed: bool
    persistence_allowed: bool
    transport_profiles: tuple[str, ...]
    approval_ref: str
    expires_at: float | None
    revoked: bool


class RuntimeState:
    """Transactional engagement/operation store, safe for concurrent workers."""

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.db_path = self.root / DB_NAME

    # -- lifecycle ---------------------------------------------------------
    def _ensure_directory(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def open(self) -> "RuntimeState":
        self._ensure_directory()
        existed = self.db_path.exists()
        with self._connect() as conn:
            # WAL is persistent once set; re-setting it can fail while another
            # worker holds a write lock, so retry briefly and tolerate failure.
            for attempt in range(20):
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() or attempt == 19:
                        raise StateIntegrityError(f"cannot enable WAL journal mode: {exc}") from exc
                    time.sleep(0.05)
            conn.executescript(SCHEMA_SQL)
            # Existing databases predate the contact telemetry columns.  Do
            # the migration under one write transaction and re-read the column
            # sets after acquiring it: concurrent workers may all have opened
            # the same older schema before any of them altered it.
            conn.execute("BEGIN IMMEDIATE")
            try:
                runtime_columns = {
                    row[1] for row in conn.execute(
                        "PRAGMA table_info(installation_runtime)")}
                for column, declaration in (
                        ("last_authenticated_at", "REAL"),
                        ("last_contact_profile", "TEXT"),
                        ("last_result_at", "REAL"),
                        ("cancel_requested_at", "REAL"),
                        ("canceled_acked_at", "REAL")):
                    if column not in runtime_columns:
                        conn.execute(
                            f"ALTER TABLE installation_runtime ADD COLUMN {column} {declaration}")
                queue_columns = {
                    row[1] for row in conn.execute(
                        "PRAGMA table_info(request_queue)")}
                for column, declaration in (
                        ("cancel_requested_at", "REAL"),
                        ("canceled_acked_at", "REAL")):
                    if column not in queue_columns:
                        conn.execute(
                            f"ALTER TABLE request_queue ADD COLUMN {column} {declaration}")
                route_columns = {
                    row[1] for row in conn.execute("PRAGMA table_info(routes)")}
                for column, declaration in (
                        ("created_at", "REAL NOT NULL DEFAULT 0"),
                        ("updated_at", "REAL NOT NULL DEFAULT 0")):
                    if column not in route_columns:
                        conn.execute(
                            f"ALTER TABLE routes ADD COLUMN {column} {declaration}")
                installation_columns = {
                    row[1] for row in conn.execute(
                        "PRAGMA table_info(installations)")}
                for column, declaration in (
                        ("created_at", "REAL NOT NULL DEFAULT 0"),
                        ("updated_at", "REAL NOT NULL DEFAULT 0")):
                    if column not in installation_columns:
                        conn.execute(
                            f"ALTER TABLE installations ADD COLUMN {column} {declaration}")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")
            conn.execute(
                "INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            stored = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
            if stored is not None and int(stored["value"]) != SCHEMA_VERSION:
                raise StateIntegrityError(
                    f"runtime schema version {stored['value']} does not match {SCHEMA_VERSION}")
        if not existed:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        self.integrity_check()
        return self

    def integrity_check(self) -> None:
        with self._connect() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
        if row is None or row[0] != "ok":
            raise StateIntegrityError(f"runtime database integrity_check failed: {row[0] if row else 'no result'}")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.root.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # -- authorization records --------------------------------------------
    def create_engagement(self, authorization: Mapping[str, Any], policy: Mapping[str, Any],
                          *, expires_at: float | None = None, engagement_id: str | None = None,
                          now: float | None = None) -> str:
        engagement_id = engagement_id or new_id("eng")
        stamp = _now(now)
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO engagements(id, authorization_json, policy_json, status, expires_at, created_at, updated_at) "
                "VALUES (?, ?, ?, 'active', ?, ?, ?)",
                (engagement_id, canonical_json(authorization), canonical_json(policy), expires_at, stamp, stamp),
            )
        return engagement_id

    def add_resource(self, engagement_id: str, authority: str, *, platform: str = "linux",
                     fingerprint: str | None = None, source: str = "operator",
                     resource_id: str | None = None, now: float | None = None) -> str:
        from runtime_schemas import canonical_authority, format_authority
        host, port = canonical_authority(authority)
        canonical = format_authority(host, port)
        resource_id = resource_id or new_id("res")
        stamp = _now(now)
        with self._transaction() as conn:
            self._require_engagement(conn, engagement_id)
            try:
                conn.execute(
                    "INSERT INTO resources(id, engagement_id, authority, platform, fingerprint, source, state) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'proposed')",
                    (resource_id, engagement_id, canonical, platform, fingerprint, source),
                )
            except sqlite3.IntegrityError as exc:
                raise StateError(f"resource {canonical} already exists for engagement") from exc
        return resource_id

    def create_grant(self, engagement_id: str, *, addresses: Sequence[str], actions: Sequence[str],
                     budgets: BudgetPolicy | Mapping[str, Any] | None = None,
                     discovery_allowed: bool = False, forwarding_allowed: bool = False,
                     persistence_allowed: bool = False,
                     transport_profiles: Sequence[str] = ("native_ssh",),
                     approval_ref: str = "operator", expires_at: float | None = None,
                     grant_id: str | None = None, now: float | None = None) -> str:
        from runtime_schemas import canonical_authority, format_authority, transport_profile
        if not addresses:
            raise AuthorizationError("a grant must authorize at least one resource")
        if not approval_ref:
            raise AuthorizationError("a grant requires an approval reference")
        canonical: list[str] = []
        for address in addresses:
            host, port = canonical_authority(address)
            canonical.append(format_authority(host, port))
        canonical = sorted(set(canonical))
        action_set = tuple(sorted({str(action) for action in actions}))
        if not action_set:
            raise AuthorizationError("a grant must authorize at least one action")
        for action in action_set:
            Operation(action)  # raises for unknown method classes
        profile_names = tuple(dict.fromkeys(str(name) for name in transport_profiles))
        if not profile_names:
            raise AuthorizationError("a grant must name at least one transport profile")
        for name in profile_names:
            transport_profile(name)
        policy = budgets if isinstance(budgets, BudgetPolicy) else BudgetPolicy.from_mapping(budgets)
        grant_id = grant_id or new_id("grant")
        stamp = _now(now)
        with self._transaction() as conn:
            self._require_engagement(conn, engagement_id)
            conn.execute(
                "INSERT INTO grants(id, engagement_id, resource_pattern_json, actions_json, budget_json, "
                "discovery_allowed, forwarding_allowed, persistence_allowed, transport_policy_json, "
                "approval_ref, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (grant_id, engagement_id, canonical_json(canonical), canonical_json(list(action_set)),
                 canonical_json(policy.to_mapping()), int(bool(discovery_allowed)), int(bool(forwarding_allowed)),
                 int(bool(persistence_allowed)), canonical_json(list(profile_names)), approval_ref, stamp, expires_at),
            )
            for address in canonical:
                existing = conn.execute(
                    "SELECT id FROM resources WHERE engagement_id=? AND authority=?", (engagement_id, address)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO resources(id, engagement_id, authority, platform, source, state) "
                        "VALUES (?, ?, ?, 'linux', 'grant', 'authorized')",
                        (new_id("res"), engagement_id, address),
                    )
                else:
                    conn.execute("UPDATE resources SET state='authorized' WHERE id=?", (existing["id"],))
        return grant_id

    def load_grant(self, grant_id: str) -> GrantRecord:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"unknown grant {grant_id!r}")
        return GrantRecord(
            id=row["id"], engagement_id=row["engagement_id"],
            addresses=tuple(json.loads(row["resource_pattern_json"])),
            actions=tuple(json.loads(row["actions_json"])),
            budgets=BudgetPolicy.from_mapping(json.loads(row["budget_json"])),
            discovery_allowed=bool(row["discovery_allowed"]),
            forwarding_allowed=bool(row["forwarding_allowed"]),
            persistence_allowed=bool(row["persistence_allowed"]),
            transport_profiles=tuple(json.loads(row["transport_policy_json"])),
            approval_ref=row["approval_ref"], expires_at=row["expires_at"],
            revoked=row["revoked_at"] is not None,
        )

    def ensure_engagement(self, challenge: str, *, authorization: Mapping[str, Any],
                          policy: Mapping[str, Any], addresses: Sequence[str], actions: Sequence[str],
                          budgets: BudgetPolicy | None = None, transport_profiles: Sequence[str] = ("native_ssh",),
                          approval_ref: str | None = None) -> tuple[str, str]:
        """Atomically get or create the single engagement for a challenge.

        A deterministic engagement id prevents two parallel workers from
        creating duplicate engagements: the loser of the insert race observes
        the winner and reuses it.  Scope is validated against the stored grant
        before reuse.
        """
        from runtime_schemas import canonical_authority, format_authority
        canonical = sorted({format_authority(*canonical_authority(item)) for item in addresses})
        digest = __import__("hashlib").sha256(challenge.encode("utf-8")).hexdigest()[:16]
        engagement_id = f"eng_{digest}"
        existing = self._engagement_by_id(engagement_id)
        if existing is not None:
            return self._reuse_engagement(engagement_id, canonical)
        try:
            self._create_engagement_and_grant(
                engagement_id, authorization, policy, canonical, actions,
                budgets or BudgetPolicy(), tuple(transport_profiles),
                approval_ref or f"challenge:{challenge}")
        except sqlite3.IntegrityError:
            return self._reuse_engagement(engagement_id, canonical)
        return engagement_id, self.engagement_grant(engagement_id)

    def _engagement_by_id(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        return dict(row) if row else None

    def _reuse_engagement(self, engagement_id: str, canonical: list[str]) -> tuple[str, str]:
        stored = list(self.engagement_addresses(engagement_id))
        if stored != canonical:
            raise AuthorizationError("existing engagement must match the exact challenge and target set")
        self.require_engagement_active(engagement_id)
        return engagement_id, self.engagement_grant(engagement_id)

    def _create_engagement_and_grant(self, engagement_id: str, authorization: Mapping[str, Any],
                                     policy: Mapping[str, Any], canonical: list[str],
                                     actions: Sequence[str], budgets: BudgetPolicy,
                                     transport_profiles: tuple[str, ...], approval_ref: str) -> None:
        from runtime_schemas import Operation, transport_profile
        action_set = tuple(sorted({str(action) for action in actions}))
        if not action_set:
            raise AuthorizationError("a grant must authorize at least one action")
        for action in action_set:
            Operation(action)
        for name in transport_profiles:
            transport_profile(name)
        stamp = _now(None)
        grant_id = "grant_" + secrets.token_hex(8)
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO engagements(id, authorization_json, policy_json, status, expires_at, created_at, updated_at) "
                "VALUES (?, ?, ?, 'active', NULL, ?, ?)",
                (engagement_id, canonical_json(authorization), canonical_json(policy), stamp, stamp),
            )
            conn.execute(
                "INSERT INTO grants(id, engagement_id, resource_pattern_json, actions_json, budget_json, "
                "discovery_allowed, forwarding_allowed, persistence_allowed, transport_policy_json, "
                "approval_ref, created_at) VALUES (?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?)",
                (grant_id, engagement_id, canonical_json(canonical), canonical_json(list(action_set)),
                 canonical_json(budgets.to_mapping()), canonical_json(list(transport_profiles)),
                 approval_ref, stamp),
            )
            for address in canonical:
                conn.execute(
                    "INSERT INTO resources(id, engagement_id, authority, source, state) "
                    "VALUES (?, ?, ?, 'grant', 'authorized')",
                    (new_id("res"), engagement_id, address),
                )

    def find_engagement(self, challenge: str) -> str | None:
        """Find an engagement previously bound to an arena challenge code."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT e.id, e.authorization_json FROM engagements e ORDER BY e.created_at ASC"
            ).fetchall()
        for row in rows:
            try:
                authorization = json.loads(row["authorization_json"])
            except ValueError:
                continue
            if isinstance(authorization, dict) and authorization.get("challenge") == challenge:
                return row["id"]
        return None

    def engagement_addresses(self, engagement_id: str) -> tuple[str, ...]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT resource_pattern_json FROM grants WHERE engagement_id=? AND revoked_at IS NULL "
                "ORDER BY created_at ASC LIMIT 1", (engagement_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"engagement {engagement_id} has no active grant")
        return tuple(json.loads(row["resource_pattern_json"]))

    def engagement_grant(self, engagement_id: str) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM grants WHERE engagement_id=? AND revoked_at IS NULL "
                "ORDER BY created_at ASC LIMIT 1", (engagement_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"engagement {engagement_id} has no active grant")
        return row["id"]

    def require_engagement_active(self, engagement_id: str, *, now: float | None = None) -> None:
        stamp = _now(now)
        with self._connect() as conn:
            row = self._require_engagement(conn, engagement_id)
        if row["status"] != "active":
            raise AuthorizationError(f"engagement {engagement_id} is {row['status']}")
        if row["expires_at"] is not None and row["expires_at"] <= stamp:
            raise AuthorizationError(f"engagement {engagement_id} has expired")

    def describe_engagement(self, engagement_id: str, grant_id: str) -> dict[str, Any]:
        grant = self.load_grant(grant_id)
        self.require_engagement_active(engagement_id)
        return {
            "engagement_id": engagement_id,
            "grant_id": grant_id,
            "addresses": list(grant.addresses),
            "actions": list(grant.actions),
            "transport_profiles": list(grant.transport_profiles),
            "discovery_allowed": grant.discovery_allowed,
            "forwarding_allowed": grant.forwarding_allowed,
            "persistence_allowed": grant.persistence_allowed,
            "budgets": grant.budgets.to_mapping(),
        }

    def revoke_grant(self, grant_id: str, *, now: float | None = None) -> None:
        with self._transaction() as conn:
            cursor = conn.execute("UPDATE grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                                  (_now(now), grant_id))
            if cursor.rowcount == 0:
                if conn.execute("SELECT 1 FROM grants WHERE id=?", (grant_id,)).fetchone() is None:
                    raise AuthorizationError(f"unknown grant {grant_id!r}")

    def grant_object(self, engagement_id: str, grant_id: str, resource_id: str, operation: Operation,
                     *, credential_ref: str | None, now: float | None = None) -> GrantRecord:
        """Authorize one operation against stored engagement and grant state.

        Runs before any socket is opened.  Any mismatch is a typed denial.
        """
        stamp = _now(now)
        with self._connect() as conn:
            engagement = self._require_engagement(conn, engagement_id)
            if engagement["status"] != "active":
                raise AuthorizationError(f"engagement {engagement_id} is {engagement['status']}")
            if engagement["expires_at"] is not None and engagement["expires_at"] <= stamp:
                raise AuthorizationError(f"engagement {engagement_id} has expired")
            row = conn.execute("SELECT * FROM grants WHERE id=? AND engagement_id=?",
                               (grant_id, engagement_id)).fetchone()
            if row is None:
                raise AuthorizationError(f"operation grant {grant_id!r} is not part of engagement {engagement_id}")
            if row["revoked_at"] is not None:
                raise AuthorizationError(f"grant {grant_id} has been revoked")
            if row["expires_at"] is not None and row["expires_at"] <= stamp:
                raise AuthorizationError(f"grant {grant_id} has expired")
            resource = conn.execute(
                "SELECT * FROM resources WHERE id=? AND engagement_id=?", (resource_id, engagement_id)
            ).fetchone()
            if resource is None:
                raise AuthorizationError(f"resource {resource_id!r} is not part of engagement {engagement_id}")
            grant = GrantRecord(
                id=row["id"], engagement_id=row["engagement_id"],
                addresses=tuple(json.loads(row["resource_pattern_json"])),
                actions=tuple(json.loads(row["actions_json"])),
                budgets=BudgetPolicy.from_mapping(json.loads(row["budget_json"])),
                discovery_allowed=bool(row["discovery_allowed"]),
                forwarding_allowed=bool(row["forwarding_allowed"]),
                persistence_allowed=bool(row["persistence_allowed"]),
                transport_profiles=tuple(json.loads(row["transport_policy_json"])),
                approval_ref=row["approval_ref"], expires_at=row["expires_at"], revoked=False,
            )
        if operation.value not in grant.actions:
            raise AuthorizationError(f"grant {grant_id} does not authorize {operation.value}")
        if resource["authority"] not in grant.addresses:
            raise AuthorizationError(
                f"resource {resource['authority']} is outside grant {grant_id}'s authorized addresses")
        if credential_ref is not None:
            with self._connect() as conn:
                cred = conn.execute(
                    "SELECT * FROM credentials WHERE id=? AND engagement_id=?", (credential_ref, engagement_id)
                ).fetchone()
            if cred is None:
                raise AuthorizationError(f"credential {credential_ref!r} is not part of engagement {engagement_id}")
            if cred["revoked_at"] is not None:
                raise AuthorizationError(f"credential {credential_ref} has been revoked")
            if cred["expires_at"] is not None and cred["expires_at"] <= stamp:
                raise AuthorizationError(f"credential {credential_ref} has expired")
        return grant

    @staticmethod
    def _require_engagement(conn: sqlite3.Connection, engagement_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"unknown engagement {engagement_id!r}")
        return row

    # -- leases and fencing ------------------------------------------------
    def acquire_lease(self, owner_id: str, object_id: str, *, ttl_seconds: float = 60.0,
                      now: float | None = None) -> int:
        """Claim an object for one owner; any prior holder is fenced out.

        A lease is single-holder per object.  Taking it always increments the
        object's fence token and removes other owners' rows, so a replacement
        worker fences the old one instead of racing it.
        """
        stamp = _now(now)
        if ttl_seconds <= 0:
            raise LeaseError("lease ttl must be positive")
        with self._transaction() as conn:
            row = conn.execute("SELECT COALESCE(MAX(fence_token), 0) AS token FROM leases WHERE object_id=?",
                               (object_id,)).fetchone()
            token = int(row["token"]) + 1
            conn.execute("DELETE FROM leases WHERE object_id=?", (object_id,))
            conn.execute(
                "INSERT INTO leases(owner_id, object_id, fence_token, heartbeat_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (owner_id, object_id, token, stamp, stamp + ttl_seconds),
            )
        return token

    def fence_token(self, object_id: str) -> int:
        """Monotonic fence for an object; increments on every lease claim."""
        with self._transaction() as conn:
            row = conn.execute("SELECT COALESCE(MAX(fence_token), 0) AS token FROM leases WHERE object_id=?",
                               (object_id,)).fetchone()
            token = int(row["token"]) + 1
            conn.execute(
                "INSERT INTO leases(owner_id, object_id, fence_token, heartbeat_at, expires_at) "
                "VALUES ('fence', ?, ?, ?, ?) ON CONFLICT(owner_id, object_id) DO UPDATE SET "
                "fence_token=excluded.fence_token, heartbeat_at=excluded.heartbeat_at, expires_at=excluded.expires_at",
                (object_id, token, time.time(), float("inf")),
            )
        return token

    def check_lease(self, owner_id: str, object_id: str, fence_token: int, *, now: float | None = None) -> None:
        stamp = _now(now)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM leases WHERE owner_id=? AND object_id=?",
                               (owner_id, object_id)).fetchone()
        if row is None:
            raise LeaseError(f"no lease for {owner_id}/{object_id}")
        if row["fence_token"] != fence_token:
            raise LeaseError(f"stale fence {fence_token} for {object_id}; current is {row['fence_token']}")
        if row["expires_at"] <= stamp:
            raise LeaseError(f"lease for {owner_id}/{object_id} expired")

    def lease_fence(self, owner_id: str, object_id: str) -> int:
        """Current fence for a held lease; raises when this owner holds none."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT fence_token FROM leases WHERE owner_id=? AND object_id=?",
                (owner_id, object_id)).fetchone()
        if row is None:
            raise LeaseError(f"no lease for {owner_id}/{object_id}")
        return int(row["fence_token"])

    def release_lease(self, owner_id: str, object_id: str, fence_token: int) -> None:
        with self._transaction() as conn:
            row = conn.execute("SELECT fence_token FROM leases WHERE owner_id=? AND object_id=?",
                               (owner_id, object_id)).fetchone()
            if row is None or row["fence_token"] != fence_token:
                raise LeaseError(f"cannot release {object_id}: holding a stale fence")
            conn.execute("DELETE FROM leases WHERE owner_id=? AND object_id=?", (owner_id, object_id))

    # -- operations --------------------------------------------------------
    def submit_operation(self, request: OperationRequest, *, now: float | None = None) -> SubmitResult:
        """Persist one operation for one caller request id; deduplicate exactly.

        Repeating the same request returns the original operation.  Reusing the
        caller id with a different intent is ``IdempotencyConflict``.  A crash
        between two submissions therefore cannot create a second operation.
        """
        digest = request.intent_digest()
        stamp = _now(now)
        with self._transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM operations WHERE principal_id=? AND operator_request_id=?",
                (request.principal_id, request.operator_request_id),
            ).fetchone()
            if existing is not None:
                if existing["request_digest"] != digest:
                    raise IdempotencyConflict(
                        f"operator_request_id {request.operator_request_id!r} was reused with a different request")
                return SubmitResult(operation_id=existing["id"], created=False,
                                    status=existing["status"], request_digest=digest)
            # Re-derive authorization inside the write transaction so a revoked
            # grant cannot slip in between policy check and persistence.
            self.grant_object(request.engagement_id, request.grant_id, request.resource_id,
                              request.operation, credential_ref=request.credential_ref, now=stamp)
            lease = conn.execute(
                "SELECT fence_token FROM leases WHERE owner_id=? AND object_id=?",
                (request.principal_id, request.engagement_id),
            ).fetchone()
            fence = request.fence_token
            if lease is not None:
                fence = lease["fence_token"]
            conn.execute(
                "INSERT INTO operations(id, engagement_id, grant_id, resource_id, principal_id, "
                "operator_request_id, operation, request_json, request_digest, status, fence_token, "
                "budget_class, current_attempt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (request.operation_id, request.engagement_id, request.grant_id, request.resource_id,
                 request.principal_id, request.operator_request_id, request.operation.value,
                 canonical_json(request.to_dict()), digest, "authorized", fence,
                 budget_class_for(request.operation), stamp),
            )
        return SubmitResult(operation_id=request.operation_id, created=True,
                            status="authorized", request_digest=digest)

    def transition_operation(self, operation_id: str, to_status: str, *, expected: Sequence[str],
                             fence_token: int | None = None, reason: str | None = None,
                             now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM operations WHERE id=?", (operation_id,)).fetchone()
            if row is None:
                raise StateError(f"unknown operation {operation_id!r}")
            if row["status"] not in expected:
                raise StateError(f"operation {operation_id} is {row['status']}, expected one of {list(expected)}")
            allowed = OPERATION_TRANSITIONS.get(row["status"], frozenset())
            if to_status not in allowed:
                raise StateError(f"illegal operation transition {row['status']} -> {to_status}")
            if fence_token is not None and row["fence_token"] != fence_token:
                raise LeaseError(f"stale fence {fence_token} for operation {operation_id}; "
                                 f"current is {row['fence_token']}")
            completed = stamp if to_status in TERMINAL_OPERATION_STATES else row["completed_at"]
            conn.execute(
                "UPDATE operations SET status=?, completed_at=?, uncertainty_reason=? WHERE id=?",
                (to_status, completed, reason if to_status == "uncertain" else row["uncertainty_reason"],
                 operation_id),
            )

    def begin_attempt(self, operation_id: str, *, fence_token: int | None = None,
                      now: float | None = None) -> int:
        """Authorize one dispatch. The stored operation never jumps to complete."""
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM operations WHERE id=?", (operation_id,)).fetchone()
            if row is None:
                raise StateError(f"unknown operation {operation_id!r}")
            if row["status"] != "authorized":
                raise StateError(f"operation {operation_id} cannot dispatch from {row['status']}")
            if fence_token is not None and row["fence_token"] != fence_token:
                raise LeaseError(f"stale fence for operation {operation_id}")
            sequence = row["current_attempt"] + 1
            conn.execute("UPDATE operations SET status='submitted', current_attempt=? WHERE id=?",
                         (sequence, operation_id))
            conn.execute(
                "INSERT INTO attempts(id, operation_id, sequence, dispatch_json_hash, dispatch_state, started_at) "
                "VALUES (?, ?, ?, ?, 'dispatched', ?)",
                (new_id("att"), operation_id, sequence, row["request_digest"], stamp),
            )
        return sequence

    def complete_attempt(self, operation_id: str, sequence: int, *, result_ref: str,
                         now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM attempts WHERE operation_id=? AND sequence=?",
                               (operation_id, sequence)).fetchone()
            if row is None:
                raise StateError(f"unknown attempt {sequence} for operation {operation_id}")
            if row["dispatch_state"] != "dispatched":
                raise StateError(f"attempt {sequence} is already {row['dispatch_state']}")
            conn.execute("UPDATE attempts SET dispatch_state='result', ended_at=?, result_ref=? WHERE id=?",
                         (stamp, result_ref, row["id"]))
            self._transition_locked(conn, operation_id, "evidence_recorded", expected=("submitted",))

    def fail_attempt(self, operation_id: str, sequence: int, *, error_code: str,
                     uncertain: bool = False, now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM attempts WHERE operation_id=? AND sequence=?",
                               (operation_id, sequence)).fetchone()
            if row is None:
                raise StateError(f"unknown attempt {sequence} for operation {operation_id}")
            state = "uncertain" if uncertain else "failed"
            conn.execute("UPDATE attempts SET dispatch_state=?, ended_at=?, error_code=?, uncertain=? WHERE id=?",
                         (state, stamp, error_code, int(uncertain), row["id"]))
            self._transition_locked(conn, operation_id, state, expected=("submitted",),
                                   reason=None if uncertain is False else error_code)

    def complete_operation(self, operation_id: str, *, now: float | None = None) -> None:
        with self._transaction() as conn:
            self._transition_locked(conn, operation_id, "complete", expected=("evidence_recorded",), now=now)

    @staticmethod
    def _transition_locked(conn: sqlite3.Connection, operation_id: str, to_status: str, *,
                           expected: Sequence[str], reason: str | None = None,
                           now: float | None = None) -> None:
        row = conn.execute("SELECT * FROM operations WHERE id=?", (operation_id,)).fetchone()
        if row is None:
            raise StateError(f"unknown operation {operation_id!r}")
        if row["status"] not in expected:
            raise StateError(f"operation {operation_id} is {row['status']}, expected one of {list(expected)}")
        if to_status not in OPERATION_TRANSITIONS.get(row["status"], frozenset()):
            raise StateError(f"illegal operation transition {row['status']} -> {to_status}")
        stamp = _now(now)
        completed = stamp if to_status in TERMINAL_OPERATION_STATES else row["completed_at"]
        conn.execute(
            "UPDATE operations SET status=?, completed_at=?, uncertainty_reason=? WHERE id=?",
            (to_status, completed, reason if to_status == "uncertain" else row["uncertainty_reason"], operation_id),
        )

    def recover_pending(self, *, now: float | None = None) -> list[str]:
        """Mark interrupted dispatches uncertain; never auto-retry a side effect."""
        stamp = _now(now)
        recovered: list[str] = []
        with self._transaction() as conn:
            rows = conn.execute(
                "SELECT a.id AS attempt_id, a.operation_id, a.sequence FROM attempts a "
                "JOIN operations o ON o.id = a.operation_id "
                "WHERE a.dispatch_state='dispatched' AND o.status IN ('submitted', 'canceling')"
            ).fetchall()
            for row in rows:
                conn.execute("UPDATE attempts SET dispatch_state='uncertain', ended_at=?, uncertain=1 WHERE id=?",
                             (stamp, row["attempt_id"]))
                conn.execute("UPDATE operations SET status='uncertain', uncertainty_reason=?, completed_at=NULL "
                             "WHERE id=?", ("interrupted before result evidence", row["operation_id"]))
                recovered.append(row["operation_id"])
        return recovered

    def operation(self, operation_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM operations WHERE id=?", (operation_id,)).fetchone()
            if row is None:
                raise StateError(f"unknown operation {operation_id!r}")
            return dict(row)

    def authorization(self, engagement_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = self._require_engagement(conn, engagement_id)
        payload = json.loads(row["authorization_json"])
        return payload if isinstance(payload, dict) else {}

    def resource(self, resource_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"unknown resource {resource_id!r}")
        return dict(row)

    def has_engagement(self) -> bool:
        """Whether any engagement record exists in this store."""
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM engagements LIMIT 1").fetchone() is not None

    def engagement_resources(self, engagement_id: str) -> list[dict[str, Any]]:
        """Every resource row belonging to one engagement, in creation order."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM resources WHERE engagement_id=? ORDER BY id",
                (engagement_id,)).fetchall()
        return [dict(row) for row in rows]

    # -- observations, artifacts, installations ---------------------------
    def record_observation(self, *, source: str, structured: Mapping[str, Any], safety_label: str,
                           operation_id: str | None = None, attempt_id: str | None = None,
                           digest_ref: str | None = None, now: float | None = None) -> str:
        from runtime_schemas import ObservationSafety
        try:
            safety = ObservationSafety(safety_label)
        except ValueError as exc:
            raise SchemaError(f"unknown observation safety label {safety_label!r}") from exc
        observation_id = new_id("obs")
        stamp = _now(now)
        payload = json.dumps(dict(structured), sort_keys=True)
        digest = digest_ref or f"sha256:{__import__('hashlib').sha256(payload.encode()).hexdigest()}"
        with self._transaction() as conn:
            if operation_id is not None and conn.execute(
                    "SELECT 1 FROM operations WHERE id=?", (operation_id,)).fetchone() is None:
                raise StateError(f"observation references unknown operation {operation_id}")
            conn.execute(
                "INSERT INTO observations(id, operation_id, attempt_id, source, digest_ref, timestamp, "
                "structured_json, safety_label) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (observation_id, operation_id, attempt_id, source, digest, stamp, payload, safety.value),
            )
        return observation_id

    def add_artifact(self, *, kind: str, disposition: str = "created", operation_id: str | None = None,
                     endpoint_ref: str | None = None, remote_locator_ref: str | None = None,
                     fingerprint: str | None = None, now: float | None = None) -> str:
        if disposition not in ARTIFACT_TRANSITIONS:
            raise StateError(f"artifact disposition must be one of {sorted(ARTIFACT_TRANSITIONS)}")
        artifact_id = new_id("art")
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO artifacts(id, operation_id, endpoint_ref, kind, remote_locator_ref, fingerprint, "
                "disposition, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (artifact_id, operation_id, endpoint_ref, kind, remote_locator_ref, fingerprint, disposition,
                 _now(now)),
            )
        return artifact_id

    def update_artifact(self, artifact_id: str, disposition: str, *, removal_result: str | None = None) -> None:
        with self._transaction() as conn:
            row = conn.execute("SELECT disposition FROM artifacts WHERE id=?", (artifact_id,)).fetchone()
            if row is None:
                raise StateError(f"unknown artifact {artifact_id!r}")
            if disposition not in ARTIFACT_TRANSITIONS.get(row["disposition"], frozenset()):
                raise StateError(f"illegal artifact transition {row['disposition']} -> {disposition}")
            conn.execute("UPDATE artifacts SET disposition=?, removal_result=? WHERE id=?",
                         (disposition, removal_result, artifact_id))

    def transitions(self, family: str) -> Mapping[str, frozenset[str]]:
        families = {"operation": OPERATION_TRANSITIONS, "channel": CHANNEL_TRANSITIONS,
                    "installation": INSTALLATION_TRANSITIONS, "artifact": ARTIFACT_TRANSITIONS}
        try:
            return families[family]
        except KeyError as exc:
            raise StateError(f"unknown state family {family!r}") from exc

    # -- scoped relay routes ----------------------------------------------
    def create_route(self, grant_id: str, *, via_channel_id: str,
                     destination: str, protocol: str,
                     lease_epoch: int,
                     route_id: str | None = None,
                     now: float | None = None) -> str:
        """Bind one authorized destination to one managed channel.

        Routes are scoped at every hop.  A route may only name an exact
        canonical destination already present in the grant; it cannot widen
        a range or use a hostname that resolves outside policy.
        """
        from runtime_schemas import canonical_authority, format_authority
        if protocol not in ("ssh", "https", "http"):
            raise StateError("route protocol must be ssh, https or http")
        if type(lease_epoch) is not int or lease_epoch < 0:
            raise StateError("route lease epoch must be a non-negative integer")
        host, port = canonical_authority(destination)
        canonical = format_authority(host, port)
        grant = self.load_grant(grant_id)
        if canonical not in grant.addresses:
            raise AuthorizationError(
                f"route destination {canonical} is outside grant {grant_id}")
        route_id = route_id or new_id("route")
        stamp = _now(now)
        with self._transaction() as conn:
            channel = conn.execute(
                "SELECT id, grant_id, state FROM channels WHERE id=?",
                (via_channel_id,)).fetchone()
            if channel is None:
                raise AuthorizationError("route requires an existing managed channel")
            if channel["grant_id"] != grant_id:
                raise AuthorizationError(
                    "route channel and destination must share one grant")
            if channel["state"] == "revoked":
                raise AuthorizationError("route channel has been revoked")
            conn.execute(
                "INSERT INTO routes(id, grant_id, via_channel_id, "
                "resource_pattern_json, state, lease_epoch, "
                "egress_policy_json, created_at, updated_at) "
                "VALUES(?,?,?,?, 'active', ?, ?, ?, ?)",
                (route_id, grant_id, via_channel_id,
                 canonical_json([canonical]), lease_epoch,
                 canonical_json({
                     "destination": canonical, "protocol": protocol,
                     "exposure": {"tcp_connections": 0,
                                  "request_bytes": 0,
                                  "response_bytes": 0},
                 }), stamp, stamp))
        return route_id

    def route(self, route_id: str) -> dict:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM routes WHERE id=?", (route_id,)).fetchone()
        if row is None:
            raise StateError(f"unknown route {route_id!r}")
        policy = json.loads(row["egress_policy_json"] or "{}")
        return {
            "id": row["id"], "grant_id": row["grant_id"],
            "via_channel_id": row["via_channel_id"],
            "destination": policy.get("destination"),
            "protocol": policy.get("protocol"),
            "exposure": policy.get("exposure", {}),
            "lease_epoch": row["lease_epoch"], "state": row["state"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def enforce_route(self, grant_id: str, destination: str, *,
                      protocol: str | None = None) -> dict:
        """Refuse a forward whose destination has no active authorized route.

        Relay hops are authorized by a durable route row, not by a dictionary
        the caller supplied.  A destination that is merely inside the grant is
        not enough: it must be the exact route destination, on an active route,
        whose channel is still live.
        """
        from runtime_schemas import canonical_authority, format_authority

        host, port = canonical_authority(destination)
        canonical = format_authority(host, port)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT r.*, c.state AS channel_state FROM routes r "
                "JOIN channels c ON c.id=r.via_channel_id "
                "WHERE r.grant_id=? AND r.state='active'",
                (grant_id,)).fetchall()
        for row in rows:
            policy = json.loads(row["egress_policy_json"] or "{}")
            if policy.get("destination") != canonical:
                continue
            if protocol is not None and policy.get("protocol") != protocol:
                continue
            if row["channel_state"] == "revoked":
                continue
            return {"id": row["id"], "grant_id": grant_id,
                    "via_channel_id": row["via_channel_id"],
                    "destination": canonical,
                    "protocol": policy.get("protocol"),
                    "lease_epoch": row["lease_epoch"], "state": row["state"]}
        raise AuthorizationError(
            f"no active authorized route to {canonical} in grant {grant_id}")

    def account_route_exposure(self, route_id: str, *,
                               tcp_connections: int = 0,
                               request_bytes: int = 0,
                               response_bytes: int = 0,
                               now: float | None = None) -> None:
        """Add measured exposure to the route, never to a global counter."""
        for name, value in (("tcp_connections", tcp_connections),
                            ("request_bytes", request_bytes),
                            ("response_bytes", response_bytes)):
            if type(value) is not int or value < 0:
                raise StateError(f"route {name} must be a non-negative integer")
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT egress_policy_json, state FROM routes WHERE id=?",
                (route_id,)).fetchone()
            if row is None:
                raise StateError("unknown route")
            if row["state"] != "active":
                raise StateError("route is not active")
            policy = json.loads(row["egress_policy_json"] or "{}")
            exposure = policy.setdefault("exposure", {
                "tcp_connections": 0, "request_bytes": 0,
                "response_bytes": 0})
            exposure["tcp_connections"] = (
                exposure.get("tcp_connections", 0) + tcp_connections)
            exposure["request_bytes"] = (
                exposure.get("request_bytes", 0) + request_bytes)
            exposure["response_bytes"] = (
                exposure.get("response_bytes", 0) + response_bytes)
            conn.execute(
                "UPDATE routes SET egress_policy_json=?, updated_at=? "
                "WHERE id=?", (canonical_json(policy), stamp, route_id))

    def close_route(self, route_id: str, *, now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT state FROM routes WHERE id=?", (route_id,)).fetchone()
            if row is None:
                raise StateError("unknown route")
            if row["state"] == "closed":
                return
            conn.execute(
                "UPDATE routes SET state='closed', updated_at=? WHERE id=?",
                (stamp, route_id))

    # -- request/refill queue and bounded retry/exposure ------------------
    def claim_retry(self, grant_id: str, endpoint: str, *, limit: int,
                    window_seconds: int, now: float | None = None) -> int:
        """Consume one retry slot before any carrier socket is attempted.

        The retry window is scoped per grant and endpoint.  Reaching the limit
        fails closed until the window elapses; it never resets on reconnect.
        """
        stamp = _now(now)
        if type(limit) is not int or not 0 <= limit <= 1024:
            raise StateError("retry limit invalid")
        if type(window_seconds) is not int or not 1 <= window_seconds <= 7 * 86400:
            raise StateError("retry window invalid")
        if not isinstance(endpoint, str) or not endpoint:
            raise StateError("retry endpoint invalid")
        with self._transaction() as conn:
            grant = conn.execute("SELECT revoked_at, expires_at FROM grants WHERE id=?",
                                 (grant_id,)).fetchone()
            if grant is None:
                raise AuthorizationError(f"unknown grant {grant_id!r}")
            if grant["revoked_at"] is not None:
                raise AuthorizationError(f"grant {grant_id} has been revoked")
            if grant["expires_at"] is not None and grant["expires_at"] <= stamp:
                raise AuthorizationError(f"grant {grant_id} has expired")
            row = conn.execute(
                "SELECT attempt, window_started_at FROM transport_retry_windows "
                "WHERE grant_id=? AND endpoint=?", (grant_id, endpoint)).fetchone()
            if row is None or stamp - row["window_started_at"] >= window_seconds:
                attempt = 1
                conn.execute(
                    "INSERT INTO transport_retry_windows(grant_id,endpoint,attempt,"
                    "window_started_at,updated_at) VALUES(?,?,?,?,?) "
                    "ON CONFLICT(grant_id,endpoint) DO UPDATE SET attempt=1,"
                    "window_started_at=excluded.window_started_at,updated_at=excluded.updated_at",
                    (grant_id, endpoint, attempt, stamp, stamp))
            else:
                if row["attempt"] >= limit:
                    raise BudgetExhausted(
                        f"retry budget exhausted for {grant_id} {endpoint}")
                attempt = row["attempt"] + 1
                conn.execute(
                    "UPDATE transport_retry_windows SET attempt=?, updated_at=? "
                    "WHERE grant_id=? AND endpoint=?",
                    (attempt, stamp, grant_id, endpoint))
            conn.execute(
                "INSERT INTO budget_usage(grant_id,budget_class,used,window_started_at,"
                "window_used,updated_at) VALUES(?, 'connect_retry', 1, ?, 1, ?) "
                "ON CONFLICT(grant_id,budget_class) DO UPDATE SET used=used+1,"
                "window_started_at=excluded.window_started_at,"
                "window_used=window_used+1,updated_at=excluded.updated_at",
                (grant_id, stamp, stamp))
            return attempt

    def create_installation(self, engagement_id: str, agent_instance_id: str, *,
                            platform_adapter: str, service_identity: str, manifest_ref: str,
                            profiles: dict, auto_failover: bool = False,
                            credential_ref: str | None = None,
                            credential: str | None = None,
                            installation_id: str | None = None,
                            grant_id: str | None = None,
                            persistence_allowed: bool = True,
                            now: float | None = None) -> str:
        """Create one installation, its credential and one channel atomically.

        The caller may supply an already-authorized grant.  Without one, the
        engagement's active grant must explicitly permit persistence.
        """
        if platform_adapter not in ("linux-systemd", "windows-service", "memory-only"):
            raise AuthorizationError("unsupported declared installation adapter")
        if platform_adapter == "windows-service" and not getattr(
                self, "_windows_live_acceptance", False):
            # N: the Windows adapter is available for explicit operator use,
            # but the release capability remains unverified until a real
            # endpoint is supplied.  Persisting the adapter is not a claim of
            # support; it is the same desired-state lifecycle as Linux.
            pass
        if not isinstance(profiles, dict) or not profiles:
            raise AuthorizationError("at least one transport profile must be declared")
        names = list(profiles)
        if any(name not in ("native_ssh", "https_application", "mutual_tls_direct")
               for name in names):
            raise AuthorizationError("profile order must explicitly choose C2 transport profiles")
        if installation_id is None:
            installation_id = new_id("inst")
        elif (not isinstance(installation_id, str)
              or not installation_id.startswith("inst_")
              or not 8 <= len(installation_id) - 5 <= 40):
            raise AuthorizationError("installation ID must be one canonical inst_ identifier")
        if credential is not None and (
                not isinstance(credential, str) or len(credential) < 43):
            raise AuthorizationError("installation credential must be protected material")
        credential_ref = credential_ref or new_id("cred")
        stamp = _now(now)
        with self._transaction() as conn:
            if grant_id is None:
                row = conn.execute(
                    "SELECT id, persistence_allowed, revoked_at, expires_at FROM grants "
                    "WHERE engagement_id=? AND revoked_at IS NULL ORDER BY created_at LIMIT 1",
                    (engagement_id,)).fetchone()
                if row is None:
                    raise AuthorizationError("engagement has no active grant")
                grant_id = row["id"]
                if not row["persistence_allowed"]:
                    raise AuthorizationError(
                        "installation of durable access needs explicit persistence authorization")
                if row["expires_at"] is not None and row["expires_at"] <= stamp:
                    raise AuthorizationError("engagement grant has expired")
            else:
                row = conn.execute(
                    "SELECT id, revoked_at, expires_at FROM grants WHERE id=? AND engagement_id=?",
                    (grant_id, engagement_id)).fetchone()
                if row is None:
                    raise AuthorizationError("grant is not part of engagement")
                if row["revoked_at"] is not None:
                    raise AuthorizationError("grant has been revoked")
                if row["expires_at"] is not None and row["expires_at"] <= stamp:
                    raise AuthorizationError("grant has expired")
            conn.execute(
                "INSERT INTO credentials(id, engagement_id, account_ref, secret_ref) "
                "VALUES(?, ?, 'installation-session', ?)",
                (credential_ref, engagement_id, "protected-file:installation-credential"))
            conn.execute(
                "INSERT INTO installations(id, engagement_id, agent_instance_id, "
                "platform_adapter, service_identity, manifest_ref, credential_ref, "
                "desired_state, observed_state, last_verified_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, 'active', 'proposed', ?)",
                (installation_id, engagement_id, agent_instance_id,
                 platform_adapter, service_identity, manifest_ref,
                 credential_ref, stamp))
            conn.execute(
                "INSERT INTO channels(id, grant_id, credential_id, transport_profile, "
                "endpoint_ref, state, capabilities_json, exposure_counters_json, "
                "created_at, updated_at) VALUES(?, ?, ?, ?, ?, 'created', ?, '{}', ?, ?)",
                (new_id("ch"), grant_id, credential_ref,
                 canonical_json(names), canonical_json(profiles),
                 canonical_json({"auto_failover": bool(auto_failover)}), stamp, stamp))
        return installation_id

    def save_installation_registration(self, installation_id: str, registration: dict,
                                      core: dict, *, now: float | None = None) -> None:
        """Persist protected per-installation registration and core endpoints.

        The registration contains the per-installation session credential.  It
        is core-private state and must never be emitted to graph facts, worker
        commands, prompts, or ordinary board output.
        """
        if not isinstance(registration, dict) or not isinstance(core, dict):
            raise StateError("installation registration and core declaration must be objects")
        if registration.get("installation_id") != installation_id:
            raise StateError("registration identity differs from installation")
        if not isinstance(registration.get("credential"), str) or len(registration["credential"]) < 43:
            raise StateError("registration requires protected installation credential")
        stamp = _now(now)
        with self._transaction() as conn:
            if conn.execute("SELECT 1 FROM installations WHERE id=?",
                            (installation_id,)).fetchone() is None:
                raise AuthorizationError("unknown installation")
            registration_json = canonical_json(registration)
            core_json = canonical_json(core)
            previous = conn.execute(
                "SELECT registration_json,core_json FROM installation_registrations "
                "WHERE installation_id=?", (installation_id,)).fetchone()
            changed = (previous is None
                       or previous["registration_json"] != registration_json
                       or previous["core_json"] != core_json)
            conn.execute(
                "INSERT INTO installation_registrations(installation_id,registration_json,"
                "core_json,updated_at) VALUES(?,?,?,?) "
                "ON CONFLICT(installation_id) DO UPDATE SET "
                "registration_json=excluded.registration_json,"
                "core_json=excluded.core_json,updated_at=excluded.updated_at",
                (installation_id, registration_json, core_json, stamp))
            runtime = conn.execute(
                "SELECT config_revision FROM installation_runtime "
                "WHERE installation_id=?", (installation_id,)).fetchone()
            if runtime is None:
                conn.execute(
                    "INSERT INTO installation_runtime(installation_id,"
                    "config_revision,updated_at) VALUES(?,1,?)",
                    (installation_id, stamp))
            elif changed:
                conn.execute(
                    "UPDATE installation_runtime SET "
                    "config_revision=config_revision+1,updated_at=? "
                    "WHERE installation_id=?", (stamp, installation_id))

    def installation_registration(self, installation_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT registration_json,core_json,updated_at "
                "FROM installation_registrations WHERE installation_id=?",
                (installation_id,)).fetchone()
        if row is None:
            return None
        return {"registration": json.loads(row["registration_json"]),
                "core": json.loads(row["core_json"]),
                "updated_at": row["updated_at"]}

    def installation_lifecycle(self, installation_id: str) -> dict:
        """Durable desired/observed state and residual disposition."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM installations WHERE id=?",
                (installation_id,)).fetchone()
        if row is None:
            raise AuthorizationError("unknown installation")
        runtime = self.installation_runtime(installation_id)
        pending = self.pending_requests(installation_id)
        residual = []
        if row["desired_state"] != row["observed_state"]:
            residual.append({
                "kind": "state_mismatch",
                "desired": row["desired_state"],
                "observed": row["observed_state"],
            })
        if row["revoked_at"] is not None:
            residual.append({"kind": "revoked_access",
                             "revoked_at": row["revoked_at"]})
        return {
            "installation_id": installation_id,
            "generation": row["generation"],
            "desired_state": row["desired_state"],
            "observed_state": row["observed_state"],
            "revoked_at": row["revoked_at"],
            "last_verified_at": row["last_verified_at"],
            "residual_required": bool(residual),
            "residual": residual,
            "pending_operations": len(pending),
            "pause_until": runtime.get("pause_until") or 0,
            "last_contact_profile": runtime.get("last_contact_profile"),
            "last_authenticated_at": runtime.get("last_authenticated_at"),
        }

    def set_installation_desired_state(self, installation_id: str,
                                      desired_state: str, *,
                                      now: float | None = None) -> None:
        if desired_state not in ("active", "paused", "revoked", "removed"):
            raise StateError("unsupported desired installation state")
        stamp = _now(now)
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE installations SET desired_state=?, updated_at=? "
                "WHERE id=? AND revoked_at IS NULL",
                (desired_state, stamp, installation_id))
            if cursor.rowcount != 1:
                raise AuthorizationError("unknown or already revoked installation")

    def record_installation_observation(self, installation_id: str,
                                        observed_state: str, *,
                                        verified: bool = False,
                                        now: float | None = None) -> None:
        if observed_state not in ("proposed", "active", "degraded",
                                  "revoked", "removed"):
            raise StateError("unsupported observed installation state")
        stamp = _now(now)
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE installations SET observed_state=?, "
                "last_verified_at=CASE WHEN ? THEN ? ELSE last_verified_at END, "
                "updated_at=? WHERE id=?",
                (observed_state, int(bool(verified)), stamp, stamp,
                 installation_id))
            if cursor.rowcount != 1:
                raise AuthorizationError("unknown installation")

    def installation_registrations(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT installation_id,registration_json,core_json,updated_at "
                "FROM installation_registrations ORDER BY installation_id").fetchall()
        return [{"installation_id": row["installation_id"],
                 "registration": json.loads(row["registration_json"]),
                 "core": json.loads(row["core_json"]),
                 "updated_at": row["updated_at"]} for row in rows]

    def acknowledge_installation_config(self, installation_id: str,
                                       revision: int, *,
                                       now: float | None = None) -> None:
        if type(revision) is not int or revision < 0:
            raise StateError("configuration revision must be non-negative")
        stamp = _now(now)
        with self._transaction() as conn:
            conn.execute(
                "UPDATE installation_runtime SET config_acked=?,updated_at=? "
                "WHERE installation_id=? AND config_acked<?",
                (revision, stamp, installation_id, revision))

    def touch_installation_contact(self, installation_id: str, profile: str, *,
                                   now: float | None = None) -> None:
        """Record authenticated contact without changing operation identity."""
        stamp = _now(now)
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO installation_runtime(installation_id,"
                "last_authenticated_at,last_contact_profile,updated_at) "
                "VALUES(?,?,?,?) ON CONFLICT(installation_id) DO UPDATE SET "
                "last_authenticated_at=excluded.last_authenticated_at,"
                "last_contact_profile=excluded.last_contact_profile,"
                "updated_at=excluded.updated_at",
                (installation_id, stamp, profile, stamp))
            conn.execute(
                "UPDATE installations SET observed_state='active',"
                "last_verified_at=? WHERE id=? AND revoked_at IS NULL",
                (stamp, installation_id))

    def installation_runtime(self, installation_id: str) -> dict:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM installation_runtime WHERE installation_id=?",
                (installation_id,)).fetchone()
        return dict(row) if row else {"installation_id": installation_id,
                                      "pause_until": 0,
                                      "config_revision": 0,
                                      "config_acked": 0}

    def set_installation_runtime(self, installation_id: str, *,
                                pause_until: float | None = None,
                                config_revision: int | None = None,
                                now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            if conn.execute("SELECT 1 FROM installations WHERE id=?",
                            (installation_id,)).fetchone() is None:
                raise AuthorizationError("unknown installation")
            conn.execute(
                "INSERT INTO installation_runtime(installation_id,config_revision,"
                "pause_until,updated_at) VALUES(:installation_id,:config_revision,"
                ":pause_until,:updated_at) "
                "ON CONFLICT(installation_id) DO UPDATE SET "
                "pause_until=excluded.pause_until,"
                "config_revision=CASE WHEN :config_revision_update IS NULL "
                "THEN installation_runtime.config_revision "
                "ELSE excluded.config_revision END,"
                "updated_at=excluded.updated_at",
                {"installation_id": installation_id,
                 "config_revision": config_revision or 0,
                 "pause_until": float(pause_until or 0),
                 "updated_at": stamp,
                 "config_revision_update": config_revision})

    def revoke_installation(self, installation_id: str, *,
                            now: float | None = None) -> None:
        stamp = _now(now)
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE installations SET desired_state='revoked',"
                "observed_state='revoked',revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (stamp, installation_id))
            if cursor.rowcount != 1:
                raise AuthorizationError("unknown or already revoked installation")

    def close_engagement(self, engagement_id: str, *, now: float | None = None) -> None:
        """Freeze an engagement so new work is refused, without deleting state."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "UPDATE engagements SET status='closed', updated_at=? "
                "WHERE id=? AND status='active'", (_now(now), engagement_id))
            if cursor.rowcount == 0 and conn.execute(
                    "SELECT 1 FROM engagements WHERE id=?", (engagement_id,)
            ).fetchone() is None:
                raise AuthorizationError(f"unknown engagement {engagement_id!r}")

    def installation_engagement(self, installation_id: str) -> str:
        """The engagement an installation belongs to (its authorization scope)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT engagement_id FROM installations WHERE id=?",
                (installation_id,)).fetchone()
        if row is None:
            raise AuthorizationError(f"unknown installation {installation_id!r}")
        return row["engagement_id"]

    def installation_policy(self, installation_id: str) -> dict:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT i.*, c.grant_id, c.transport_profile, c.endpoint_ref, "
                "c.state AS channel_state, c.capabilities_json FROM installations i "
                "LEFT JOIN credentials cred ON cred.id=i.credential_ref "
                "LEFT JOIN channels c ON c.credential_id=cred.id WHERE i.id=?",
                (installation_id,)).fetchone()
        if not row:
            raise AuthorizationError("unknown installation")
        data = dict(row)
        profiles = json.loads(data.pop("endpoint_ref") or "{}")
        order = json.loads(data.pop("transport_profile") or "[]")
        try:
            capabilities = json.loads(data.get("capabilities_json") or "{}")
        except ValueError:
            capabilities = {}
        auto_failover = (capabilities.get("auto_failover")
                         if isinstance(capabilities, dict) else None)
        if type(auto_failover) is not bool:
            auto_failover = len(order) > 1
        data.update(profiles=profiles, transport_order=order,
                    auto_failover=auto_failover)
        return data

    # -- durable request/refill queue --------------------------------------
    def enqueue_request(self, installation_id: str, request: dict,
                        *, operation_id: str | None = None,
                        now: float | None = None) -> str:
        if not isinstance(request, dict):
            raise StateError("request must be a JSON object")
        operation_id = operation_id or new_id("op")
        digest = __import__("hashlib").sha256(
            canonical_json(request).encode()).hexdigest()
        stamp = _now(now)
        with self._transaction() as conn:
            if conn.execute("SELECT 1 FROM installations WHERE id=?",
                            (installation_id,)).fetchone() is None:
                raise AuthorizationError("unknown installation")
            row = conn.execute("SELECT request_digest FROM request_queue WHERE operation_id=?",
                               (operation_id,)).fetchone()
            if row:
                if row["request_digest"] != digest:
                    raise IdempotencyConflict("operation ID reused with a different request")
                return operation_id
            conn.execute(
                "INSERT INTO request_queue(operation_id,installation_id,request_json,"
                "request_digest,frame_type,state,created_at,updated_at) "
                "VALUES(?,?,?,?, 'REQUEST_WORK', 'queued', ?, ?)",
                (operation_id, installation_id, canonical_json(request), digest,
                 stamp, stamp))
        return operation_id

    def claim_request(self, installation_id: str, *, now: float | None = None) -> dict | None:
        """Atomically claim the oldest queued request for one installation."""
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM request_queue WHERE installation_id=? AND state='queued' "
                "ORDER BY created_at, operation_id LIMIT 1", (installation_id,)).fetchone()
            if row is None:
                return None
            conn.execute("UPDATE request_queue SET state='assigned',updated_at=? "
                         "WHERE operation_id=? AND state='queued'",
                         (stamp, row["operation_id"]))
            request = json.loads(row["request_json"])
            assignment = {"protocol": "sapper-c2/1", "type": "REQUEST_WORK",
                          "operation_id": row["operation_id"], "request": request,
                          "request_digest": row["request_digest"]}
            if row["cancel_requested_at"] is not None:
                assignment["cancel_requested"] = True
            return assignment

    def record_request_result(self, installation_id: str, message: dict) -> None:
        operation_id = message.get("operation_id")
        digest = message.get("request_digest")
        if not isinstance(operation_id, str) or not isinstance(digest, str):
            raise StateError("RESULT must carry operation and request digest")
        with self._transaction() as conn:
            row = conn.execute("SELECT request_digest,state FROM request_queue "
                               "WHERE operation_id=? AND installation_id=?",
                               (operation_id, installation_id)).fetchone()
            if row is None:
                raise AuthorizationError("RESULT does not belong to this installation")
            if row["request_digest"] != digest:
                raise IdempotencyConflict("RESULT request digest mismatch")
            if row["state"] == "queued":
                raise StateError("RESULT arrived before assignment")
            conn.execute("UPDATE request_queue SET state='result',result_json=?,"
                         "updated_at=? WHERE operation_id=?",
                         (canonical_json(message), _now(None), operation_id))

    def request_cancel(self, installation_id: str, operation_id: str,
                       *, now: float | None = None) -> dict:
        """Persist a cancellation request without changing operation identity."""
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT state,request_digest FROM request_queue "
                "WHERE operation_id=? AND installation_id=?",
                (operation_id, installation_id)).fetchone()
            if row is None:
                raise AuthorizationError("unknown operation")
            if row["state"] == "queued":
                # Queued work has not been dispatched.  Cancel it atomically
                # so a later contact cannot claim or execute it.
                conn.execute(
                    "UPDATE request_queue SET state='canceled',"
                    "cancel_requested_at=?,updated_at=? WHERE operation_id=?",
                    (stamp, stamp, operation_id))
            elif row["state"] in ("assigned", "dispatched"):
                conn.execute(
                    "UPDATE request_queue SET cancel_requested_at=?,updated_at=? "
                    "WHERE operation_id=?", (stamp, stamp, operation_id))
            elif row["state"] == "result":
                return {"disposition": "completed_before_cancel",
                        "operation_id": operation_id,
                        "request_digest": row["request_digest"]}
            else:
                return {"disposition": f"already_{row['state']}",
                        "operation_id": operation_id,
                        "request_digest": row["request_digest"]}
        return {"disposition": "cancellation_persisted",
                "operation_id": operation_id,
                "request_digest": row["request_digest"]}

    def query_request(self, installation_id: str, operation_id: str,
                      digest: str | None = None) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM request_queue WHERE operation_id=? AND installation_id=?",
                (operation_id, installation_id)).fetchone()
        if row is None:
            return None
        if digest is not None and row["request_digest"] != digest:
            raise IdempotencyConflict("query digest does not match original request")
        if row["state"] == "result" and row["result_json"]:
            return json.loads(row["result_json"])
        answer = {"protocol": "sapper-c2/1", "type": "OPEN_ACK",
                  "operation_id": operation_id,
                  "request_digest": row["request_digest"],
                  "state": row["state"]}
        if row["state"] == "canceled":
            answer["disposition"] = "canceled_before_dispatch"
        elif row["cancel_requested_at"] is not None:
            answer["cancel_requested"] = True
        return answer

    def pending_requests(self, installation_id: str) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT operation_id,request_digest,request_json,state,created_at,"
                "updated_at,acked_at,result_json,cancel_requested_at,canceled_acked_at "
                "FROM request_queue WHERE installation_id=? ORDER BY created_at LIMIT 256",
                (installation_id,)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["request"] = json.loads(item.pop("request_json"))
            if item.get("result_json"):
                item["result"] = json.loads(item.pop("result_json"))
            else:
                item.pop("result_json", None)
            result.append(item)
        return result

    def acknowledge_cancellation(self, installation_id: str, operation_id: str,
                                digest: str, *, now: float | None = None) -> None:
        """Record that the outpost received a queued-work cancellation."""
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT request_digest,state FROM request_queue "
                "WHERE operation_id=? AND installation_id=?",
                (operation_id, installation_id)).fetchone()
            if row is None:
                raise AuthorizationError("cancellation does not belong to this installation")
            if row["request_digest"] != digest:
                raise IdempotencyConflict("cancellation request digest mismatch")
            if row["state"] != "canceled":
                raise StateError("only canceled queued work can be acknowledged")
            conn.execute(
                "UPDATE request_queue SET canceled_acked_at=? WHERE operation_id=?",
                (stamp, operation_id))

    def acknowledge_result(self, installation_id: str, operation_id: str,
                           digest: str, *, now: float | None = None) -> None:
        """Record that the core persisted this exact terminal result."""
        stamp = _now(now)
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT request_digest,state FROM request_queue "
                "WHERE operation_id=? AND installation_id=?",
                (operation_id, installation_id)).fetchone()
            if row is None:
                raise AuthorizationError("ack does not belong to this installation")
            if row["request_digest"] != digest:
                raise IdempotencyConflict("ack request digest mismatch")
            if row["state"] != "result":
                raise StateError("only a terminal result can be acknowledged")
            conn.execute(
                "UPDATE request_queue SET acked_at=? WHERE operation_id=?",
                (stamp, operation_id))

    def budget_remaining(self, grant_id: str, budget_class: str) -> int:
        grant = self.load_grant(grant_id)
        limit = grant.budgets.limit_for(budget_class)
        with self._connect() as conn:
            row = conn.execute("SELECT used FROM budget_usage WHERE grant_id=? AND budget_class=?",
                               (grant_id, budget_class)).fetchone()
        return max(0, limit - (row["used"] if row else 0))

    def consume_budget(self, grant_id: str, budget_class: str, amount: int = 1, *,
                       now: float | None = None) -> int:
        """Atomically consume a class budget; survives restart and worker death."""
        if type(amount) is not int or amount < 0 or amount > MAX_BUDGET_AMOUNT:
            raise StateError("budget consumption must be a bounded non-negative integer")
        stamp = _now(now)
        with self._transaction() as conn:
            grant = conn.execute("SELECT budget_json, revoked_at, expires_at FROM grants WHERE id=?",
                                 (grant_id,)).fetchone()
            if grant is None:
                raise AuthorizationError(f"unknown grant {grant_id!r}")
            if grant["revoked_at"] is not None:
                raise AuthorizationError(f"grant {grant_id} has been revoked")
            budget = BudgetPolicy.from_mapping(json.loads(grant["budget_json"]))
            limit = budget.limit_for(budget_class)
            row = conn.execute("SELECT used FROM budget_usage WHERE grant_id=? AND budget_class=?",
                               (grant_id, budget_class)).fetchone()
            used = row["used"] if row else 0
            if used + amount > limit:
                raise BudgetExhausted(
                    f"{budget_class} budget exhausted for grant {grant_id} ({used}/{limit}); "
                    "review evidence before further operations")
            conn.execute(
                "INSERT INTO budget_usage(grant_id, budget_class, used, updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(grant_id, budget_class) DO UPDATE SET used=excluded.used, updated_at=excluded.updated_at",
                (grant_id, budget_class, used + amount, stamp),
            )
            return used + amount

    def budget_summary(self, grant_id: str) -> dict[str, dict[str, int]]:
        grant = self.load_grant(grant_id)
        with self._connect() as conn:
            rows = conn.execute("SELECT budget_class, used FROM budget_usage WHERE grant_id=?",
                                (grant_id,)).fetchall()
        used = {row["budget_class"]: row["used"] for row in rows}
        return {name: {"used": used.get(name, 0), "limit": grant.budgets.limit_for(name)}
                for name in BudgetPolicy.BUDGET_CLASSES}

    # -- legacy migration --------------------------------------------------
    def migrate_legacy_stealth(self, store_root: Path | str, *, approval_ref: str,
                               engagement_id: str | None = None,
                               now: float | None = None) -> dict[str, Any]:
        """Import an old ``stealth-state.json`` as historical evidence once.

        Existing counters become already-consumed budget, never a reset.  The
        migration is recorded so a second call is idempotent.
        """
        state_path = Path(store_root) / "stealth-state.json"
        try:
            raw = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise StateError(f"cannot read legacy stealth state {state_path}: {exc}") from exc
        if not isinstance(raw, dict) or not raw.get("addresses"):
            raise StateError(f"legacy stealth state {state_path} has no authorized addresses")
        source = f"legacy-stealth:{state_path}"
        already = self._migration_record(source)
        if already is not None:
            return already
        limits = raw.get("limits") if isinstance(raw.get("limits"), dict) else {}
        budgets = BudgetPolicy.from_mapping({
            "http_requests": int(limits.get("requests", 24)),
            "tcp_connections": int(limits.get("connections", 12)),
            "authentication_errors": int(limits.get("auth_failures", 3)),
            "response_body_bytes": int(limits.get("response_bytes", 65536)),
            "operation_seconds": int(limits.get("timeout", 10)),
        })
        engagement = engagement_id or new_id("eng")
        stamp = _now(now)
        with self._transaction() as conn:
            existing_engagement = conn.execute("SELECT id FROM engagements WHERE id=?", (engagement,)).fetchone()
            if existing_engagement is None:
                conn.execute(
                    "INSERT INTO engagements(id, authorization_json, policy_json, status, expires_at, created_at, updated_at) "
                    "VALUES (?, ?, ?, 'active', NULL, ?, ?)",
                    (engagement, canonical_json({"source": "legacy_stealth", "store": str(store_root)}),
                     canonical_json({"migrated": True}), stamp, stamp),
                )
        grant_id = "grant_" + secrets.token_hex(8)
        with self._transaction() as conn:
            canonical = json.loads(canonical_json(sorted(set(str(a) for a in raw["addresses"]))))
            conn.execute(
                "INSERT INTO grants(id, engagement_id, resource_pattern_json, actions_json, budget_json, "
                "discovery_allowed, forwarding_allowed, persistence_allowed, transport_policy_json, "
                "approval_ref, created_at) VALUES (?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?)",
                (grant_id, engagement, canonical_json(canonical),
                 canonical_json([Operation.HTTP_REQUEST.value, Operation.TCP_CONNECT.value]),
                 canonical_json(budgets.to_mapping()), canonical_json(["https_application"]),
                 approval_ref, stamp),
            )
            for address in canonical:
                if conn.execute("SELECT 1 FROM resources WHERE engagement_id=? AND authority=?",
                                (engagement, address)).fetchone() is None:
                    conn.execute(
                        "INSERT INTO resources(id, engagement_id, authority, source, state) "
                        "VALUES (?, ?, ?, 'legacy_stealth', 'authorized')",
                        (new_id("res"), engagement, address),
                    )
            historical = {"http_requests": int(raw.get("requests", 0)),
                          "tcp_connections": int(raw.get("connections", 0)),
                          "authentication_errors": int(raw.get("auth_failures", 0))}
            for budget_class, used in historical.items():
                conn.execute(
                    "INSERT INTO budget_usage(grant_id, budget_class, used, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(grant_id, budget_class) DO UPDATE SET used=excluded.used",
                    (grant_id, budget_class, used, stamp),
                )
            for index, cookie in enumerate(raw.get("session_cookies") or []):
                conn.execute(
                    "INSERT INTO observations(id, operation_id, attempt_id, source, digest_ref, timestamp, "
                    "structured_json, safety_label) VALUES (?, NULL, NULL, ?, ?, ?, ?, 'redacted')",
                    (new_id("obs"), source, f"legacy-cookie:{index}", stamp,
                     json.dumps({"cookie": str(cookie)[:256]}, sort_keys=True)),
                )
            summary = {
                "engagement_id": engagement, "grant_id": grant_id,
                "addresses": canonical, "historical_usage": historical,
                "challenge": raw.get("challenge"), "approval_ref": approval_ref,
            }
            conn.execute(
                "INSERT INTO migration_log(id, source, summary_json, created_at) VALUES (?, ?, ?, ?)",
                (new_id("mig"), source, canonical_json(summary), stamp),
            )
        return summary

    def _migration_record(self, source: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT summary_json FROM migration_log WHERE source=? ORDER BY created_at DESC LIMIT 1",
                               (source,)).fetchone()
        return json.loads(row["summary_json"]) if row else None
