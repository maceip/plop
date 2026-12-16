#!/usr/bin/env python3
"""Reauthentication, bounded failover, and installation reconciliation.

Work order I/J/L name this module as the single recovery owner.  The outpost
runtime already has the low-level pieces: durable installation registrations,
per-installation generations, retry windows, request queues, and transport
profiles.  ``RecoveryManager`` composes those pieces without adding a new
store or a new network behavior:

* reauthentication reuses the same installation identity and generation;
* failover walks only operator-declared profiles, in order, and consumes the
  durable per-endpoint retry budget before each autonomous attempt;
* reconciliation observes an existing installation; it does not reinstall it
  merely because state is absent;
* bootstrap is an explicit operator action and records the intended manifest
  before any install is attempted;
* uncertainty is a first-class outcome, not a reason to replay a side effect.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from runtime_channel import C2Error
from runtime_install import (
    InstallError,
    install_local,
    install_spec_from_engagement,
    reconcile_local,
    uninstall_local,
    validate_install_spec,
)
from runtime_journal import Journal
from runtime_policy import PolicyError
from runtime_state import (
    AuthorizationError,
    BudgetExhausted,
    RuntimeState,
    StateError,
)


class RecoveryError(C2Error):
    pass


@dataclass(frozen=True)
class RecoveryDecision:
    action: str
    allowed: bool
    reason: str
    profile: str | None = None
    attempt: int | None = None


class RecoveryManager:
    """Bounded recovery for one installation, using only durable policy."""

    def __init__(self, state: RuntimeState, installation_id: str, *,
                 journal: Journal | None = None,
                 connector: Callable[[dict, str], Any] | None = None):
        self.state = state
        self.installation_id = installation_id
        self.journal = journal or Journal(state.root)
        self.connector = connector

    def record(self) -> dict:
        record = self.state.installation_registration(self.installation_id)
        if record is None:
            raise RecoveryError("unknown installation")
        return record

    def registration(self) -> dict:
        return self.record()["registration"]

    def policy(self) -> dict:
        return self.state.installation_policy(self.installation_id)

    def _profile_order(self) -> list[str]:
        registration = self.registration()
        order = list(registration["transport_order"])
        if not registration.get("auto_failover"):
            return order[:1]
        return order

    def _claim_retry(self, profile: str) -> RecoveryDecision:
        registration = self.registration()
        policy = self.policy()
        grant_id = policy.get("grant_id")
        if not grant_id:
            raise RecoveryError("installation has no authorized grant")
        profiles = registration.get("profiles", {})
        declaration = profiles.get(profile)
        if not isinstance(declaration, dict):
            raise RecoveryError(f"profile {profile!r} is not declared")
        endpoint = f"{declaration.get('host', '?')}:{declaration.get('port', 0)}"
        window = registration.get("retry_window_seconds", 3600)
        cap = registration.get("retry_cap", 8)
        try:
            attempt = self.state.claim_retry(
                grant_id, endpoint, limit=cap, window_seconds=window)
        except BudgetExhausted as exc:
            return RecoveryDecision(
                action="retry", allowed=False, reason=str(exc),
                profile=profile)
        return RecoveryDecision(
            action="retry", allowed=True, reason="budget consumed",
            profile=profile, attempt=attempt)

    def next_profile(self, *, attempted: list[str] | None = None) -> RecoveryDecision:
        """Select the next authorized profile without resetting budgets."""
        attempted = list(attempted or [])
        candidates = [name for name in self._profile_order()
                      if name not in attempted]
        if not candidates:
            return RecoveryDecision(
                action="failover", allowed=False,
                reason="all authorized profiles attempted")
        decision = self._claim_retry(candidates[0])
        if not decision.allowed:
            return RecoveryDecision(
                action="failover", allowed=False,
                reason=decision.reason, profile=decision.profile,
                attempt=decision.attempt)
        return RecoveryDecision(
            action="failover", allowed=True, reason=decision.reason,
            profile=decision.profile, attempt=decision.attempt)

    def reauthenticate(self, *, force: bool = False) -> dict:
        """Contact the same installation; do not create a new identity.

        The actual transport exchange is supplied by the caller (the agent or
        a test).  This method validates that the durable identity/generation
        is usable and records authenticated contact only after the callback
        succeeds.
        """
        registration = self.registration()
        policy = self.policy()
        if policy.get("revoked_at") is not None:
            raise RecoveryError("installation is revoked")
        if policy.get("expires_at") is not None and policy["expires_at"] <= time.time():
            raise RecoveryError("installation grant has expired")
        if not self.connector:
            raise RecoveryError("a transport connector is required")
        last_error = None
        for profile in self._profile_order():
            try:
                result = self.connector(registration, profile)
                self.state.touch_installation_contact(
                    self.installation_id, profile)
                self.journal.record("recovery.reauthenticated", {
                    "installation_id": self.installation_id,
                    "generation": registration["generation"],
                    "profile": profile,
                })
                return {"status": "reauthenticated",
                        "installation_id": self.installation_id,
                        "generation": registration["generation"],
                        "profile": profile,
                        "forced": force,
                        "result": result}
            except Exception as exc:
                last_error = exc
                if not registration.get("auto_failover"):
                    break
        raise RecoveryError(f"all authorized reauthentication paths failed: {last_error}")

    def renew_credential(self, *, new_credential: str,
                         verify: Callable[[Mapping[str, Any]], Any],
                         new_generation: int | None = None) -> dict:
        """Transactional credential renewal, safe against an interrupted run.

        Stage the replacement bound to this installation, prove it on a live
        channel, advance the generation, and only then commit.  If verification
        fails the previous credential stays active: a renewal that cannot be
        proven must never strand the installation.
        """
        record = self.record()
        if record is None:
            raise RecoveryError("unknown installation")
        registration = dict(record["registration"])
        if not isinstance(new_credential, str) or len(new_credential) < 43:
            raise RecoveryError("replacement credential must be protected material")
        if new_credential == registration["credential"]:
            return {"status": "unchanged",
                    "installation_id": self.installation_id,
                    "generation": registration["generation"]}
        generation = registration["generation"]
        target = new_generation if new_generation is not None else generation + 1
        if target <= generation:
            raise RecoveryError("renewal must advance the installation generation")
        staged = {**registration, "credential": new_credential,
                  "generation": target}
        try:
            proof = verify(staged)
        except Exception as exc:
            self.journal.record("recovery.renewal_rejected", {
                "installation_id": self.installation_id,
                "attempted_generation": target,
                "error": type(exc).__name__,
            })
            raise RecoveryError(
                f"renewal not proven; previous credential retained: {exc}") from exc
        self.state.save_installation_registration(
            self.installation_id, staged, record["core"])
        self.journal.record("recovery.credential_renewed", {
            "installation_id": self.installation_id,
            "previous_generation": generation,
            "generation": target,
        })
        return {"status": "renewed", "installation_id": self.installation_id,
                "previous_generation": generation, "generation": target,
                "proof": proof}

    def reconcile(self, *, install_root: str | None = None,
                  apply: bool = False) -> dict:
        """Observe an existing installation; do not reinstall by default.

        When the operator supplies the exact install root, the native
        manifest/unit/artifact hashes are independently rechecked.  Without it
        the result is the durable observed state only, explicitly not proof of
        host cleanliness.
        """
        record = self.record()
        registration = record["registration"]
        observed = {
            "installation_id": self.installation_id,
            "generation": registration["generation"],
            "desired_state": self.policy().get("desired_state"),
            "observed_state": self.policy().get("observed_state"),
            "revoked": self.policy().get("revoked_at") is not None,
            "host_verified": False,
        }
        if install_root:
            local = reconcile_local(install_root, apply=apply)
            observed["host_verified"] = True
            observed["local"] = local
            if local.get("status") not in ("reconciled", "degraded"):
                observed["discrepancy"] = local
        self.journal.record("recovery.reconciled", {
            "installation_id": self.installation_id,
            "host_verified": observed["host_verified"],
            "observed_state": observed["observed_state"],
        })
        return observed

    def resume_pending(self) -> dict:
        """Return pending/uncertain operations; never blindly re-execute them."""
        pending = self.state.pending_requests(self.installation_id)
        unresolved = [item for item in pending
                      if item.get("state") != "result"]
        return {"installation_id": self.installation_id,
                "pending": pending,
                "unresolved": unresolved,
                "resume": "query_original_operation"}

    def mark_uncertain(self, operation_id: str, reason: str) -> dict:
        if not reason:
            raise RecoveryError("uncertainty requires a reason")
        operation = self.state.operation(operation_id)
        return {"operation_id": operation_id,
                "status": operation["status"],
                "uncertainty": reason}

    def install_intent(self, *, install_spec: dict,
                       dry_run: bool = True) -> dict:
        """Record the desired installation before an operator install action."""
        if not isinstance(install_spec, dict):
            raise RecoveryError("install spec must be an object")
        self.journal.record("recovery.install_intent", {
            "installation_id": self.installation_id,
            "unit_name": install_spec.get("unit_name"),
            "dry_run": dry_run,
        })
        return {"status": "install_intent_recorded",
                "installation_id": self.installation_id,
                "dry_run": dry_run,
                "spec": install_spec}


class LifecycleManager(RecoveryManager):
    """Explicit quiesce/reconcile/revoke/cleanup with residual reporting.

    L requires that shutdown is a sequence of separately observable steps, not
    a single ``cleaned: true``.  The manager keeps those steps honest: state
    may be frozen, native service state may be independently verified, and any
    unreachable/foreign remnant is returned as ``residual_required``.
    """

    def lifecycle(self) -> dict:
        return self.state.installation_lifecycle(self.installation_id)

    def quiesce(self, *, drain_seconds: float = 5.0,
                cancel_pending: bool = True) -> dict:
        """Stop new work, cancel queued work, and preserve uncertainty."""
        lifecycle = self.lifecycle()
        self.state.set_installation_desired_state(
            self.installation_id, "paused")
        pending = self.state.pending_requests(self.installation_id)
        canceled = []
        if cancel_pending:
            for item in pending:
                if item["state"] == "queued":
                    self.state.request_cancel(
                        self.installation_id, item["operation_id"])
                    canceled.append(item["operation_id"])
        unresolved = [item for item in self.state.pending_requests(
            self.installation_id) if item["state"] != "result"]
        return {
            "installation_id": self.installation_id,
            "desired_state": "paused",
            "canceled": canceled,
            "unresolved": unresolved,
            "drain_seconds": drain_seconds,
            "drained": not unresolved,
            "lifecycle": self.lifecycle(),
        }

    def reconcile(self, *, install_root: str | None = None,
                  apply: bool = False) -> dict:
        observed = super().reconcile(install_root=install_root, apply=apply)
        if observed.get("host_verified"):
            local = observed.get("local", {})
            state = "active" if local.get("status") == "reconciled" else "degraded"
            self.state.record_installation_observation(
                self.installation_id, state, verified=True)
        return self.lifecycle() | {"host_observation": observed}

    def revoke(self, *, reason: str = "operator") -> dict:
        """Revoke local access authority; never claim remote removal."""
        self.state.revoke_installation(self.installation_id)
        self.journal.record("lifecycle.revoked", {
            "installation_id": self.installation_id, "reason": reason,
        })
        return self.lifecycle()

    def uninstall(self, *, install_root: str | None = None,
                  preserve_state: bool = False,
                  explicit_authorization: bool = False) -> dict:
        """Uninstall only with explicit authorization and exact owned artifacts."""
        if not explicit_authorization:
            return {"status": "residual_required",
                    "reason": "uninstall requires explicit operator authorization",
                    "installation_id": self.installation_id}
        if not install_root:
            return {"status": "residual_required",
                    "reason": "install_root required to verify exact owned artifacts",
                    "installation_id": self.installation_id}
        result = uninstall_local(install_root, preserve_state=preserve_state)
        self.state.record_installation_observation(
            self.installation_id,
            "removed" if not result.get("residual_required") else "degraded",
            verified=not result.get("residual_required"))
        self.journal.record("lifecycle.uninstalled", {
            "installation_id": self.installation_id,
            "residual": result.get("residual", []),
        })
        return result

    def cleanup_report(self) -> dict:
        """Final residual-access report; never erases control state."""
        lifecycle = self.lifecycle()
        return {
            "installation_id": self.installation_id,
            "lifecycle": lifecycle,
            "control_state": "retained",
            "residual_required": lifecycle["residual_required"],
            "residual": lifecycle["residual"],
        }




__all__ = ["LifecycleManager", "RecoveryDecision", "RecoveryError", "RecoveryManager"]
