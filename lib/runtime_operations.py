#!/usr/bin/env python3
"""Library-level operation submission, status, cancel, recovery, revocation.

Work order E requires one protected operation broker with a standard
request/cancel/recover API.  This module is the transport-independent
implementation of that contract.  It is intentionally usable without the
Unix socket (and without a profile switch): ``RuntimeState`` supplies durable
idempotency, leases and fences, ``runtime_policy`` authorizes before effects,
``runtime_adapters`` performs measured HTTP/TCP/SSH work, and observations are
written back to the same operation/attempt records.

A caller that goes through this dispatcher never has to know whether the
operation was local HTTP, a TCP probe, an SSH command/transfer, or a forward.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from runtime_adapters import AdapterResult, StandardAdapters
from runtime_exposure import ExposureLedger
from runtime_journal import Journal
from runtime_policy import (
    PolicyError,
    authorize_redirect,
    authorize_request,
    engagement_allow_private,
)
from runtime_schemas import (
    Operation,
    OperationRequest,
    SchemaError,
    budget_class_for,
    canonical_json,
)
from runtime_state import (
    AuthorizationError,
    BudgetExhausted,
    IdempotencyConflict,
    LeaseError,
    RuntimeState,
    StateError,
)


class OperationError(RuntimeError):
    """Base class for operation dispatch failures."""


class OperationDenied(OperationError):
    """The operation was denied before any external effect."""


class OperationUncertain(OperationError):
    """The operation may have executed, but evidence is incomplete."""


@dataclass(frozen=True)
class OperationContext:
    """Authenticated caller context bound to a lease/fence."""

    principal_id: str
    engagement_id: str
    grant_id: str
    resource_id: str
    fence_token: int

    def verify(self, state: RuntimeState, *, now: float | None = None) -> None:
        """Fail closed on stale/expired authority before an effect or mutation."""
        state.check_lease(self.principal_id, self.engagement_id,
                          self.fence_token, now=now)
        state.grant_object(self.engagement_id, self.grant_id,
                           self.resource_id, Operation.HTTP_REQUEST,
                           credential_ref=None, now=now)


@dataclass(frozen=True)
class OperationResult:
    operation_id: str
    status: str
    evidence: Mapping[str, Any]
    observation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "status": self.status,
            "observation_id": self.observation_id,
            "evidence": dict(self.evidence),
        }


class OperationDispatcher:
    """One standard path for submission, execution, evidence and recovery."""

    def __init__(self, state: RuntimeState, *,
                 adapters: StandardAdapters | Mapping[str, Any] | None = None,
                 journal: Journal | None = None,
                 exposure: ExposureLedger | None = None,
                 executor=None) -> None:
        self.state = state
        self.journal = journal if journal is not None else Journal(state.root)
        self.exposure = exposure if exposure is not None else ExposureLedger(
            state, self.journal)
        self.executor = executor
        if isinstance(adapters, Mapping):
            self.adapters = dict(adapters)
        else:
            self.adapters = adapters or StandardAdapters(state)

    # -- public API -------------------------------------------------------
    def submit(self, request: OperationRequest, *,
               context: OperationContext | None = None,
               now: float | None = None) -> SubmitOutcome:
        """Persist one request idempotently, then execute it exactly once."""
        if context is not None:
            if request.principal_id != context.principal_id:
                raise OperationDenied("request principal does not match lease")
            context.verify(self.state, now=now)
        submitted = self.state.submit_operation(request, now=now)
        record = self.state.operation(submitted.operation_id)
        if not submitted.created:
            return SubmitOutcome(
                operation_id=submitted.operation_id,
                created=False,
                status=record["status"],
                request_digest=submitted.request_digest,
            )
        return self._execute(request, context=context, now=now)

    def status(self, operation_id: str) -> dict[str, Any]:
        """Return durable status; never infer completion from a socket."""
        record = self.state.operation(operation_id)
        observations = self._observations(operation_id)
        attempts = self._attempts(operation_id)
        return {
            "operation_id": record["id"],
            "engagement_id": record["engagement_id"],
            "status": record["status"],
            "budget_class": record["budget_class"],
            "current_attempt": record["current_attempt"],
            "fence_token": record["fence_token"],
            "created_at": record["created_at"],
            "completed_at": record["completed_at"],
            "uncertainty_reason": record["uncertainty_reason"],
            "attempts": attempts,
            "observations": observations,
            "terminal": record["status"] in ("complete", "failed", "canceled"),
        }

    def cancel(self, operation_id: str, *,
               context: OperationContext | None = None,
               now: float | None = None) -> dict[str, Any]:
        """Request cancellation without claiming a side effect did not occur."""
        record = self.state.operation(operation_id)
        if context is not None:
            if record["engagement_id"] != context.engagement_id:
                raise OperationDenied("operation is outside caller engagement")
            context.verify(self.state, now=now)
        status = record["status"]
        if status == "authorized":
            self.state.transition_operation(
                operation_id, "canceled", expected=("authorized",),
                fence_token=record["fence_token"], now=now)
            outcome = "canceled_before_dispatch"
        elif status == "submitted":
            self.state.transition_operation(
                operation_id, "canceling", expected=("submitted",),
                fence_token=record["fence_token"], now=now)
            # The adapter path is synchronous and bounded.  Once it has
            # returned, the dispatcher reconciles the operation through the
            # normal evidence path; cancellation is not a second side effect.
            outcome = "cancellation_requested"
        elif status in ("canceling", "uncertain"):
            outcome = "cancellation_pending_or_uncertain"
        else:
            outcome = f"already_{status}"
        self.journal.record("operation.cancel", {
            "operation_id": operation_id, "outcome": outcome,
        }, now=now)
        return {"operation_id": operation_id, "outcome": outcome,
                "status": self.state.operation(operation_id)["status"]}

    def recover_pending(self, *, now: float | None = None) -> list[dict[str, Any]]:
        """Recover interrupted dispatches as explicit uncertainty, never replay."""
        recovered = []
        for operation_id in self.state.recover_pending(now=now):
            record = self.state.operation(operation_id)
            observation_id = self.state.record_observation(
                source="runtime_operations",
                operation_id=operation_id,
                structured={
                    "recovery": "interrupted_dispatch",
                    "uncertainty_reason": record["uncertainty_reason"],
                    "attempt": record["current_attempt"],
                },
                safety_label="redacted", now=now)
            recovered.append({
                "operation_id": operation_id,
                "status": "uncertain",
                "observation_id": observation_id,
            })
        return recovered

    def revoke_access(self, grant_id: str, *, now: float | None = None) -> dict[str, Any]:
        """Revoke a grant; pending operation state remains durable."""
        self.state.revoke_grant(grant_id, now=now)
        self.journal.record("access.revoked", {"grant_id": grant_id}, now=now)
        return {"grant_id": grant_id, "revoked": True}

    def close_stream(self, stream_id: str, *, now: float | None = None) -> dict[str, Any]:
        """Record stream closure intent; adapters perform the actual close."""
        if not isinstance(stream_id, str) or not stream_id.startswith("stream_"):
            raise OperationError("stream id must be a stream_ identifier")
        self.journal.record("stream.close", {"stream_id": stream_id}, now=now)
        return {"stream_id": stream_id, "closed": True}

    def engage_shutdown(self, engagement_id: str, *,
                        reason: str = "operator") -> dict[str, Any]:
        """Freeze new submissions and report outstanding/uncertain work.

        This is a library-level L operation.  It deliberately does not delete
        state, release leases, or claim remote cleanup; those are separate
        explicit steps.
        """
        outstanding = []
        with self.state._connect() as conn:
            rows = conn.execute(
                "SELECT id, status FROM operations WHERE engagement_id=? "
                "ORDER BY created_at", (engagement_id,)).fetchall()
        for row in rows:
            if row["status"] not in ("complete", "failed", "canceled"):
                outstanding.append({"operation_id": row["id"],
                                    "status": row["status"]})
        # Freezing must mutate durable state: a returned flag alone would let a
        # new submission through immediately after shutdown.
        self.state.close_engagement(engagement_id)
        self.journal.record("engagement.shutdown", {
            "engagement_id": engagement_id, "reason": reason,
            "outstanding": outstanding,
        })
        return {"engagement_id": engagement_id, "frozen": True,
                "outstanding": outstanding}

    # -- execution --------------------------------------------------------
    def _adapter_for(self, operation: Operation):
        key = operation.value
        if isinstance(self.adapters, dict):
            try:
                return self.adapters[key]
            except KeyError as exc:
                raise OperationError(f"no adapter registered for {key}") from exc
        return self.adapters

    def _execute(self, request: OperationRequest, *,
                 context: OperationContext | None = None,
                 now: float | None = None) -> "SubmitOutcome":
        operation = request.operation
        budget_class = budget_class_for(operation)
        try:
            self.exposure.consume(request.grant_id, budget_class, 1,
                                  operation_id=request.operation_id, now=now)
            sequence = self.state.begin_attempt(
                request.operation_id,
                fence_token=(context.fence_token if context else None),
                now=now)
            adapter = self._adapter_for(operation)
            if operation is Operation.HTTP_REQUEST:
                result = self._run_http(adapter, request)
            elif operation is Operation.TCP_CONNECT:
                result = self._run_tcp(adapter, request)
            elif operation is Operation.SSH_EXEC:
                result = self._run_ssh_exec(adapter, request)
            elif operation is Operation.SSH_TRANSFER:
                result = self._run_ssh_transfer(adapter, request)
            elif operation is Operation.CHANNEL_FORWARD:
                result = self._run_forward(adapter, request)
            else:  # pragma: no cover - Operation is a closed enum
                raise OperationError(f"unsupported operation {operation}")
            if result.error is not None:
                raise OperationUncertain(result.error)
            # Byte/process classes are charged after the measured result: a
            # declaration that is never charged is not a budget.
            for name, amount in _measured_budgets(result):
                if amount:
                    self.exposure.consume(request.grant_id, name, amount,
                                          operation_id=request.operation_id, now=now)
            observation_id = self.state.record_observation(
                source="runtime_operations", operation_id=request.operation_id,
                structured=result.evidence(), safety_label="redacted", now=now)
            self.state.complete_attempt(
                request.operation_id, sequence,
                result_ref=observation_id, now=now)
            self.state.complete_operation(request.operation_id, now=now)
            self.journal.record("operation.complete", {
                "operation_id": request.operation_id,
                "budget_class": budget_class,
                "observation_id": observation_id,
                "attempts": result.attempts,
                "request_bytes": result.request_bytes,
                "response_bytes": result.response_bytes,
            }, now=now)
            return SubmitOutcome(
                operation_id=request.operation_id, created=True,
                status="complete", request_digest=request.intent_digest(),
                result=OperationResult(request.operation_id, "complete",
                                       result.evidence(), observation_id))
        except (BudgetExhausted, PolicyError) as exc:
            self.state.fail_attempt(request.operation_id, sequence,
                                    error_code=type(exc).__name__,
                                    uncertain=False, now=now)                 if "sequence" in locals() else None
            raise OperationDenied(str(exc)) from exc
        except OperationUncertain as exc:
            self.state.fail_attempt(request.operation_id, sequence,
                                    error_code="adapter_error",
                                    uncertain=True, now=now)                 if "sequence" in locals() else None
            raise
        except Exception as exc:
            if "sequence" in locals():
                self.state.fail_attempt(
                    request.operation_id, sequence,
                    error_code=type(exc).__name__, uncertain=True, now=now)
            raise

    def _run_http(self, adapter, request: OperationRequest) -> AdapterResult:
        kwargs = {"session": None}
        if hasattr(adapter, "http_request"):
            return adapter.http_request(request, **kwargs)
        raise OperationError("registered adapter does not support HTTP")

    def _run_tcp(self, adapter, request: OperationRequest) -> AdapterResult:
        if hasattr(adapter, "tcp_connect"):
            read_bytes = request.arguments.get("read_bytes", 4096)
            return adapter.tcp_connect(request, read_bytes=read_bytes)
        raise OperationError("registered adapter does not support TCP")

    def _run_ssh_exec(self, adapter, request: OperationRequest) -> AdapterResult:
        if hasattr(adapter, "ssh_exec"):
            return adapter.ssh_exec(request)
        if self.executor is not None:
            from runtime_executor import ExecutionRequest
            resource = self.state.resource(request.resource_id)
            command = request.arguments.get("command")
            if not isinstance(command, (list, tuple)) or not command:
                raise OperationError("ssh.exec requires a bounded argv vector")
            started = time.monotonic()
            result = self.executor.run(ExecutionRequest(
                argv=tuple(str(part) for part in command),
                cwd=Path.cwd(),
                timeout_seconds=request.timeout_seconds,
                stdout_bytes=int(request.arguments.get(
                    "max_output_bytes", 64 * 1024)),
            ))
            return AdapterResult(
                operation="ssh.exec",
                target=str(resource.get("authority", request.resource_id)),
                status=result.returncode,
                body=result.stdout.decode("utf-8", "replace"),
                headers={},
                elapsed_ms=int((time.monotonic() - started) * 1000),
                attempts=1,
                request_bytes=len(str(command).encode()),
                response_bytes=len(result.stdout),
                truncated=result.truncated,
                redirect=None, redirect_url=None,
                budget_class="remote_jobs",
                error=None if result.returncode == 0 else
                result.stderr.decode("utf-8", "replace")[:1024],
            )
        raise OperationError(
            "registered adapter does not support ssh.exec; "
            "use runtime_ssh.SSHAdapter with the authorized resource")

    def _run_ssh_transfer(self, adapter, request: OperationRequest) -> AdapterResult:
        if hasattr(adapter, "ssh_transfer"):
            return adapter.ssh_transfer(request)
        raise OperationError(
            "registered adapter does not support ssh.transfer; "
            "use runtime_ssh.SSHAdapter with the authorized resource")

    def _run_forward(self, adapter, request: OperationRequest) -> AdapterResult:
        if hasattr(adapter, "channel_forward"):
            return adapter.channel_forward(request)
        raise OperationError("registered adapter does not support channel.forward")

    def _attempts(self, operation_id: str) -> list[dict[str, Any]]:
        with self.state._connect() as conn:
            rows = conn.execute(
                "SELECT sequence, dispatch_state, started_at, ended_at, "
                "result_ref, error_code, uncertain FROM attempts "
                "WHERE operation_id=? ORDER BY sequence", (operation_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _observations(self, operation_id: str) -> list[dict[str, Any]]:
        with self.state._connect() as conn:
            rows = conn.execute(
                "SELECT id, source, digest_ref, timestamp, safety_label "
                "FROM observations WHERE operation_id=? ORDER BY timestamp",
                (operation_id,)).fetchall()
        return [dict(row) for row in rows]


def _measured_budgets(result):
    """Charge the classes that only become known after an operation runs."""
    return (
        ("transfer_bytes", max(0, int(result.request_bytes or 0)
                               + int(result.response_bytes or 0))),
        ("target_process_creations", 1 if result.operation == "ssh.exec" else 0),
    )


@dataclass(frozen=True)
class SubmitOutcome:
    operation_id: str
    created: bool
    status: str
    request_digest: str
    result: OperationResult | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "operation_id": self.operation_id,
            "created": self.created,
            "status": self.status,
            "request_digest": self.request_digest,
        }
        if self.result is not None:
            payload["result"] = self.result.to_dict()
        return payload


def submit_operation(dispatcher: OperationDispatcher,
                     request: OperationRequest | Mapping[str, Any],
                     **kwargs) -> SubmitOutcome:
    if not isinstance(request, OperationRequest):
        request = OperationRequest.from_dict(request)
    return dispatcher.submit(request, **kwargs)


def operation_status(dispatcher: OperationDispatcher,
                     operation_id: str) -> dict[str, Any]:
    return dispatcher.status(operation_id)


def cancel_operation(dispatcher: OperationDispatcher, operation_id: str,
                     **kwargs) -> dict[str, Any]:
    return dispatcher.cancel(operation_id, **kwargs)


def recover_pending(dispatcher: OperationDispatcher, **kwargs) -> list[dict[str, Any]]:
    return dispatcher.recover_pending(**kwargs)


def revoke_access(dispatcher: OperationDispatcher, grant_id: str,
                  **kwargs) -> dict[str, Any]:
    return dispatcher.revoke_access(grant_id, **kwargs)


def engage_shutdown(dispatcher: OperationDispatcher, engagement_id: str,
                    **kwargs) -> dict[str, Any]:
    return dispatcher.engage_shutdown(engagement_id, **kwargs)


__all__ = [
    "OperationContext", "OperationDenied", "OperationDispatcher",
    "OperationError", "OperationResult", "OperationUncertain",
    "SubmitOutcome", "cancel_operation", "engage_shutdown",
    "operation_status", "recover_pending", "revoke_access",
    "submit_operation",
]
