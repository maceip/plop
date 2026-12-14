#!/usr/bin/env python3
"""Declarative exposure budgets and bounded retry scheduling.

Budgets are class-specific and cumulative per grant: there is no universal
HTTP request counter and no counter reset when a channel, worker or graph is
recreated.  Retry windows are recorded against the same durable store so an
interrupted process cannot restart its retry allowance.

This module measures the controller's own declared intents.  It does not claim
to observe a real sensor; only evaluation tooling can do that.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any, Mapping

from runtime_journal import Journal
from runtime_schemas import BudgetPolicy
from runtime_state import BudgetExhausted, RuntimeState, StateError

MIN_JITTER_FRACTION = 0.0
MAX_JITTER_FRACTION = 0.25


@dataclass(frozen=True)
class RetryDecision:
    allowed: bool
    attempt: int
    limit: int
    delay_seconds: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "attempt": self.attempt, "limit": self.limit,
                "delay_seconds": round(self.delay_seconds, 3), "reason": self.reason}


def parse_rate(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise StateError(f"{name} must be a non-negative integer")
    return value


class ExposureLedger:
    """Counts declared exposure and schedules bounded backoff per grant/endpoint.

    ``consume`` never resets on restart: it writes through
    :class:`RuntimeState.budget_usage` in a transaction.  ``schedule_retry``
    opens a fixed window per endpoint and stops permanently for that window
    once the attempt ceiling is reached.
    """

    def __init__(self, state: RuntimeState, journal: Journal | None = None):
        self.state = state
        self.journal = journal

    def consume(self, grant_id: str, budget_class: str, amount: int = 1, *,
                operation_id: str | None = None, now: float | None = None) -> int:
        used = self.state.consume_budget(grant_id, budget_class, amount, now=now)
        if self.journal is not None:
            self.journal.record("exposure.consume", {
                "grant_id": grant_id, "budget_class": budget_class, "amount": amount,
                "used": used, "operation_id": operation_id,
            }, now=now)
        return used

    def try_consume(self, grant_id: str, budget_class: str, amount: int = 1, *,
                    operation_id: str | None = None, now: float | None = None) -> bool:
        try:
            self.consume(grant_id, budget_class, amount, operation_id=operation_id, now=now)
            return True
        except BudgetExhausted:
            if self.journal is not None:
                self.journal.record("exposure.denied", {
                    "grant_id": grant_id, "budget_class": budget_class,
                    "amount": amount, "operation_id": operation_id,
                }, now=now)
            return False

    def remaining(self, grant_id: str, budget_class: str) -> int:
        return self.state.budget_remaining(grant_id, budget_class)

    def summary(self, grant_id: str) -> dict[str, dict[str, int]]:
        return self.state.budget_summary(grant_id)

    def schedule_retry(self, grant_id: str, endpoint: str, *, budgets: BudgetPolicy,
                       attempt: int, now: float | None = None, jitter: float = 0.0) -> RetryDecision:
        """Return a bounded retry decision for one endpoint.

        ``attempt`` is the cumulative attempt number for this endpoint within
        the engagement policy.  A retry is allowed only while the cumulative
        count is below the per-window ceiling; the delay is capped exponential
        backoff.  ``jitter`` is an explicit caller-supplied fraction bounded to
        0-25% so synchronized retries spread out without adding traffic.
        """
        stamp = time.time() if now is None else float(now)
        limit = budgets.max_retry_attempts_per_window
        if attempt >= limit:
            decision = RetryDecision(False, attempt, limit, 0.0,
                                     f"retry window exhausted ({attempt}/{limit}) for {endpoint}")
        else:
            exponent = min(attempt, 16)
            base = min(budgets.max_backoff_seconds,
                       budgets.initial_backoff_seconds * (2 ** exponent))
            fraction = min(MAX_JITTER_FRACTION, max(MIN_JITTER_FRACTION, float(jitter)))
            spread = _deterministic_fraction(grant_id, endpoint, attempt) * fraction
            decision = RetryDecision(True, attempt, limit, base * (1.0 + spread),
                                     f"retry {attempt}/{limit} for {endpoint}")
        if self.journal is not None:
            self.journal.record("exposure.retry", {"grant_id": grant_id, "endpoint": endpoint,
                                                   **decision.to_dict()}, now=stamp)
        return decision

    def window_reset_at(self, budgets: BudgetPolicy, *, opened_at: float) -> float:
        return opened_at + budgets.connect_retry_window_seconds


def _deterministic_fraction(*parts: Any) -> float:
    material = "|".join(str(part) for part in parts).encode("utf-8")
    digest = hashlib.sha256(material).digest()
    return int.from_bytes(digest[:4], "big") / 0xFFFFFFFF


def exposure_declaration(budgets: BudgetPolicy) -> Mapping[str, Any]:
    """Operator-visible declaration of exposure limits and their meaning."""
    return {
        "universal_request_counter": None,
        "counters": {
            name: {"limit": budgets.limit_for(name)} for name in BudgetPolicy.BUDGET_CLASSES
        },
        "retry": {
            "window_seconds": budgets.connect_retry_window_seconds,
            "attempts_per_window": budgets.max_retry_attempts_per_window,
            "initial_backoff_seconds": budgets.initial_backoff_seconds,
            "max_backoff_seconds": budgets.max_backoff_seconds,
            "max_jitter_fraction": MAX_JITTER_FRACTION,
        },
        "idle_beacons": budgets.ordinary_beacons,
        "callbacks_allowed": budgets.callbacks_allowed,
    }
