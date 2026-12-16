#!/usr/bin/env python3
"""Evaluation-only adapter for the former referee service.

The referee is not a runtime actor and cannot grant readiness, provide a
sensor, or erase pending evidence.  This module keeps its useful strict
parsing/signature/replay behavior behind an explicit local evaluation
boundary, and adapts the current referee implementation to the common
operation/evidence shape.

Usage (from repository root):
    PYTHONPATH=lib python evaluation/referee_adapter.py --self-test
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = str(Path(__file__).resolve().parent)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
sys.path.insert(0, str(ROOT / "lib"))

import referee  # noqa: E402
import referee_service  # noqa: E402


def strict_event(raw: str) -> dict:
    """Validate an evaluator event with the referee's strict parser."""
    event = referee.decode_json(raw.encode("utf-8"))
    if not isinstance(event, dict) or "type" not in event:
        raise ValueError("referee event must be an object with a type")
    return event


def capability() -> dict:
    return {
        "role": "evaluation_only",
        "runtime_dependency": False,
        "service": "referee_service",
        "strict_parsing": True,
        "signature_replay_protection": True,
        "grants_runtime_readiness": False,
        "sensor_claims": [],
    }


def self_test() -> dict:
    event = strict_event('{"type":"observation","value":1}')
    return {"ok": True, "event": event, "capability": capability()}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        print(json.dumps(self_test(), sort_keys=True))
        return 0
    print(json.dumps(capability(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
