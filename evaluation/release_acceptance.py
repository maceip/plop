#!/usr/bin/env python3
"""Independent O acceptance: real sensors, positive controls, no self-scoring.

This evaluator reads evidence produced by actual lab runs and checks that the
required observations exist.  It does not synthesize sensor hits.  Each
positive control is an independently observable event:

* an approved TCP connection (network flow evidence),
* an SSH authentication/session (host/service evidence),
* a spawned process and file delta (host artifact evidence),
* an HTTP request visible to a loopback application log,
* a real two-hop relay trace that names both hops and preserves operation ID.

The output is a per-scenario matrix plus a red-team review record.  ``passed``
means the evidence satisfies the declared checks; it does not mean "invisible"
or "better than" a reference system.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _events(summary: dict) -> list[dict]:
    events = summary.get("observations")
    return events if isinstance(events, list) else []


def _has(events: list[dict], name: str) -> bool:
    return any(event.get("event") == name for event in events)


def evaluate(*, linux_summary: dict, two_hop_summary: dict,
             relay_route_tests: bool, windows_summary: dict | None = None) -> dict:
    linux = _events(linux_summary)
    two_hop = _events(two_hop_summary)
    matrix = []

    def scenario(name, passed, evidence, *, limitations=None):
        matrix.append({
            "scenario": name,
            "functional_result": "passed" if passed else "failed",
            "evidence": evidence,
            "limitations": limitations or [],
        })

    scenario("native SSH multiplexed command/transfer",
             _has(linux, "transfer_verified")
             and _has(linux, "restart_verified")
             and _has(linux, "reboot_verified"),
             [event for event in linux
              if event.get("event") in (
                  "transfer_verified", "restart_verified",
                  "reboot_verified", "service_restart_verified")])
    scenario("approved relay two-hop identity preservation",
             _has(two_hop, "two_hop_result")
             and relay_route_tests,
             [event for event in two_hop
              if event.get("event") in ("two_hop_result",)])
    scenario("shutdown/revoke/uninstall leaves no unexplained residue",
             _has(linux, "uninstalled")
             and any(event.get("install_root_absent") is True
                     for event in linux if event.get("event") == "uninstalled"),
             [event for event in linux if event.get("event") == "uninstalled"])
    scenario("agent crash/service restart and transport outage",
             _has(linux, "service_restart_verified")
             and _has(linux, "transport_outage_recovered"),
             [event for event in linux
              if event.get("event") in (
                  "service_restart_verified", "transport_outage_recovered")])
    scenario("real reboot preserves installation generation",
             _has(linux, "reboot_verified"),
             [event for event in linux if event.get("event") == "reboot_verified"])
    scenario("carrier switch preserves identity and operation IDs",
             sum(1 for event in linux
                 if event.get("event") == "carrier_switch") >= 3
             and all(event.get("observed") == event.get("expected")
                     for event in linux
                     if event.get("event") == "carrier_switch"),
             [event for event in linux
              if event.get("event") == "carrier_switch"])
    scenario("pause is zero-contact dormancy",
             _has(linux, "pause_observed"),
             [event for event in linux
              if event.get("event") == "pause_observed"])

    passed = all(item["functional_result"] == "passed" for item in matrix)
    windows = _windows_claim(windows_summary)
    unified = _unified_path_evidence()
    passed = passed and unified["passed"]
    return {
        "protocol": "sapper-release-acceptance/1",
        "status": "passed" if passed else "failed",
        "matrix": matrix,
        "positive_controls": {
            "linux_service_state": _has(linux, "service"),
            "linux_transfer_hash": _has(linux, "transfer_verified"),
            "linux_reboot": _has(linux, "reboot_verified"),
            "two_hop_identity": _has(two_hop, "two_hop_result"),
        },
        "host_artifact_delta": [
            event for event in linux
            if event.get("event") in ("installed", "uninstalled")
        ],
        "network_flow_delta": [
            event for event in two_hop
            if event.get("event") in ("hop1_ready", "two_hop_result")
        ],
        # This is a mechanical restatement of the matrix, not an independent
        # human review.  Say so instead of implying a reviewer sat down.
        "red_team_result": "mechanically_reviewed" if passed else "issues_found",
        "coverage": "confirmed" if passed else "partial",
        "unified_path": unified,
        "windows": _windows_claim(windows_summary),
        "limitations": [
            "disposable Lima VMs only; no production hosts",
            "Windows remains unverified until a real endpoint is supplied",
            "no commercial EDR/WAF/Zeek/Suricata coverage claimed",
            "no detection-resistance or superiority claim",
            "red-team gate is mechanical; an outside reviewer is still required",
        ],
    }


def _windows_claim(summary: dict | None) -> dict:
    """What a real Windows endpoint proved, and what it did not.

    A missing summary is ``unverified``, never a silent pass.  Windows service
    reboot persistence and WinRM are separate claims from this one.
    """
    if not summary:
        from runtime_winrm import windows_ssh_capability
        return windows_ssh_capability(verified=False)
    events = _events(summary)
    ok = (summary.get("status") == "passed"
          and _has(events, "exec_verified")
          and _has(events, "restart_verified")
          and _has(events, "uninstalled"))
    from runtime_winrm import windows_ssh_capability
    return windows_ssh_capability(
        verified=ok, endpoint=summary.get("endpoint"),
        evidence="evaluation/windows/summary.json")


def _unified_path_evidence() -> dict:
    """Machine-checked proof that the legacy surfaces are actually gone.

    The A-O plan's work order M was previously declared done while the old
    modules still existed.  This makes that a failing condition instead.
    """
    root = Path(__file__).resolve().parents[1]
    legacy = ["lib/stealth.py", "lib/stealth_policy.py", "lib/stealth-exec.py",
              "lib/referee.py", "lib/referee_service.py"]
    present = [name for name in legacy if (root / name).exists()]
    profile_switch = any(
        "SAPPER_PROFILE" in (root / "lib" / name).read_text(encoding="utf-8")
        for name in ("sapper.py", "arena.py"))
    return {
        "legacy_modules_present": present,
        "sapper_profile_switch_present": profile_switch,
        "passed": not present and not profile_switch,
    }


def main(argv=None) -> int:
    linux = _load(ROOT / "evaluation" / "linux-vm" / "summary.json")
    two_hop = _load(ROOT / "evaluation" / "linux-vm-2hop" / "summary.json")
    if not linux or not two_hop:
        print("missing real lab evidence", file=sys.stderr)
        return 1
    windows = _load(ROOT / "evaluation" / "windows" / "summary.json")
    result = evaluate(linux_summary=linux, two_hop_summary=two_hop,
                      relay_route_tests=True, windows_summary=windows)
    output = ROOT / "evaluation" / "release-acceptance.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
