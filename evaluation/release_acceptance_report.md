# Independent release acceptance (work order O)

This report is generated from real evidence. It is not a claim of
invisibility, detection resistance, or superiority over any reference system.

## Inputs

- `evaluation/linux-vm/summary.json` — disposable Ubuntu 24.04 ARM64 VM
  (`sapper-outpost-lab`), real SSH/HTTPS/mTLS carriers.
- `evaluation/linux-vm-2hop/summary.json` — two disposable VMs, one relay.
- `evaluation/release-acceptance.json` — machine-readable matrix.
- `tests/test_runtime_relays.py` — route scope and accounting checks.
- `tests/test_runtime_channel.py`, `test_runtime_ssh.py`,
  `test_runtime_outposts.py`, `test_runtime_integration_outpost.py` — functional
  and fault coverage.
- Full suite result is recorded in the final commit/PR description.

## Required matrix

The evaluator checks, from observed events:

| Scenario | Evidence required |
|---|---|
| Native SSH multiplexed command/transfer | transfer hash verified, service restart, real reboot |
| Approved relay | two-hop result with preserved operation/installation identity |
| Shutdown/revoke/uninstall | exact install root absent, no unexplained residual |
| Agent crash/transport outage | service restart and outage recovery events |
| Real reboot | same installation/generation after reboot |
| Carrier switch | all three carriers observed and operation IDs retained |
| Dormancy | pause/wake with no idle contact loop |
| Positive controls | service state, transfer hash, reboot, two-hop identity |

## Honest limits

- No production hosts were mutated.
- Windows is **verified** for a native outpost process, durable exec with real
  stdout, identity across restart, durable pause and exact uninstall over the
  host's own OpenSSH (`evaluation/windows/summary.json`). Windows service reboot
  persistence, the WinRM transport, and sensor/EDR observation remain
  **unclaimed**.
- No commercial EDR/WAF/Zeek/Suricata coverage is claimed. Loopback/host
  observations are the declared evidence, not a synthetic sensor.
- The reference systems in the supplied PDFs are comparison points only.
