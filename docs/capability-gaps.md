# Capability gaps — what is actually missing, and the plan to close each

This file exists because the same failure kept repeating: a plan document said a
requirement was done, the module existed, the tests were green, and the **live
path never called it**. Everything below is stated as observed behaviour, with
the command or file that proves it, so the next claim can be checked instead of
believed.

Last verified: 2026-12-16, commit on `feat/unify-operational-path`.

## Rule this document enforces

A requirement is **MET** only when a test fails if the live path stops calling
it. "Module exists" and "unit test passes" are not evidence.

## Closed in this round (with the proof that it is live)

| Gap | Was | Now | Proof |
|---|---|---|---|
| Budget classes | only the primary class was charged; auth errors/bytes/processes stored but never consumed | measured bytes + process creations charged after each operation; failed form auth consumes `authentication_errors` | `tests/test_bench_runtime_lifecycle.py::BudgetEnforcementTests` |
| Shutdown | `engage_shutdown` returned `frozen: true` without mutating state | writes `engagements.status='closed'` | `OperationDispatcher.engage_shutdown` + state transition |
| Worker path | worker prompt never mentioned the runtime | prompt states the operational path **only when a durable binding exists** | `WorkerPathTests` both branches |
| Autonomous expansion | `expand` enrolled hosts but never installed them | enrols, pushes the reviewed runtime, resolves the guest interpreter, runs the installer remotely | live run returned `{"installed": 1}` against the Windows endpoint |
| Relay per-hop scope | route rows existed but the executing path never consulted them | `enforce_route` is called on every relay dispatch; revoked channel invalidates its route | `tests/test_runtime_relays.py::RelayScopeEnforcementTests` |
| Credential rotation | reauthentication reused the existing credential; no transactional renewal | `RecoveryManager.renew_credential` stages, proves on a live channel, then advances the generation; an unproven replacement leaves the old credential active | `tests/test_runtime_recovery.py::CredentialRenewalTests` |
| Windows | claimed `unverified` with no endpoint | native agent, durable exec with real stdout, identity across restart, pause, exact uninstall | `evaluation/windows/summary.json` |

## Open gaps, in the order I would close them

### 1. Channel frame layer is not on the wire

`runtime_channel.Frame`, `ChannelState`, `StreamWindow` implement epochs,
per-stream windows, replay rejection and 16 concurrent streams. They are tested
(`tests/test_runtime_channel.py`) but **the live outpost exchange does not use
them**: it sends `REQUEST_WORK` / `QUERY` / `RESULT` dictionaries over a
length-prefixed frame, authenticated by HMAC. There is no per-stream sequence in
the live path, so replay protection on a live connection rests on the HMAC
binding rather than on `ChannelState`.

**Why it matters for the Mirai comparison:** Mirai's whole model is many
concurrent connections per bot with minimal per-command overhead. Ours serialises
one operation per contact. That is *quieter* but not equivalent for throughput.

**Plan:** bind `ChannelState` into `OutpostSSHClient` / `OutpostApplicationClient`
so an open channel owns a `ChannelState`, each `OPEN` gets a `StreamWindow`, and
`record_sent`/`record_received` run on every message. Test: two concurrent
streams over one connection, a replayed frame rejected, a window overrun refused,
all through the live client — not through `ChannelState` directly.

### 2. ~~Credential rotation is not transactional~~ — CLOSED

`RecoveryManager.renew_credential` now stages the replacement, proves it via a
callback on a live channel, and only then writes the advanced generation. An
unproven replacement raises and leaves the previous credential active
(`tests/test_runtime_recovery.py::CredentialRenewalTests`). Remaining detail: the
old credential's *revocation* on the remote side is still an explicit operator
step, not part of the transaction.

### 3. Relay exposure accounting is per-route, not enforced as a live budget

Route rows carry `egress_policy_json` exposure counters and
`account_route_exposure` exists, but the executing relay path does not charge
them. Scope is now enforced (above); **accounting** is not.

**Plan:** charge `tcp_connections` / `request_bytes` / `response_bytes` on the
route at each relayed hop, and refuse the hop when the route's own budget is
exhausted. Test: a relay chain that exceeds one route's byte budget stops there.

### 4. Adaptive evasion

There is no mechanism that measures a legitimate baseline and adapts cadence,
timing, padding or protocol shape. Only fixed exponential backoff plus a
deterministic operator-supplied jitter exists (`runtime_exposure`).

This is the one gap where Mirai establishes the bar rather than the plan: Mirai
is deliberately *uniform and fast*, which is easy to model and easy to detect.
We are deliberately *sparse and bursty*, which is harder to model. Neither is
"adaptive". Closing this means recording observed baseline timing for the
authorized service and pacing to it within the existing budgets.

**Plan:** an exposure measurement that records inter-operation intervals per
endpoint and a scheduler that widens or tightens the interval inside the
operator's budget window. Test: given a synthetic baseline, the scheduler never
emits more than the baseline rate and never starves an operator-forced contact.

### 5. Production sensor evidence

Every claim about exposure rests on disposable-VM and host/loopback observation.
No real EDR/WAF/Zeek/Suricata/auditd run has validated any claim.

**Plan:** supply one authorized host with one of those sensors, run the existing
lab scenario, and record positive controls (a known-bad request must alert).
Until then the honest label stays `not_measured`, not `stealthy`.

### 6. Windows service persistence is unclaimed

The Windows endpoint proves a native process, not a Windows Service or scheduled
task surviving a reboot. This is a real gap, not an oversight: the systemd
installer has no Windows counterpart yet.

**Plan:** one explicitly declared Windows Service (or scheduled task) install
path in `runtime_install`, with the same manifest, desired-state, reconcile and
exact-uninstall semantics, plus a real reboot test.

### 7. Broker peer authentication

`runtime_broker` accepts bounded JSON from any process that can open the
owner-only socket. The plan asks for peer credentials (`SO_PEERCRED` /
`getpeereid`) plus per-worker capability handles. Socket permissions are
currently the whole boundary.

**Plan:** verify the caller's uid on accept and bind each worker's lease to it.

## What is genuinely at Mirai's level already

- Durable work/result protocol with acceptance before side effects and refill
  after reconnect — Mirai has no per-operation identity at all.
- Three explicit carriers with ordered, authorized failover.
- Bounded discovery from the outpost's own vantage point.
- Relay identity preservation across hops.
- Explicit revocation and exact uninstall with residual reporting.

## What Mirai has that we still do not

- Massive concurrent stream throughput per endpoint (gap 1).
- Adaptive pacing against a measured baseline (gap 4).

## How to check any claim in this repo

```bash
# tests
.venv/bin/python -m pytest tests -q --ignore=tests/integration

# acceptance matrix (fails if a legacy module or profile switch returns)
.venv/bin/python evaluation/release_acceptance.py

# real endpoints
.venv/bin/python tests/integration/linux_vm_lab.py  --vm <vm> --host-address <host> ...
.venv/bin/python tests/integration/two_hop_lab.py    --hop1 <vm> --hop2 <vm> ...
.venv/bin/python tests/integration/windows_lab.py    --host <windows> --user <u> ...
```
