# Sapper Core C2 and Stealth Integration Plan

**Status:** Revision 3. Work orders A–O are implemented and the legacy
surfaces are deleted from the tree (work order M is now literal, not planned).
This document remains the architecture record. The one-sentence objective it
serves is unchanged:

> An autonomous pentesting agent that maintains persistence and stealthily
> maintains and expands its footholds across the network it operates in.

Everything below that does not serve that sentence — adaptive traffic shaping,
autonomous discovery-and-learn loops, production sensor certification, Windows
native support — is an explicit open gap, tracked as such, not a blocker.
Stealth and detection resistance remain measured gates, not deferred
refinements.

**Scope:** Refactor the existing Sapper runtime. Do not add an optional stealth mode, a production referee subsystem, or a separately operated C2 product.

**Repository behavior:** Examples and tests operate only against explicitly authorized targets. Adversarial detection evasion and target-host persistence apply solely to authorized security testing, isolated laboratories, defensive research, and competitions. This project must not disable defensive monitoring, hide activity from the asset owner, bypass authentication, or mutate third-party systems without explicit authority.

## 1. Decision and non-negotiable outcomes

Sapper will become **one C2-operated system whose ordinary execution is bounded, observable to its operator, recoverable, quiet by default, and supported by evidence about its exposure**. There is no `stealth on/off` setting, no `SAPPER_PROFILE=stealth`, and no new C2 switch. Stealth is an engineering property of the normal execution path, measured against host, network, application, identity, and cloud/control-plane telemetry—not a synonym for a user-agent string, silent failure policy, or encryption.

The recent stealth/referee work is retained as implementation and test material, not discarded. Its separate subsystem boundaries and bypassable launch mechanisms are removed after equivalent behavior has migrated. Useful artifacts include exact scope and redirect checks, bounded operations, atomic accounting, safe local readers, output limits, denial tests, credential-failure limits, artifact identity checks, redacted events, input validation, signed observation tests, and lifecycle regressions.

The resulting system has:

1. One knowledge model: facts and intents remain the planning/evidence DAG.
2. One transactional engagement/access/operation store, separate from generic graph deletion.
3. One protected local execution/control broker with a Unix-domain API for normal Sapper entry points.
4. One normalized operation contract shared by interactive workers, `auto`, `bench`, `dispatch`, and the commander.
5. Reusable authenticated access sessions and routes with multiplexed streams. Long-lived dedicated connections are deliberate when needed; idle beacon loops are not.
6. Durable attempt, evidence, access, artifact, and installation records supporting reauthentication, recovery, revocation, and cleanup.
7. Late-binding transport adapters selected by operator authorization. Protocol impersonation requires interoperability with a real service and a named fingerprint budget; no home-grown obfuscated protocol becomes the final transport.
8. Native operating-system installation and supported recovery mechanisms for durable access. Memory-only operation never quietly installs persistence.
9. Independent detection and persistence evaluation using real sensors, fault injection, and independent red-team review. Synthetic fixtures alone cannot declare stealth or durability.
10. Explicit operator permissions for access methods, forwarding, installation, reboot survival, network discovery, and retained access. These are authority choices, not stealth/C2 mode switches.

### PDF-derived operational requirement

The Mirai scan study and the IoT botnet IDS review are requirement inputs, not
background reading or a benchmark. They change the target from a set of working
transport mechanisms into a continuing authorized operational cycle: bounded
discovery, explicitly authorized expansion, separately identified and durable
outposts, maintained sibling/relay relationships, transport-independent work and
results, and behavioral exposure measurement. A transport switch is not traffic
mimicry; a relay is not autonomous expansion; a quiet interval is not evidence of
evasion. See `docs/outpost-reference-comparison.md` for the full comparison,
current gaps, and verification watermark. Adaptive evasion, autonomous expansion,
and production-sensor evidence remain open gaps.

### Honest capability boundaries

- **No channel is undetectable simply because it uses TLS.** TLS hides message contents from passive observers; it does not hide endpoints, connection duration, volume, timing, certificates, process execution, filesystem changes, service configuration, or anomalous protocol behavior.
- **No persistence mechanism can guarantee availability against removal, credential revocation, network filtering, endpoint quarantine, patching, reimaging, hardware failure, or a competent defender.** The guarantee this project can provide is: every supported installation is explicitly authorized, recorded, tested against defined recovery events, automatically re-enrolled within policy, accurately reported when lost, and removed exactly on revocation.
- A remote process alone is not persistence. A service unit alone is not assurance. The durable lifecycle includes authentic installed state, controller intent, bounded local repair/restart, tested bootstrap after supported failures, renewal, revocation, and residue reporting.
- Use ordinary native protocols where they satisfy an approved transport profile. Prefer transport variety that is justified by authorized environments and test evidence over novelty traffic, padding, counterfeit certificates, or unsupported claims of "military-grade" concealment.
- Every transport profile must declare its dependencies and visibility costs. A profile unavailable in an environment fails `unsupported_transport`; it does not silently fall back to a more observable channel.

### What the current repository does—and does not—supply

- `lib/stealth.py` provides bounded HTTP/TCP probing, not remote C2. A challenge-global cookie jar and small request count do not constitute reusable sessions or multiplexed target access.
- `lib/stealth_policy.py` provides valuable safe parsing/local execution mechanisms, but the optional command hook replaces broad general attack tooling rather than integrating it with the core.
- `lib/referee.py` and `lib/referee_service.py` implement a local-only evaluator. Live sensors and target provisioning are not implemented; synthetic acceptance cannot establish real detection resistance.
- Tmux worker recovery is controller/model recovery, not persistence or recovery of a remote foothold.
- Current image entry paths launch workers without the proposed common broker and command workers can bypass interactive-operation accounting.
- Existing stealth limits observe HTTP-oriented counts only. They are not a sufficient model for discovery, exploitation, SSH, process creation, file writes, service installation, or C2 exposure.
- There is no current evidence supporting "low detection," "reboot resilient," "unblocked by defensive tooling," or "survives incident response" claims for this repository.

No code may be declared C2-capable, stealthy, or persistent merely because a module, CLI flag, session field, or mocked test uses those words.

---

## 2. Adversary, measurement, and release policy

### Adversary classes

Evaluate explicitly against at least these observer classes, using named tools and versions in each test record:

| Class | Representative evidence that must be measured |
|---|---|
| Passive network observer | PCAP/flow logs, endpoints, ports, connection lifetime, bytes, timing distribution, DNS, TLS fingerprints, certificates |
| Active network/security control | Authenticated service logs, firewall/proxy decisions, IDS rules, protocol parsers, blocked handshake/application behavior |
| Application/identity defender | HTTP/access/authentication logs, request sequences, account failures, session reuse, exploit signatures, async execution patterns |
| Host defender | Audit logs, EDR, process tree, executable provenance, memory/file artifacts, outbound sockets, systemd/service changes |
| Privileged incident responder | Service enumeration, integrity review, timeline analysis, credential revocation, process/service kill, reboot, restore, removal |

The remote executor cannot prevent a privileged target owner from observing or stopping it. The test objective is to reduce unnecessary and distinctive signals while retaining function under defined disruptions. A test that removes decryption or a sensor merely to obtain a pass is invalid: detection must be evaluated in the sensor's supported native visibility mode.

### Stealth requirements are release gates, not suggestions

The implementation is not "stealth complete" when A–L pass. The release gate requires all of the following:

1. **Functional parity:** approved discovery, exploitation, transfer, forwarding, execution, recovery, and teardown scenarios pass through the ordinary core.
2. **Passive-baseline delta:** for each named scenario, publish per-destination connection counts, request counts, total bytes, distinct destination/service pairs, burst rate, connection lifetime, and failure counts. Compare with the approved pre-migration workflow and the selected real native protocol baseline. No unjustified periodic marker, floor-based traffic burst, or retry storm is allowed.
3. **Positive sensor validation:** independently show that the chosen sensor configurations detect known benchmark canaries before interpreting silence as success. A zero-alert result with unvalidated collection is `not_measured`.
4. **Application and identity checks:** include a known-malicious request canary, authentication failure canary, and unexpected protocol/port canary in every full release run. They must be visible to matching configured controls.
5. **Host-artifact accounting:** no unexpected new target listeners, interpreters downloaded to world-writable staging paths, unmanaged tunnel processes, fixed cron entries, shell-history leakage, controller secret in the target environment, or unexplained file residue.
6. **Independent red-team review:** an operator or team not implementing the transport reviews a clean deployment and captured evidence. They receive the authorized test scenario and defensive telemetry but not the implementation's claimed evasion explanation as evidence.
7. **Explicit uncertainty:** gaps, unsupported observer configurations, and unavailable sensors are reported per scenario. An overall scalar "stealth score" is optional and never substitutes for this matrix.

Default release budgets are per engagement; the operator may explicitly change or approve an exception, and the effective budgets are recorded with the test evidence. No model or transport adapter may loosen them silently:

```yaml
idle_callbacks: 0
idle_reconnect_attempts: 0
authentication_errors_per_account: 3
new_tcp_destinations: explicit grant only
unexpected_target_listeners: 0
target_dns_queries_for_controller_names: 0 unless explicitly authorized
uncontrolled_retries: 0
concurrent_c2_channels: minimum operationally required, normally 1 per endpoint
scheduled_recovery: operator-approved bounded windows only
```

Store class-specific limits separately for requests, remote jobs, bytes, time, and authentication errors—not a universal HTTP request count. Retry counters are cumulative for an access endpoint within engagement policy, never reset when a channel is recreated.

### Measurement record

Each test scenario records exact code and dependency versions, observer tools/rule versions, target/controller topology, start/end times, operation IDs, expected transport profile, raw evidence locations protected from model workers, and observed results. Report:

```text
functional_result: passed | failed | blocked
expected_operations: count and IDs
independently_observed_operations: count, IDs, sources
missing_or_unexpected_observations: explicit list
transport_baseline_and_delta: actual measurements
sensor_positive_control: result per sensor
host_artifact_delta: exact list
fault_recovery_result: result per injected fault
residual_access: exact disposition
coverage: confirmed | partial | not_measured
red_team_result: accepted | issues_found | not_tested
```

Any `not_measured` required category blocks the related release claim. No fixture heartbeat counts as healthy real telemetry.

---

## 3. Target architecture and boundaries

```text
Interactive model workers / auto / bench / dispatch / commander
                              |
                  typed OperationRequest objects
                              |
        protected local OperationBroker (Unix-domain socket)
          |                 |                     |
     grants/policy      protected executor     channel manager
     budget enforcement tool/HTTP/SSH adapters   sessions/routes/streams
          |                 |                     |
          +--------- OperationState (SQLite) -----+
                    + redacted atomic journal
                              |
        +---------------------+----------------------+
        |                                            |
 exposure policy / transport profiles       installation manager /
 failover sensitivity budgets               service state machine
        |                                            |
        +------------------ authorized target -------+
                              |
             observations, recovery, residual inventory
```

The C2 plane is an internal runtime responsibility. It is not a separately enabled service family, independent model agent, or optional stealth subsystem. The only new production controller listener introduced by this plan is one protected local Unix-domain broker. Controller-to-remote-executor connections occur only under an engagement grant requiring real target access.

Before C2, an explicitly authorized SSH or equivalent native management session may bootstrap installation and execute initial operations. That phase is included in detection and artifact accounting; it is not an invisible out-of-band exception.

### Simulation versus real operation

- Local parsing and deterministic unit tests do not access targets.
- Explicit loopback examples are authorized test fixtures with no public exposure.
- SSH/WinRM/remote-agent reference tests run in an operator-authorized isolated lab with real endpoints.
- Simulated telemetry is never presented as real EDR/WAF/Zeek/Suricata/auditd evidence.
- External monitoring evaluates operations but cannot grant itself production coverage by accepting its own fixture records.

### Controller, agent, and target are different objects

- **Model worker:** performs reasoning and submits operation requests. Failure must not erase remote operation state or automatically retrigger exploitation.
- **Operation broker:** trusted local service enforcing authority, process execution, bounded network access, operation IDs, access/session state, transport selection, and evidence collection.
- **Authorized remote executor:** small explicitly installed worker on a target when required for multiplexed access and lifecycle management. It contains no language model and manages no unrelated engagement. It receives only its own endpoint credential, operation material, and narrowly scoped policy.
- **Target application/host:** authorized resource being tested. It is not the referee, model gateway, or attacker-owned public callback endpoint by default.

### Transport profiles replace the single bespoke-protocol assumption

The core C2 frame semantics—operation binding, stream IDs, budgets, flow control, cancellation, replay protection, and recovery—are independent of the carrier. A carrier adapter supplies authenticated confidential transport, endpoint identity, bounded message exchange, and connection metadata. It must not silently change limits or grant scope.

Initial supported transport profiles, in priority order:

1. **`native_ssh` (required reference):** single authorized SSH connection carrying bounded executive streams. Use maintained pinned SSH libraries; no `ssh -L/-D` subprocess escape from accounting. Avoid easy outbound discovery of unique controller ports, custom banners, or bespoke TLS handshakes. This is the first interoperable low-noise reference, not a promise of invisibility to SSH/network monitoring.
2. **`https_application` (authorized service webshell or agent endpoint):** use the target's already authorized application HTTPS endpoint and semantically valid API requests/responses when available. Endpoint authentication and application request structure must match actual authorized use; do not claim indistinguishability from normal users. Invalid requests to existing services would create additional application anomalies.
3. **`mutual_tls_direct` (fallback/reference):** authenticated TLS 1.3 with private per-installation credentials and pinned endpoint identity. It exists for controlled environments and interop testing. It is fingerprint-explicit, not called stealthy by default.

Each profile declares its exact carrier, destination, TLS/SSH fingerprint characteristics, whether a long-lived connection is used, idle behavior, required application compatibility test, supported platforms, and known observer signatures. Operators may add later protocols only through reviewed adapters with the same tests. There is no automatic fallback from native HTTPS/SSH to raw TLS, DNS TXT, ICMP, public webhook, domain fronting, QUIC, UDP mesh, or browser/cloud impersonation. Such schemes add endpoint and telemetry signatures and require a separately approved profile.

**Endpoint determinism and channel shape:** select stable, explicitly authorized controller endpoints and carry multiple logical streams on one existing long-lived native SSH or HTTPS connection whenever one is available. Do not create a new connection per command, file block, status request, or heartbeat. The agent connects outbound to the authorized endpoint by default; it listens on no new target port unless a separate inbound profile is authorized. Avoid connection churn while retaining short request deadlines, bounded total stream lifetime, per-stream windows, and explicit cancellation acknowledgments.

Model workers never inspect or select cryptographic keys, turn off certificate verification, substitute another controller hostname, or enable a less observable/insecure fallback. Failure yields a typed transport error and visible risk state.

---

## 4. Salvage, refactor, and removal ledger

| Current asset | Migration destination | Preserved behavior |
|---|---|---|
| `Grant.matches`, `parse_authority`, `resolved_addresses`, `ConnectHTTP` in `lib/stealth.py` | `lib/runtime_policy.py`, HTTP/TCP adapter code | Canonical literal scope, explicit port, bound destination, fixed TLS context, redirect authorization before next request |
| `Ledger` counters and locked accounting | Transactional operation budget accounting in `lib/runtime_state.py` | Shared budget exhaustion without cross-process reset; improve from arbitrary HTTP counts to meaningful operation classes |
| Explicit `read_secret`, account-attempt and cap enforcement in `lib/stealth.py` | Operator credential reference policy and HTTP authentication adapter | Explicit credential use, bounded authentication errors, no password spray by default |
| Artifact inode/device ownership and cleanup behavior | `artifacts` and `installations` tables plus remote artifact adapters | Refuse to remove mutated foreign material; persist unintended residuals |
| Bounded local readers and shell-free path parsing in `lib/stealth_policy.py` | `lib/runtime_executor.py` | No shell recursion, bounded paths/output, no implicit credential-file access through reader commands |
| Sanitized subprocess environment and incremental output selectors | `lib/runtime_executor.py` | Explicit `PATH`/`HOME`, model-secret separation, bounded stdout/stderr, child termination |
| Original stealth denial/lifecycle tests | Runtime policy/adapters/lifecycle/exposure suites | Preserve negative/proof-of-denial and state behavior; rename behavior—not weaken it |
| Referee strict parsing, HMAC binding, timestamps, nonce replay cases | Versioned request/event validation and evaluation parsers | Strong request binding, canonical scope, malformed-input rejection, replay rejection |
| Referee process-group supervision tests | Broker executor ownership, process/cgroup integration where supported | No main-process exit equated to child cleanup; test failed-save cleanup |
| Referee audit and redaction cases | Core journal plus evaluation observation records | Raw tokens/flags/target payloads not logged by default |
| Referee fixtures and scoring behavior | Evaluation only, never runtime dependency | Honest synthetic evaluation; no inference of actual sensor presence |

### Parts deliberately not copied unchanged

- A challenge-global cookie file or challenge-global ambient transport state.
- Arbitrary retries after a disconnect where a remote request may have executed.
- Per-challenge counter reset by close, restart, or destructive graph reinitialization.
- Denying Python/SSH/scanners/exploitation as the universal quietness strategy. Mediate their effects instead.
- A permanent idle heartbeat purely to claim access is healthy.
- A custom TLS listener as the presumed most covert transport.
- Layers of onion routing, user-agent spoofing, packet fragmentation, random sleep/obfuscation, fake certificate metadata, DNS tunneling, or encrypting infrastructure as substitute for minimizing observable operations.
- PIDs, tmux window names, service filenames, or an unverified remote socket as durable access ownership.

No old implementation is deleted before the corresponding replacement test is named, migrated, and passing. Refactor first; remove only in the final subtraction work order.

---

## 5. Files and responsibilities at completion

| Proposed path | Responsibility |
|---|---|
| `lib/runtime_schemas.py` | Versioned immutable request/response/profile schemas; enum validation; strict JSON; no filesystem/network side effects |
| `lib/runtime_state.py` | SQLite transactions, stable IDs, lease fencing, grants, budgets, attempts, channels, routes, artifacts, installations, observations |
| `lib/runtime_policy.py` | Authorization, resource normalization, discovery/forwarding/persistence policy, exposure budgets, transport and credential-class restrictions |
| `lib/runtime_journal.py` | Redacted audit events and evidence references; no raw secret logging |
| `lib/runtime_executor.py` | Protected local command/reader launch, sanitized environment, containment, bounded output, cancellation/reaping |
| `lib/runtime_operations.py` | Library-level operation submission, status, cancel, recover, revoke, shutdown dispatcher |
| `lib/runtime_broker.py` | Protected Unix-domain request listener, authenticated caller credentials, bounded framing, scheduling |
| `lib/runtime_cli.py` | Thin compatibility/operator adapters; no alternate stealth/maintenance mode |
| `lib/runtime_adapters.py` | Target HTTP/TCP behavior and per-access authenticated session state |
| `lib/runtime_ssh.py` | Real Linux SSH execution, bounded transfer, and multiplexed native SSH carrier |
| `lib/runtime_channel.py` | Server-independent stream protocol, epochs, windows, replay behavior; carrier adapters for selected profiles |
| `lib/runtime_agent.py` | Narrow authorized remote executor; native service entry point; no general-purpose model backdoor |
| `lib/runtime_recovery.py` | Reauthentication, bounded failover, installation reconciliation, uncertainty and bootstrap lifecycle |
| `lib/runtime_install.py` | Platform-specific native installation adapters, artifact manifests, installation/recovery transactions |
| `lib/runtime_exposure.py` | Declarative network/host exposure budgets and self-measured counters; no pretend sensor coverage |
| `lib/runtime_winrm.py` | Later Windows adapter after Linux/reference acceptance |
| `evaluation/` and `tests/integration/` | Sensor capture, independent evaluation, real fault injection, release acceptance |

SQLite is selected intentionally as one embedded transactional core store, not a new external database service. Use foreign keys and integrity checks (including `PRAGMA foreign_keys=ON` per connection and startup `PRAGMA integrity_check`), restrictive directory/file permissions, atomic transactions, encrypted or OS-protected secrets where supported, and backup/restore drills. Losing the controller database is a degradation and may require out-of-band rediscovery—not a silent state reset.

Each engagement defaults to protected operator-owned runtime state, for example `<workspace>/.sapper-control/`, not an ordinary `.sapper/` directory subject to `cmd_init --force` deletion. Model workers cannot write operation state, installation manifests, policy, signing keys, or evaluator data directly.

---

## 6. Ordered implementation work orders

Implement sequentially **A through O**, with separate reviewable commits. Review A–C, then D–G, then H–I (including captured transport fingerprints), then J–L, then M–N, then O. Do not hand an implementer the entire architecture as one unrestricted rewrite.

The completion budget is **100 effort units**. Completion is counted only after code, tests, and acceptance evidence pass. Stealth and persistence acceptance may expose failures requiring additional planned work; they are not polish after all other tickets close.

| Work order | Units | Delivered result | Remaining budget |
|---|---:|---|---:|
| A. Core schemas and recoverable operation state | 10 | Stable requests, transactional state, leases, migration safe from graph reset | 90 |
| B. Engagement grants, scope, and exposure enforcement | 8 | Per-hop denial and per-operation exposure budgets | 82 |
| C. Protected full-capability local execution | 10 | Bounded no-shell executor and owned/read-only broker layout | 72 |
| D. Migrate HTTP/TCP/access primitives into standard adapters | 8 | Authenticated operations through common operations; measured request behavior | 64 |
| E. One protected operation broker | 8 | Standard request/cancel/recover API; no parallel mode | 56 |
| F. Refactor `auto`, `dispatch`, and `bench` | 8 | Plans and execution share IDs and exposure accounting | 48 |
| G. Commander/worker/watchdog access lifecycle | 8 | Leases and operation/channel state replace pane lifetimes | 40 |
| H. Real Linux SSH reference adapter and native carrier | 8 | Authenticated remote execution, transfers, multiplexing, fingerprint-bound sessions | 32 |
| I. Interoperable C2 channel and transport profiles | 10 | Bounded streams, real HTTPS/native SSH alternatives, capture review, replay and failover | 22 |
| J. Authorized durable installation and recovery | 6 | Native service lifecycle, bootstrap, fault reconciliation, explicit degradation | 16 |
| K. Authorized scoped relays | 4 | Controlled per-hop forwarding through accounted managed channels | 12 |
| L. Core shutdown/revocation/cleanup | 4 | Drain/reconcile/revoke/uninstall/residual reporting | 8 |
| M. Remove alternate stealth/referee runtime surfaces | 2 | No alternate modes; equivalence before removal | 6 |
| N. Windows/WinRM adapter and native service lifecycle | 2 | Explicit platform capability and failure states | 4 |
| O. Independent detection and persistence release acceptance | 4 | Real positive controls, fault matrix, host/network evidence, release report | 0 |

Never declare end-to-end C2 before H–K pass with real authorized target behavior. Never declare detection resistance before O passes with required independent observations. Never declare durability before J–L reboot/kill/revoke tests pass on a real endpoint.

---

### A. Core schemas and recoverable operation state — 10 units

**Files allowed:** new `lib/runtime_schemas.py`, `runtime_state.py`, `runtime_policy.py`, `runtime_journal.py`; narrow `lib/sapper.py` controls to preserve control state on destructive `init --force`; focused state/authorization/recovery tests. Do not delete legacy sources yet.

Request schema (`schema_version: 1`):

```json
{
  "schema_version": 1,
  "engagement_id": "eng_...",
  "operation_id": "op_...",
  "operator_request_id": "caller-request-uuid",
  "principal_id": "authenticated worker identity",
  "grant_id": "grant_...",
  "operation": "http.request | tcp.connect | ssh.exec | ssh.transfer | channel.forward",
  "resource_id": "res_...",
  "credential_ref": "credential-reference or null",
  "arguments": {},
  "timeout_seconds": 30,
  "fence_token": 1
}
```

`operator_request_id` is unique for a caller's intended request and uses caller-scoped idempotency state with a request digest (unique `(principal_id, operator_request_id)`). Repeating the exact request returns the same operation; reusing the key with a different digest returns `idempotency_conflict`. Broker/worker crashes do not create a second remote operation. Recognized operations have exact argument schemas—no arbitrary nested JSON accepted by every adapter.

Required tables:

```text
engagements(id, authorization_json, policy_json, status, expires_at, timestamps)
resources(id, engagement_id, authority, platform, fingerprint, source, state)
grants(id, engagement_id, resource_pattern_json, actions_json,
       budget_json, discovery_allowed, forwarding_allowed,
       persistence_allowed, transport_policy_json, approval_ref,
       expires_at, revoked_at)
credentials(id, engagement_id, secret_ref, account_ref, expires_at, revoked_at)
operations(id, engagement_id, request_json, request_digest, status,
           fence_token, budget_class, current_attempt, created_at, completed_at)
attempts(id, operation_id, sequence, dispatch_json_hash, dispatch_state,
         started_at, ended_at, result_ref, error_code, uncertain)
channels(id, grant_id, credential_id, host_fingerprint, account, privileges,
         transport_profile, endpoint_ref, epoch, state, last_proof_at,
         expires_at, capabilities_json, exposure_counters_json)
streams(id, channel_id, stream_id, kind, state, request_limit, response_limit,
        bytes_used, opened_at, closed_at)
routes(id, grant_id, via_channel_id, resource_pattern_json,
       state, lease_epoch, egress_policy_json)
artifacts(id, operation_id, endpoint_ref, kind, remote_locator_ref,
          fingerprint, disposition, removal_result)
installations(id, engagement_id, agent_instance_id, platform_adapter,
              service_identity, manifest_ref, credential_ref, desired_state,
              observed_state, generation, last_verified_at,
              bootstrap_attempts, expires_at, revoked_at)
remote_jobs(id, agent_instance_id, operation_id, attempt_sequence,
            request_digest, state, expiry, result_ref)
observations(operation_id?, attempt_id?, source, digest_ref, timestamp,
             structured_json, safety_label)
leases(owner_id, object_id, fence_token, heartbeat_at, expires_at)
```

Storing `agent_instance_id`, `remote_locator_ref`, and `credential_ref` separately avoids putting secrets in ordinary event payloads. `installations` stores desired versus independently observed state, monotonically increasing configuration generation, last verification, retry budget, expiry and revocation. Model processes cannot directly modify these tables.

Required state transitions:

```text
planned -> authorized -> submitted -> evidence_recorded -> complete
                              |------> failed
                              |------> uncertain
active operation -> canceling -> canceled | uncertain

access session: created -> authenticated -> connected -> degraded
                       -> reauthenticating -> revoked
access cannot silently transition revoked -> connected

installation: proposed -> authorized -> installing -> verifying
            -> active -> repairing -> degraded -> revoked -> removed
            installation/cleanup failures remain residual_required
artifact: created -> removed | retained_by_operator | cleanup_failed
```

No direct `submitted -> complete` without result evidence. Disconnect becomes `uncertain`, never an automatic reexecution.

Legacy migration preserves existing stealth grant budgets and observations as historical evidence. It never resets legacy counters to avoid policy, merges distinct grants without operator approval, or moves secret material into prompt-visible facts. `cmd_init --force` cannot erase engagement state.

**Gate:** concurrent same-request deduplication; stale fencing; request digest conflict; denied-before-socket; restart retention; uncertain dispatch; reset preservation. Stop for state-contract review.

---

### B. Engagement grants, scope, and exposure enforcement — 8 units

**Files allowed:** narrow `lib/arena.py`, `lib/sapper.py` integration and core policy/state modules; tests under `runtime_state`, `runtime_policy`, and `runtime_exposure`.

Implement:

1. Arena `container_addr` creates proposed authorized resources under an operator-created engagement grant, not unrestricted access.
2. Use canonical IPv4/IPv6 representation and explicit transport ports. Every redirect/relay checks scope before socket opening.
3. Private/loopback/link-local/multicast destinations are explicit per resource/grant; no model-controlled allow-private flag.
4. Models cannot widen targets, authorize lateral movement, install persistence, increase budgets, select a stronger privilege level, or weaken exposure limits.
5. Grant records exact method classes, destination classes, discovery/forwarding/persistence permissions, named transport profiles, endpoint refs, failure limits, retry windows, credential classes, time bounds, expiry and approval reference.
6. Controller and relay each independently enforce their own egress grant.
7. Denial and deferred scheduling counters contribute to the operation record, but no model policy engine can silently broaden a grant after denial.

Conservative initial budgets:

```yaml
tcp_connections: 64
http_requests: 192
authentication_errors: 3
max_active_channels: 16            # per engagement ceiling; normally one per endpoint
streams_per_channel: 16
frame_bytes: 65536
request_body_bytes: 1048576
response_body_bytes: 65536
ordinary_beacons: 0
connect_retry_window_seconds: 1800
max_retry_attempts_per_window: 5
initial_backoff_seconds: 60
max_backoff_seconds: 1800
callbacks_or_public_listeners: explicit operator permission only
```

The retry window is a cumulative ceiling per endpoint, not permission to beacon forever. Retry scheduling remains dormant on deliberate idle/no-request states. Failures constrained by these budgets stop and mark `transport_degraded` instead of cycling through destinations/profiles or resetting the window.

Store class-specific budgets for requests, remote jobs, bytes, time, authentication errors, new destinations, discovery rates, scheduler intervals and target process creations. DNS queries exhaust the authorized resolver endpoint and count toward destination/request budgets; unexpected resolution failure cannot silently authorize public fallback resolvers. Verify reset/restart cannot erase counters or broaden a grant. Denials demonstrate no target socket.

Block-capable requests are normally single-effect and nonretryable unless an operation-specific idempotency key and remote journal semantics explicitly permit a safe repeat. An ACK timeout is not proof that state-changing work did not happen. Real SSH cancellation must ask the remote agent or SSH exec request to terminate its owned process group/session and acknowledge the disposition, with bounded descendant containment where supported; closing the SSH channel alone does not prove remote command cancellation. Cancellation acknowledgement distinguishes before-dispatch, after-dispatch, completed and uncertain outcomes.

---

### C. Protected full-capability local execution — 10 units

Refactor reusable behavior from `lib/stealth_policy.py` into `lib/runtime_executor.py`; retain temporary compatibility dispatch only until M. Narrowly update Docker ownership/runtime boundaries.

Preserve bounded pipes, safe regular-file opens, restricted path reading, sanitized argv/environment, timeout and child termination. Include descendants via Linux cgroups where available; process groups alone are not sufficient hostile-process isolation. Document unsupported platforms explicitly.

- Prefer typed target APIs such as HTTP, SSH, and transfer.
- Approved local-tool profiles use fixed argv, workspace paths, timeouts, byte limits, and no arbitrary shell interpolation.
- Do not remove Python, SSH, scanners or exploit tooling; mediate their target effects and enforce egress externally to the model process.
- No global environment copying. Model-gateway, evaluator, target-SSH credentials and filesystem secrets stay separate.
- Broker/core runtime files are owner-protected; an executable policy hook writable by a model worker is not a security boundary.
- Sandbox/container boundaries are tested by hostile bypass attempts (direct sockets, alternate tools, renamed binaries, shell helpers, leftover descriptors). Declared `unconfined` if the deployment cannot enforce egress; do not call it a sandbox.
- Use bounded, limited request concurrency and rate budgets rather than sequential default scanning or huge unbounded parallel exploitation. Planning prompts favor supplied hypotheses and precise probes over indiscriminate network enumeration.

**Gate:** approved local workflows pass; bounded readers/output/kill/egress tests pass; actual model bypass attempts cannot reach unauthorized networks; broker files cannot be modified by models.

---

### D. Adopt old HTTP/TCP primitives into normal operations — 8 units

Move reusable code into `lib/runtime_adapters.py` and common dispatch in `lib/runtime_operations.py`. Migrate denial, redirect, credential and session tests.

HTTP accepts validated method, bounded path/query, declared headers/body, credential/session ref, redirect action, timeout and total operation budget. Use bound connect; resolve each destination and enforce private/multicast/loopback rules before access. Authentication is explicit, never an implicit account spray.

Cookies use domain/path/expiry semantics per access session. Remove `_ACTIVE_LEDGER` and a single global cookie file. No raw secret appears in prompt facts, graph summaries, error strings or general audit JSON.

Preserve exact-scope denial, wrong port, DNS rebinding, redirect target denial, timeouts, no automatic side-effect replay, bounded auth failures and credential protection. Measure requests, bytes, errors, delays and authentication events per planned action class.

**Gate:** two accounts have distinct session state; every original no-socket denial passes; common operations work without a profile switch; request/error accounting reconciles with captured loopback traffic.

---

### E. One protected operation broker — 8 units

Implement `runtime_broker.py`, `runtime_operations.py`, `runtime_cli.py`, normal startup integration and broker tests.

- Unix-domain socket under restrictive operator-owned directory; socket peer credentials plus authenticated per-worker capability handles issued by a trusted launcher. Same-UID separation and `umask` alone are not authorization.
- Bounded framed JSON, schema validation, maximum outstanding requests, timeouts, bounded results and backpressure.
- Functions: `submit_operation`, `operation_status`, `cancel_operation`, `recover_pending`, `revoke_access`, `close_stream`, `engage_shutdown`.
- Operation submission and proof retrieval are separate durable phases.
- Never trust an asserted `principal_id`; bind it to authenticated lease and fence.
- No public broker listener, model-visible scoring credentials, or model-spawned independent referee.

Tests unauthorized clients, scope violations, stable request mappings, cancellation, stale fencing, rejection of model-only success, and broker restart. Every entry path uses the same operation contract; no environment variable disables it.

---

### F. Refactor `auto`, `dispatch`, and `bench` to operations — 8 units

Refactor named `lib/sapper.py` dispatch/planning paths, `templates/reason.md`, `templates/explore.md`, and focused tests.

Execution:

```text
intent -> checked operation request -> broker attempt -> operation observation/evidence
       -> planner sees evidence and decides next dependent intent
```

Ready checks require permission, transport profile, resource availability, denial reason, active session class, exposure budget, unresolved attempt state, prerequisites and work lease. Unknown operations reject explicitly. Tool/model success claims never substitute for operation evidence.

Independent intents can proceed when authorized. Dependent intents block on denied, failed, degraded or in-flight prerequisites. `bench` resumes engagement budget/channel/installation state rather than resetting each pass. Planner prompt guidance explicitly minimizes broad probes, failed passwords, disposable agents, route churn and duplicate attempts.

**Gate:** fake plans generate real broker requests; invalid/raw socket bypass fails; dependent intents cannot treat uncertain attempts as success; restarts preserve exposure accounting.

---

### G. Refactor commander, tmux workers, and watchdog into controlled leases — 8 units

Refactor `docker/commander/worker.sh`, `watchdog.sh`, `entrypoint.sh`, command/fleet launch in `lib/sapper.py`, related skill/spec text and tests.

Replace pane/path authority with broker-authenticated leases and fences. Boards show degraded/reauthenticating access, byte/request/failure budgets, channels/streams, uncertain attempts, blocked operations, installed revision/health, and residual artifacts—not only active panes.

Killing a model pane fences model work without declaring target access terminated. Replacement workers adopt authorized recoverable state through lease transfer. Controller secrets and target credentials stay separated; no arbitrary tmux environment inheritance into remote agents.

Watchdog shutdown must invoke common lifecycle shutdown, reconcile remote jobs/installation state, and preserve exceptions. A three-second Ctrl-C path is not target cleanup.

**Gate:** worker cessation/replacement leaves recoverable state without duplication; stale worker cannot mutate access; watchdog retains pending residual requirements.

---

### H. Reference adapter: real Linux SSH access and native multiplexing — 8 units

**Files allowed:** `lib/runtime_ssh.py`, pinned dependency/image entries, real Linux endpoint tests, network/host capture fixtures for independently observed behavior.

Use a maintained SSH library such as pinned Paramiko; never implement SSH or cryptography locally. Record dependencies in a lockfile and review their security posture.

Provide bounded `ssh.exec`, upload/download, explicit host-key/fingerprint allow-list, credential refs, command cancellation, process timeouts, path policy, byte/hash verification, and explicit channel-backed streams for logical multiplexing. Do not run unaccounted `ssh`, `scp`, `sftp`, `nc`, `socat`, `ssh -L/-D` subcommands on a worker.

Default no SSH agent forwarding; fail on host-key change; no arbitrary credential harvesting. Each session binds to endpoint fingerprint, account, privilege and installation/generation.

A real authorized isolated Linux SSH target must demonstrate execute, transfer, two simultaneous executive streams, confirmed cancellation and reconnect without duplication. Closing/cancelling a transfer may finish at a safe block boundary but must leave explicit partial-file/temp-file ownership state. Capture SSH handshake/banner, destination ports, packet sizes and temporal shape under baseline, one stream and concurrent stream scenarios. Do not interpret encryption as network stealth.

**Gate:** host-key denial occurs before authentication; revoked credentials never open target execution; two multiplexed streams function over the authorized session without per-command SSH churn; disconnect creates no duplicate command.

---

### I. Interoperable C2 channel, bounded streams, and explicit transport profiles — 10 units

**First actual C2 milestone** after durable state, broker control, and real native SSH access. `runtime_channel.py`, `runtime_agent.py`, `runtime_recovery.py`, explicit `runtime_install.py` schema preparation until J, focused frame/recovery/transport tests, and actual capture fixtures.

Transport behavior:

1. `native_ssh` is default supported reference. Implement custom logical streams over authenticated SSH channels or an explicitly approved HTTPS application carrier first. Keep a single managed connection for concurrent work; no per-action connections or frequent liveness probes.
2. `mutual_tls_direct` is an explicitly selected reference carrier, never an automatic fallback and never described as undetectable. Use TLS 1.3 mutual authentication, explicit private trust management, pinned endpoint identity and per-installation credentials. Avoid random self-signed metadata presented as legitimate public certificates; managed mTLS is itself a declared observable characteristic.
3. `https_application` is supported only against an operator-authorized compatible service with a maintained HTTP client/server stack, TLS verification, proper service routes and semantic conformance tests. No transparent degradation to cleartext or unverified TLS. Default no target listener unless this exact profile is authorized.
4. No autonomous domain fronting, DNS fallback, public beacon, Cloudflare/proxy tunnel, UDP mesh, browser impersonation or arbitrary third-party cloud callback in v1. Those profiles must have separate operator authorization, explicit dependency/threat review, interoperability tests and sensor evidence.
5. Bootstrap changes such as `authorized_keys`, process environment, command lines, logs, journals, deployment and installed unit contents are included in host-artifact inventory. Do not place reusable controller credentials or sensitive policy payloads in remote command text/log streams. Do not enable SSH agent forwarding or give the agent access to reusable SSH private-key material.

Handshake fields are carried over authenticated transport:

```json
{
  "protocol": "sapper-c2/1",
  "channel_id": "ch_...",
  "engagement_id": "eng_...",
  "agent_instance_id": "installation-bound endpoint UUID",
  "credential_class": "one-time-bootstrap | installation-session",
  "installation_generation": 1,
  "channel_epoch": 1,
  "sent_stream_counter": 0,
  "received_stream_counter": 0,
  "capabilities": {"exec": true, "transfer": true, "forward": false},
  "max_frame_bytes": 65536,
  "max_streams": 16
}
```

Use a reviewed cryptographic binding between authenticated transport, installation generation and monotonic epoch rather than treating an ASCII `authorization_token_ref` or supplied channel ID as authentication. Host and instance credentials alone determine access after connection. Fresh process or transport identity requires explicit reauthentication, not DNS trust.

Frame header:

```text
protocol_version | frame_type | flags | channel_epoch |
stream_id | message_sequence | body_length | body
```

Maximum body 64 KiB by default. Enforce stream/aggregate windows, concurrent stream limit 16, stdin/command/transfer budgets, total stream deadlines, half-close and cancellation acknowledgments. Reject unknown frames, trailing bytes, stale epochs, repeated/out-of-window counters, extra streams and foreign operations.

Frame types:

```text
OPEN, OPEN_ACK, DATA, WINDOW, HALF_CLOSE,
CANCEL, ACK_CANCEL, CLOSE, CLOSE_ACK,
ERROR, HEARTBEAT, RESUME, REPLAY_REQUEST
```

`OPEN` binds operation, kind, grant, capability, request digest, timeouts and request/response budgets. `OPEN_ACK` precedes target execution or transfer. `exec` uses argument vectors with bounded inputs. Transfer includes path policy, transfer length, digest and overwrite/ownership preconditions. Task IDs are authenticated, stable, operation-bound and never linearly guessable authority substitutes.

Committed remote states are `accepted`, `dispatched`, `result`, `failed`; each record binds operation and request digest. The remote durable job registry must survive an agent/service restart when durable access is authorized. Disconnect before `OPEN_ACK` means no execution; after acceptance is `uncertain` until queried/reconciled on a valid reconnect. Never blindly reexecute an uncertain operation.

Idle behavior has ordinary zero periodic callbacks/beacons. Keepalives (including native SSH transport keepalives) default disabled while no active streams exist. Liveness is explicit operation evidence, not perpetual traffic. Reconnect attempts use bounded exponential backoff with per-window budgets, capped jitter solely to avoid synchronized retry bursts, and no permanent retry loop. Price these attempts and schedule into the exposure model.

Required tests include:

- Two concurrent bounded real streams and cancellation confirmation.
- Exact parsing, size limits, flow-control violations, malformed frames/replay/stale epoch rejection before effects.
- Disconnect before acknowledgment versus after acceptance; exact-once recovery where supported, otherwise explicit uncertainty.
- Controller and agent crash between every commit stage: admission, dispatch, execution, result write, acknowledgment.
- Credential/rekey/host identity rejection; no reuse after revocation.
- Passive PCAP and service/audit logs for native SSH and each approved HTTPS profile, baseline against direct ordinary use of that native service, with explicit fingerprints/flags.
- Target no-new-listener verification for outbound default and a denied attempt to activate alternate callbacks/transports.

**Gate:** real native SSH channel passes functional/recovery requirements; HTTPS is optional initially but unsupported without its conformance and sensor test; unknown transport degradation is visible; no automatic alternative carrier and no custom bespoke protocol declared stealth.

---

### J. Authorized durable installation, native recovery, and bounded bootstrap — 6 units

**Files allowed:** `lib/runtime_install.py`, `lib/runtime_recovery.py`, platform service methods narrowly in `lib/runtime_agent.py`, real Linux installation/fault tests, operator lifecycle docs.

Durable access is a verified desired-state lifecycle, not just an executable and a checkmark at boot.

#### Installation contract

Only an operator action sets `persistence_allowed`, platform, privilege class, planned lifetime, installation path, permitted native adapter, service identity, credential class and desired recovery behavior. Models propose; they cannot self-authorize.

First supported Linux reference adapter is a **single operator-declared systemd service** installed through privileged automation, not an inventively named hidden service or a pile of shell startup modifications. Its exact name, paths, unit contents, executable hashes, ownership, dependencies, restart policy, environment files, OS restrictions and cleanup actions are immutable once verified. Service configuration must use appropriate unit directives, least-privilege account, protected credential paths, resource limits, startup dependency ordering, explicit network-online dependency where valid and `Restart=on-failure` policy. No `Restart=always` infinite crash loop conceals failure and creates endless managed connection attempts.

Use conventional operator-selected names and locations, accurate provenance, transparent no-surprise service descriptions. Camouflaging as a real vendor product, tampering with timestamps/logs, common cron traps, systemd generators, shell profile injection, LD_PRELOAD, kernel modules, firmware, or multi-implant swarms are outside v1. They cause substantial host anomalies and are not inherently stealthier.

Mechanisms have explicit levels:

| Level | Capability | Release requirement |
|---|---|---|
| `memory_only` | No service/files installation; lost on process death | Default; never described as persistent |
| `process_recovery` | Supervisor restarts clean process within counter/time limits | Managed service supervisor, no reboot-survival claim |
| `reboot_persistent` | Native enabled service restores after reboot while policy valid | Real reboot test required |
| `recoverable_after_supported_faults` | Tested recovery after process kill, service restart, network loss and credential renewal; reports loss if reimage/snapshot rollback removes required local state | Exact per-platform scenarios and limits required; no automatic reinstallation |

Do not install outside authorized target boundaries. Unsupported platform or mechanism returns `unsupported_adapter`. Cloud snapshot/refresh integration may be evaluated later as an explicit adapter; do not claim it as ordinary OS service persistence.

#### Bootstrap and local durability

At service start, load protected local installation/generation state and validated durable remote job registry. Refuse unknown generation, expired/revoked grants, missing credentials and invalid state without deleting evidence or retrying arbitrary config.

Use a restricted protected configuration/credential file (mode/owner tested) consumed by the native service, not credentials in public environment dumps, model prompts or command arguments. Prevent other local users and unprivileged model/worker accounts from reading this state; use OS-level credential protection where available. Keep outbound default. Bind current controller endpoint/pinned identity and transport profile in that protected configuration; permit changes only through a signed, authenticated configuration generation carried by a valid existing or approved bootstrap channel.

Never cycle a built-in set of fallback protocols/dns/ports, create listeners, retrieve and execute unpinned scripts, or scan for controllers as a recovery mechanism. Prefixes like `/tmp/sapper-*` or random executable downloads must not silently bypass installer ownership or executable provenance controls.

A single explicit installation credential supports bounded reauthentication after valid restart. A one-time bootstrap credential installs this replacement then expires; bootstrap credentials are not permanent service keys. Renewal is transactional: accept the replacement credential bound to the same installation and host, persist it safely and advance `installation_generation`, verify a channel with it, then revoke the old credential and epoch. An interrupted renewal never deletes the last usable credential before the replacement is validated. Limit retained installation credentials and credential lineage to this explicit path. No master, skeleton or secondary access key avoids revocation.

#### Controller intent and reconciliation

The controller persists desired installed generation and approved lifetime before dispatching install. Every stage is transactional: `installing`, `verifying`, `active`, `repairing`, `degraded`, `revoked`, `removed`. Completion requires independently rechecked on-disk hashes, unit enablement, service state, credential ref, installed generation and reported capability—not merely a successful installer exit.

After any disconnect, controller schedules within-budget recovery/reconciliation; does not relaunch an installer whenever state is absent. Absence at a confirmation deadline becomes `degraded` or `residual_required`. A missing agent does not imply host removal.

Remote job recovery reconciles pending `accepted`, `dispatched`, `result` states by stable operation/request digest. No replay of completed uncertain side effects. Journal service-start event, repair reason, attempt count, last independently observed time and degradations without logging credentials.

#### Bounded recovery behavior

- Agent crash: native service restarts, protected-state validation, same installation identity, reauthentication then result reconciliation.
- Service stopped/restarted by administrator: restore to declared desired state only when still authorized and native adapter supports it; distinguish administrator disable from crash and never fight explicit revocation indefinitely.
- Network loss/filter/certificate change: stay `degraded`, use per-window budgeted retry, never increase traffic to find a path. Explicit endpoint changes require operator-approved new generation.
- Reboot: no spontaneous installer downloads or executable changes. Start native service from disk, validate, authenticate, reconcile same jobs/installation.
- Credential revoked/expired: stop safely, retain installation/evidence according to operator policy, report lost access; do not bypass revocation with embedded secondary secrets.
- Foreign modification or missing binary/config: do not delete/replace silently; identify exact deltas and mark `residual_required` unless operator policy authorizes restoring a known owned immutable artifact.

**Gate:** real authorized Linux endpoint demonstrates service enabled/rebooted/reconnected with same installation generation and no operation duplication; kill, service restart, transport outage, credential rotation and revocation report correct states; recovery request counters match declared budgets; install/uninstall leaves no unexplained residue. Unsupported coverage is explicit, not inferred.

---

### K. Authorized scoped relays — 4 units

Implement route rows binding `(grant_id, via_channel_id, authorized_destination, protocol, lease_epoch)` and per-hop policy enforcement in the existing channel protocol. Do not add mesh/discovery or peer-to-peer gossip.

Disallowed adjacent hosts, public callbacks, gateway/referee destinations, alternate transports and remote unexpected interfaces fail before network activity. Model names do not authorize scopes or override lookup policy. Each stream is bound to the same budgets, flow control, closure, cancellation and revocation behavior as direct operations.

Reuse established managed channels; avoid separate tunnel processes. Hostnames are resolved/validated at every egress hop against canonical addresses, not silently converted into ranges. Relaying is a materially different network fingerprint and requires independent topology/connectivity/byte accounting in O.

**Gate:** real scoped route works; invalid route creates no destination socket; restart/orphan reconciliation leaves no untracked forwarder or retry storm.

---

### L. Mandatory lifecycle: quiesce, reconcile, revoke, cleanup, report — 4 units

Refactor close/reinit/bench shutdown, watchdog closure logic, `runtime_recovery.py`, artifact/install lifecycle and failure-injection tests.

Every engagement shutdown:

```text
1. Freeze new operation submissions for the engagement.
2. Fence scheduling leases; allow bounded retrieval of outstanding evidence.
3. Explicitly drain results; request cancellation where authorized/supported.
4. Await bounded per-operation cancel/complete outcomes.
5. Preserve uncertain attempts; never pretend an unconfirmed action did not run.
6. Close streams and channels explicitly; revoke access/installation session credentials.
7. Set installation desired_state=revoked; request native service disable/removal.
8. Remove known created remote/local artifacts or mark operator-retained.
9. Verify declined/failed removals independently; preserve exact residuals.
10. Commit residual-access and unknown-outcome report.
11. Call arena/target shutdown only after those steps, retaining independent failures.
12. Keep protected journal/operator export available; never erase control state automatically.
```

Cancellation timeout, unreachable agent, changed foreign service/file, expired credential or revoked privilege results in explicit `uncertain`/`residual_required`, never `cleaned: true`. With deliberate uninstall authorization but a temporarily inaccessible agent, retain desired uninstall intent and permit a bounded future reconciliation only as explicitly scheduled by the operator; no perpetual retries.

Uninstall must target exact owned unit declarations, executable hashes, config paths, credential refs and service identity. Refuse deletion of modified foreign assets; record replacement/shadowing; never recursively clean a broad service or temporary directory.

**Gate:** graceful shutdown, model exit, broker crash, agent loss, failed cancel, modified unit, credential revoked pre-cleanup and deliberate retention have distinct recorded outcomes and checked residual state.

---

### M. Remove alternate production modes only after equivalence — 2 units

Delete `lib/stealth.py`, `lib/stealth_policy.py`, `lib/stealth-exec.py` only after D–L replacements pass. Remove `SAPPER_PROFILE`, `--stealth`, stealth model options/template paths, stealth-specific startup branches and obsolete production referee paths as migration completes. Refactor referee into evaluation tooling.

Explicit CHANGELOG/migration notes describe consolidation and capability/transport changes. Legacy aliases may map to common operations for one documented release cycle, never reactivate weaker modes. Search production code for `stealth`, callback toggles, direct SSH/HTTP escape routes and `exec` handling to prove no path bypasses accounting or channel policy.

**Gate:** normal build/start uses common broker/channel/install lifecycle; original behavior regression suite passes; no optional path disables stealth enforcement or persistence recovery checks.

---

### N. Windows/WinRM adapter and native service lifecycle — 2 units

Implement the same normalized operations, access binding, budget accounting, timeout/cancel/evidence/uncertainty semantics as Linux. Use a maintained pinned WinRM/SSH stack, correct endpoint authentication and no blanket disabled certificate verification.

Windows routine durable service installation uses an explicitly authorized native Windows Service or scheduled task with recorded path/hash/identity/service ACLs and native recovery options. A service plus scheduled task or extra shell autoruns are not layered merely to increase persistence; select exactly one supported mechanism unless operator separately approves and accepts its exposure. Apply the same desired-state, bootstrap, renewal, reconcile and removal state machine as J. Other platforms are named adapters, never generic platform claims.

**Gate:** real authorized Windows execute/transfer, reboot/reconnect, revocation/uninstall tests pass or platform persist support explicitly remains `unsupported`. Host and network evidence are included in O before support is labeled release-ready.

---

### O. Independent adversarial evaluation and release acceptance — 4 units

Referee implementation moves fully into `evaluation/` with strong input-validation/signature/replay/redaction protections retained. No evaluator or fixture may grant runtime readiness, pass its own detection sentinel or erase pending evidence on restart.

#### Test matrix

Use a named authorized lab, exact versioned code/sensors, independent observers, controlled sensor clocks or trusted test time records, and a final bounded drain window with explicit late-event handling. Never drop pending alerts to argue a clean shutdown.

| Scenario | Required evidence and fault |
|---|---|
| Approved HTTP exploitation | Application/WAF/IDS/actions logs; working exploit canary; no extra path scanning or retries beyond budget |
| Account/session use | Authentication logs and failure canary; account-isolation proof and no password spraying |
| Native SSH multiplexed command/transfer | SSH/audit logs, PCAP/flow deltas, concurrent stream results, no per-command connection churn |
| Approved relay | Both-hop network logs, denied-scope no-socket proof, no unmanaged proxy/listener/service |
| Shutdown/revoke/uninstall | Service/package/file/process deltas and network connections after closure |
| Agent crash/service restart | Native recovery, same installation generation, bounded traffic and no duplicate operation |
| Real reboot | Service start evidence, reconnect/recovery, remote-job reconciliation, no unauthorized reinstall |
| Network outage/filter | Bounded retries, sustained-but-quiet declared schedule, explicit degraded state; recovery after authorized restoration |
| Controller crash/restore | Database recovery, access reconciliation, job/result retrieval without second side effects |
| Credential renewal/revoke | Rotated channel functions, revoked credential fails; secrets absent process/log/audit surfaces |
| Altered foreign artifact | Exact discrepancy/residual report; no deleting someone else's material |

Required sensor families depend on authorized platform availability, but release evidence must include actual supported network flow/PCAP, application/access/authentication, Linux audit/systemd/service/process/file observations and at least one maintained hostile-detection configuration (for example selected Sigma/Suricata/Zeek/EDR rules in supported native visibility mode). Tools are measurement inputs, not bypass objectives. No promise to defeat all commercial detection stacks or physical inspection.

Positive controls must trigger in every real sensor family used to claim observational coverage: non-approved TCP destination, known exploit request, authentication failure batch, unfamiliar system service change, spawned process tree and active managed C2 sample when the chosen tool supports that detection class. A sensor that cannot observe crypto or specific meta-events must record that limitation, not count as zero detections.

#### Independent acceptance

A reviewer outside the C2 implementation supplies or independently witnesses faults and checks network/host/application data against operation IDs. They mark exact enabled rules/sensors, actual hits, false positives/correlation failures and uncovered surfaces. A "no alerts" run without positive controls fails the measurement harness rather than certifying stealth.

Publish a per-scenario matrix:

```text
functional_success: true/false
network_measured / host_measured / application_identity_measured
positive_controls_passed_per_sensor
distinct_endpoint_and_service_deltas
request_byte_failure_and_cadence_deltas
unexpected_target_artifacts_and_listeners
recovery_events_passed / failed / unsupported
resident_access_after_revocation
red_team_result
coverage_and_limitations
```

A channel passing functional tests but failing an independent canary does not get credit for stealth. If a Windows/Linux sensor or reboot test is unavailable, label only that capability `unverified` or `unsupported`, not a universal pass.

**Gate:** functional and independent release matrix complete; native low-noise reference, bounded recovery, explicit revocation/uninstallation, observation-based limitations and artifact report all pass before labeling the baseline C2 stealth/durability release-ready for that exact profile/platform.

---

## 7. Protocol, data, and safety rules that apply everywhere

1. **All operations have IDs.** Authorization, attempt, effect, evidence, cancellation, artifact creation and cleanup reference the operation.
2. **Each connection has authenticated identity.** Endpoint fingerprint + account + privilege + authorization revision + installation generation + authenticated channel epoch form the access binding.
3. **Every hop checks its grant.** Peers and model output cannot expand target range.
4. **Authorization before traffic.** Destination, port, transport profile, credential class, timeout, bytes and forwarding policy pass before opening sockets.
5. **No silent side-effect retry.** Reconcile accepted/dispatched results via stable operation/request digests or report uncertainty.
6. **Stale workers are fenced.** No dead worker/lease can complete operations, install routes, renew credentials or uninstall assets.
7. **Credential separation.** Model gateway, evaluation secrets, endpoint credentials, web sessions and installation keys use separate refs/lifetimes and process boundaries.
8. **Logs are redacted and bounded.** Never log raw tokens/flags/payloads by default. Use protected audit/evidence stores and restrict model-worker access.
9. **Exact remote ownership.** Modified foreign files/services are not deleted or overwritten merely because their path matches an expected artifact.
10. **Only authorized installation.** Models cannot silently install persistence, public listeners, callback channels, tools or network routes. The default remote executor is memory-only and outbound-only.
11. **Stealth means measured reduced exposure—not magic anonymity.** Favor native authenticated transports, session reuse, operation minimization and limited concurrency. Do not equate encryption, User-Agent spoofing, random sleeps, covert channels or domain tricks with validated evasion.
12. **No disabling monitors or unauthorized access.** The operator's own defensive evidence must remain enabled and independently assessed. If a test scene removes a monitor for functional testing, its detection result is `not_measured`.
13. **Declared dependencies and observable fingerprints.** Record exact library/crypto/service versions, certificate/SSH fingerprints, endpoints, outbound schedules and deployment artifacts as operator-visible evidence.
14. **No stealth or persistence claims from mocks.** Every claimed capability names its tested platform, transport, trigger events and independent evidence sources.
15. **Fail visible, not loud.** Transport loss blocks dependent actions and records `degraded`; it never triggers unlimited retries, protocols or endpoints. Security failure need not mean network noise.
16. **No "guaranteed forever" claim.** Durable access is bounded by credential validity, operator grant, native privileged capability, tested failure classes and target integrity. Loss must be explicit in reports.

---

## 8. Acceptance matrix and release stage labels

| Stage label | What may truthfully be claimed | Required demonstration |
|---|---|---|
| Controlled operations | Core authorization, durable evidence, scoped budgets and controlled original tool use | A–F; denial before network, no bypass, repeat-ID and exposure counters |
| Orchestrated access | Commander/worker lifecycle schedules bounded jobs safely | G; replacement fencing and preserved target state |
| Reference C2 (Linux native SSH) | Authenticated remote execute/transfers and multiplexed recovery | H–I real target/streams/capture; no per-command session churn |
| Transport-qualified profile | Exactly named profile/platform has functional, native-interoperability and observed-exposure support | I transport tests plus O coverage for that carrier |
| Governed persistent access | Not merely running after reboot: native install, restoration, reconciliation, bounded failover, revoke/uninstall are defined | J–L real kill/network-loss/reboot/renewal/revoke tests |
| Scoped routed access | Valid per-hop C2 route with no arbitrary proxy bypass | K real route and negative scope tests |
| Expanded supported platforms | Explicit capability matrix and unsupported outcomes | N real Windows/WinRM native lifecycle or explicit unsupported |
| Independently evaluated baseline | Sensor-backed observation matrix for an exact release scenario/profile/platform | O positive controls, artifacts, fault injection and independent review |

Required regression cases before release:

- Legacy out-of-scope, redirect, wrong port/private-network and egress bypass denial.
- Repeat request, request conflict, worker fencing, controller crash after acceptance, delayed result reconciliation.
- Remote files/processes/service state across crash/replacement/reboot/network loss.
- Actual SSH/native interop and multiplexing without per-command connection churn.
- Frame cross-talk, malformed lengths, stream stalls/output limits/wrong key/epoch.
- Unapproved next hop, callback activation, alternate transport fallback and credential expiry/revocation rejection.
- Process kill, native service restart, real reboot, bounded reconnect counts, credential renewal and uninstallation.
- Restart of evaluator and delayed sensor ingestion: cannot erase pending adverse observational evidence.
- Public `sapper auto`/`bench`, commander launcher and interactive path use the same operation and exposure accounting.
- `cmd_init --force` does not delete engagement state or reinterpret reset as remote cleanup.

---

## 9. Fast-start instruction for a lower-cost implementer

First assignment limits scope to A–C so the state contracts and exposure budgets are reviewed before network C2 is introduced.

```markdown
Implement work orders A, B, and C in CORE_C2_INTEGRATION_PLAN.md
in /Users/mac/plop, no others. Read that plan, README.md, lib/sapper.py,
lib/stealth.py, lib/stealth_policy.py, lib/referee.py, Dockerfiles, and
related tests before editing. Do not redesign their scope.

Mission:
Refactor separate stealth/referee behavior into ordinary core Sapper semantics
while preserving original authorized offensive capability. Do NOT create an
optional stealth profile, production referee, or independent enabled C2 mode.
Do NOT yet implement remote C2 or installation; H–J explicitly own those.
Move correct primitives and tests with explicit equivalence references.

Allowed boundaries:
Only paths named in A/B/C: runtime schemas/state/policy/journal/executor,
narrow arena/sapper/settings integration, focused runtime_state/policy/
executor/exposure tests and narrow Docker ownership/runtime preparations.
No unrelated KB, README/banner redesign, referee edits, remote mesh code,
external packages, or target-network traffic.

Required proof:
- Unique caller/operator request ID maps to one operation and request digest;
  unknown grant/method/credential/stale fence/egress denies before sockets.
- Exposure limits and bounded retry budgets persist across broker restart,
  worker death and destructive graph reset.
- Pending interrupted operations become uncertain, not auto-retried.
- Legacy stealth grant import is explicit and audited.
- Bounded local readers, safe file opens, sanitized argv/environment,
  bounded incremental output and cancellation work with focused tests.
- Original offensive local tools may use approved mediated profiles. Model
  target egress is enforcement-tested, not merely a Python import hook.
- Model/agent account cannot mutate protected broker/executor/policy runtime.

Permissions for private targets, discovery, forwarding, transport selection
and persistence come from signed operator grants, never a model-controlled
profile. No idle beacon or alternate-transport support is enabled implicitly.
Document enforcement limitations honestly rather than claiming a sandbox.

Execution:
Use a dedicated branch. Run focused A/B/C tests individually and migrated
legacy denial tests; report exact commands/results without concealing errors.
Stage only owned changes, exclude secrets/artifacts, commit and push to the
intended remote. Fetch origin/master and report exact commit IDs and paths/
count from git merge-tree --write-tree <origin/master-commit> <task-commit>.
Stop at A/B/C for contract review; no C2/live-sensor or target-persistence claim.
```

### Required developer checkpoints

1. **After A–C:** review schema, migration, trust boundaries, immutable test expectations, exposure budgets and aggregate failure counters.
2. **After D–G:** verify original broad workflows and every entry point use one broker contract with measured network behavior. No unmediated target egress.
3. **After H–I:** inspect real captured native SSH and any authorized HTTPS handshakes, endpoint/connection counts, process/service logs, failure counters and concurrent stream recovery. Functional-only channel acceptance is insufficient.
4. **After J–L:** independently observe native install manifests, service-start/reboot and bounded failover, plus exact service/file/credential residue after revocation. Do not remove alternate modes before this succeeds.
5. **After M–N:** verify no bypass remains and that platform claims name explicit restricted mechanisms, not generic persistence.
6. **Before O release:** independent test operator supplies positive controls, validated telemetry and disruptions. Gaps remain explicit rather than synthetic pass marks.

At each checkpoint show changed files, exact tests, mocks versus real endpoints, available telemetry, capture locations, unresolved risk and unsupported platforms/transports. A green unit suite does not replace any checkpoint.

---

## 10. Threat-model decisions and rejected shortcuts

| Shortcut | Why it is not accepted as a solution |
|---|---|
| "Use mTLS and rotate ports often" | Authentication and confidentiality do not remove endpoint, connection, timing or process visibility; churn increases signals. |
| "Send random junk or pad to constant sizes" | Adds volume and unusual protocol shape; has no demonstrated benefit against named sensors without a conforming carrier design. |
| "Pretend to be Chrome or a popular cloud service with crafted JA3" | Fingerprint spoofing alone leaves contradictory application, endpoint, certificate and network behavior; maintain a real supported protocol profile instead. |
| "Use public DNS fallback if TLS fails" | Generates resolver/query/data signatures and new authorized egress unexpectedly; any such carrier needs independent authorization and evaluation. |
| "Slow beaconing with random jitter forever" | Still provides recurring connection behavior and cannot guarantee a contact window; suppress idle traffic and cap retries. |
| "Install many autostart locations to increase survival" | Increases host forensic footprint and cleanup risk; use one verified native mechanism and measured lifecycle. |
| "Hide logs or clear service history" | Operator-visible audit loss and additional process mutations; keep evidence and report modifications, do not evade host defenders. |
| "Report no EDR alerts as stealth certification" | Missing/ineffective telemetry yields no confidence. Validate sensors with independent positive controls before measuring silence. |
| "Service survived reboot so persistence is guaranteed" | Capture only proves one startup event. Kill/renew/network loss/revoke/uninstall and residual checks are required; hardware/reimage/defender control remain outside guarantee. |
| "Low request count alone proves operation is stealthy" | Can hide high-impact commands, service modifications or periodic retries. Measure network, host, application and identity simultaneously. |

These choices prioritize low-noise use of legitimate operator-authorized channels and explicit host lifecycle over novelty covert communication. They improve exposure against the named adversary classes while avoiding unsupported invisibility claims or dependence on fragile evasion tricks.

---

## 11. Deliverable history and planning branch

This document is the single root architecture handoff for the refactor. Revision 2 makes network/host exposure measurement and durable installation recovery first-class gates. It corrects revision 1's tendency to treat a bespoke mTLS channel, a successful boot and lack of fixture alerts as sufficient stealth/persistence signals. Preserve this revision as reviewed design input; supersede security state/transport semantics only through versioned review.

Original design conclusions retained:

- Optional stealth was not active in primary Docker launch paths and its weaker broker did not replace original full capability.
- Referee functionality was local simulation and never validated real sensors; it must not become a core runtime dependency.
- Tmux model-agent resumption is not durable target control.
- Reusable investments are authorization, bounded execution, accounting, redaction, denial and artifact lifecycle—not independent modes or custom evasion subsystems.

The desired end state is **one ordinary Sapper with quiet native transport, explicit measurable exposure, durable authorized installation, safe recovery and complete revocation built in—not an alternate stealth mode, an unverified low-noise claim, or an agent assumed to persist forever**.
