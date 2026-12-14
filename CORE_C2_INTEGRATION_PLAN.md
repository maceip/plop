# Sapper Core C2 and Stealth Integration Plan

**Status:** Approved architecture direction; implementation requires per-work-order review.

**Scope:** Refactor the existing Sapper runtime. Do not add an optional stealth mode, a production referee subsystem, or a separately operated C2 product.

**Repository behavior:** Unless explicitly stated otherwise, examples and tests operate only against explicitly authorized targets.

## 1. Decision and non-negotiable outcomes

Sapper will become **one C2-operated system whose ordinary execution is bounded, observable, recoverable, and quiet by design**. There is no `stealth on/off` setting, no `SAPPER_PROFILE=stealth`, and no new C2 switch. The ordinary core provides these properties on every normal path.

The recent stealth/referee work is **retained as implementation and test material**, not discarded. Its separate subsystem boundaries and bypassable launch mechanisms are removed after equivalent behavior has migrated. The useful artifacts include exact scope and redirect checks, bounded operations, atomic accounting, safe local readers, output limits, denial tests, credential-failure limits, artifact identity checks, redacted events, input validation, signed observation tests, and lifecycle regressions.

The resulting system has:

1. One knowledge model: facts and intents remain the planning/evidence DAG.
2. One transactional engagement/access/operation store, separate from generic graph deletion.
3. One protected local execution/control broker with a Unix-domain API for normal Sapper entry points.
4. One normalized operation contract shared by interactive workers, `auto`, `bench`, `dispatch`, and the commander.
5. Reusable authenticated access sessions and routes, with multiplexed streams on managed C2 channels.
6. Durable attempt, evidence, access, and artifact records supporting reauthentication, recovery, revocation, and cleanup.
7. Evaluation fixtures and sensor adapters only in test/evaluation tooling, never as a trusted readiness signal or runtime dependency.
8. Explicit operator permissions for access methods, forwarding, installation, reboot survival, network discovery, and retained access. These are **authority choices**, not stealth/C2 mode switches.

### What the current repository does—and does not—supply

- `lib/stealth.py` provides bounded HTTP/TCP probing, not remote C2. A challenge-global cookie jar and small request count do not constitute reusable sessions or multiplexed target access.
- `lib/stealth_policy.py` provides valuable safe parsing/local execution mechanisms, but the optional command hook replaces broad general attack tooling rather than integrating it with the core.
- `lib/referee.py` and `lib/referee_service.py` implement a local-only evaluator. The project correctly says live sensors and target provisioning are not implemented (`referee/README.md:3-8`).
- Tmux worker recovery is **controller/model recovery**, not persistence or recovery of a remote foothold (`docker/commander/watchdog.sh:289-345`).
- The original image entries launch ordinary workers without stealth (`docker/entrypoint.sh:67-74`) and commander workers use bypassed interactive execution (`docker/commander/worker.sh:394-410`).
- Current stealth defaults are intentionally restrictive but not appropriate as final universal C2 budgets (`lib/stealth.py:36-53`). Retain the no-retry/error-discipline principles and replace per-challenge starvation constraints with well-defined operation budgets.

No code may be declared C2-capable merely because a module, CLI flag, session field, or mocked test uses that name.

---

## 2. Target architecture and boundaries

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
            observations, recovery, operator lifecycle reports
```

The **C2 plane is an internal runtime responsibility**. It is not a separately enabled service family, independent model agent, or stealth subsystem. The only new production listener introduced by this plan is one protected local Unix-domain broker bound to operator-managed runtime state. Controller-to-authorized-remote-executor connections are established only when an engagement grant requires real target access.

### Simulation versus real operation

- Local file parsing and deterministic unit tests do not access targets.
- Explicit loopback examples are authorized test fixtures with no public exposure.
- SSH/WinRM/remote-agent reference tests run in an operator-authorized isolated lab with a real target and real protocol endpoint.
- Simulated telemetry data is never presented as real EDR/WAF/Zeek/Suricata/auditd evidence.
- External monitoring in the test lab can evaluate operations, but it cannot grant itself production coverage by accepting its own fixture records.

### Controller, agent, and target are different objects

- **Model worker:** performs reasoning and submits operation requests. Its failure must not erase remote operation state or automatically retrigger exploitation.
- **Operation broker:** the trusted local service enforcing authority, process execution, bounded network access, operation IDs, access/session state, and evidence collection.
- **Authorized remote executor:** a small explicitly installed/authorized worker on a target when required for multiplexed access and remote lifecycle management. It does not contain a language model or manage unrelated engagements.
- **Target application/host:** the authorized resource being tested. It is not the referee, model gateway, or attacker-owned public callback endpoint by default.

---

## 3. Salvage, refactor, and removal ledger

| Current asset | Migration destination | Preserved behavior |
|---|---|---|
| `Grant.matches`, `parse_authority`, `resolved_addresses`, `ConnectHTTP` in `lib/stealth.py` | `lib/runtime_policy.py`, HTTP/TCP adapter code | Canonical literal scope, explicit port, bound destination, fixed TLS context, redirect authorization before next request |
| `Ledger` counters and locked accounting | Transactional operation budget accounting in `lib/runtime_state.py` | Shared budget exhaustion without cross-process reset; improve from global arbitrary counts to meaningful operation classes |
| Explicit `read_secret`, account-attempt and cap enforcement in `lib/stealth.py` | Operator credential reference policy and HTTP authentication adapter | Explicit credential use, bounded authentication errors, no password spray by default |
| Artifact inode/device ownership and cleanup behavior | `artifacts` table plus remote artifact adapters | Refuse to remove mutated foreign material; persist unintended residuals |
| Bounded local readers and shell-free path parsing in `lib/stealth_policy.py` | `lib/runtime_executor.py` | No shell recursion, bounded paths/output, no implicit credential-file access through reader commands |
| Sanitized subprocess environment and incremental output selectors | `lib/runtime_executor.py` | Explicit `PATH`/`HOME`, model-secret separation, bounded stdout/stderr, child termination |
| Original `tests/test_stealth*.py` cases | Migrate progressively to runtime policy/adapter/lifecycle suites | Keep actual negative/proof-of-denial and state persistence value; rename behavior—not weaken it |
| `decode_json`, strict `_target`, target-bound `SensorEvent`, input aliases in referee | Versioned request/event validation and evaluation parsers | Predictable malformed-input rejection, canonical scope records, defensive sensor parsing in test tooling |
| Referee HMAC request validation, timestamps, nonce replay cases | Control/reference protocol test patterns | Strong request binding and replay rejection, with protocol-specific actual peer authentication when C2 transport is built |
| Referee process-group supervision tests | Broker executor ownership, process/cgroup integration where supported | No main-process exit equated to child cleanup; test failed-save cleanup |
| Referee audit and redaction cases | Core journal plus evaluation observation records | Raw tokens/flags/target payloads not logged as default error messages |
| Referee fixtures and scoring behavior | `evaluation/` or `tests/integration/`, never runtime dependency | Honest synthetic evaluation; no inference of actual sensor presence |

### Parts deliberately **not** copied unchanged

- A single cookie file for the entire challenge (`stealth-session-cookie`).
- `_ACTIVE_LEDGER`, implicit ambient transport state, and a fixed HTTP-only operational vocabulary.
- `SAPPER_PROFILE`, `--stealth`, protected stealth-templates path logic, and preflight as an alternate model mode.
- “Referee coverage” as an operational success/security claim.
- PIDs and tmux window names as remote/access ownership.
- Arbitrary retry after a disconnect where the remote request may already have executed.
- Per-challenge stealth counter reset by close, restart, or destructive graph reinitialization.
- Universal scanner/SSH/Python denial as the way to achieve quieter operations. The original capable workflow must be mediated, not removed.

No old implementation is deleted until its replacement test is named, migrated, and passing. Refactor first; remove only in the final subtraction work order.

---

## 4. Files and responsibilities at completion

| Proposed path | Responsibility |
|---|---|
| `lib/runtime_schemas.py` | Versioned immutable input/output schemas; enum validation; strict JSON input; no filesystem/network side effects |
| `lib/runtime_state.py` | SQLite transactions, stable IDs, lease fencing, grants, budgets, attempts, channels, routes, artifacts, and observations |
| `lib/runtime_policy.py` | Per-request authorization, resource normalization, discovery/forwarding/persistence policy, budgets, credential-class restrictions |
| `lib/runtime_journal.py` | Redacted audit events and evidence references, not raw secret logging |
| `lib/runtime_executor.py` | Protected local command/reader launch, sanitized environment, process containment, bounded output, cancel/reap |
| `lib/runtime_operations.py` | Library-level operation submission, status, cancel, recover, revoke, and shutdown dispatcher |
| `lib/runtime_broker.py` | Protected Unix-domain request listener, caller credentials, bounded request/result framing, operation scheduling |
| `lib/runtime_cli.py` | Thin compatibility and operator-facing CLI adapters; no separate stealth/maintenance mode |
| `lib/runtime_adapters.py` | Target HTTP/TCP request behavior migrated from stealth broker; separated access-session state |
| `lib/runtime_ssh.py` | Real Linux SSH access adapter and execute/transfer primitives |
| `lib/runtime_channel.py` | Authenticated multiplexed control channel stream protocol, epochs, windows, and replay behavior |
| `lib/runtime_agent.py` | Explicit authorized remote executor for reference C2 lab, not a model or general-purpose backdoor |
| `lib/runtime_recovery.py` | Reauthentication and reconciled recovery; explicit uncertainty; idempotent remote requests |
| `lib/runtime_winrm.py` | Later Windows adapter, only after Linux/reference acceptance |
| `evaluation/` and `tests/integration/` | Former referee’s sensors/score simulation, authorized real lab validation, and acceptance tests |

SQLite is selected intentionally as one embedded transactional core store, not a new external database service. Secrets are stored by references or an explicitly protected credential file/backend; facts and journal records render only credential references.

Each engagement defaults to protected operator-owned runtime state, for example `<workspace>/.sapper-control/`, not an ordinary `.sapper/` directory subject to `cmd_init --force` recursive deletion.

---

## 5. Ordered implementation work orders

Implement sequentially **A through O**, with separate reviewable commits. Do not hand a weaker agent the entire C2 architecture as a single unrestricted rewrite. Work on A–C, stop, review; then D–G, stop, review; then H–K, stop, review; then L–O.

The completion budget is **100 effort units**. It tracks required work and evidence, not hours and not a schedule. Completion is counted only after code, tests, and acceptance evidence pass.

### Overview and burn-down

| Work order | Units | Delivered result | Remaining budget |
|---|---:|---|---:|
| A. Core schemas and recoverable operation state | 10 | Stable requests, transactional state, leases, migration safe from graph reset | 90 |
| B. Engagement grants and scope enforcement | 8 | Old stealth grant behavior becomes engagement policy; per-hop denial | 82 |
| C. Protected full-capability local execution | 10 | Bounded no-shell executor, safe local tools, deployment ownership corrected | 72 |
| D. Migrate HTTP/TCP/access primitives into standard adapters | 8 | General authenticated HTTP/TCP tools through common operations | 64 |
| E. One protected operation broker | 8 | Standard request/cancel/recover API, no parallel operating mode | 56 |
| F. Refactor `auto`, `dispatch`, and `bench` | 8 | Plans and actual execution share operation IDs and lifecycle evidence | 48 |
| G. Commander/worker/watchdog access lifecycle | 8 | Allocation uses worker leases and operation/channel state rather than pane lifetimes | 40 |
| H. Real Linux SSH reference adapter | 8 | Authenticated remote execution, transfers, fingerprint-bound sessions | 32 |
| I. Real multiplexed C2 reference channel | 10 | Concurrent bounded streams, crash-safe dispatch, replay/reconnect behavior | 22 |
| J. Authorized durable access lifecycle | 6 | Explicitly authorized reference service persistence and revocation | 16 |
| K. Authorized scoped relays | 4 | Controlled per-hop routes and forwarding; no arbitrary `nc`/`socat`/SSH bypass | 12 |
| L. Core shutdown/revocation/cleanup | 4 | Quiesce/drain/reconcile/revoke/residual report on every closure | 8 |
| M. Remove alternate stealth/referee runtime surfaces | 2 | No alternate modes; legacy compatibility only where explicitly marked | 6 |
| N. Windows/WinRM adapter | 2 | Explicitly supported target capabilities and failures for unsupported systems | 4 |
| O. Move referee into adversarial evaluation and complete real lab acceptance | 4 | Actual sensor evidence and release-level recovery/teardown tests | 0 |

An agent may stop at each named completed work order. Never declare end-to-end C2 before I–K pass with actual authorized target/lab behavior. Completion of O is required before calling stealth/effectiveness externally evidenced.

---

### A. Core schemas and recoverable operation state — 10 units

**Files allowed:**

- New `lib/runtime_schemas.py`, `lib/runtime_state.py`, `lib/runtime_policy.py`, `lib/runtime_journal.py`.
- Narrow `lib/sapper.py` controls required to preserve control state on destructive `init --force`.
- New `tests/runtime_state/test_schemas.py`, `test_authorization.py`, `test_recovery.py`.
- Appropriate focused migration tests. Do not delete legacy sources yet.

**Request schema (`schema_version: 1`):**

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

`operator_request_id` is unique for the caller's intended request. Repeating it returns the same operation ID; the broker/worker crashes do not make a second remote operation. Timeout and payload bounds are validated before sending. Recognized operations have exact argument schemas—no arbitrary nested JSON objects accepted by every adapter.

**Required SQLite tables:**

```text
engagements(id, authorization_json, policy_json, status, expires_at, timestamps)
resources(id, engagement_id, authority, platform, fingerprint, source, state)
grants(id, engagement_id, resource_pattern_json, actions_json,
       budget_json, discovery_allowed, forwarding_allowed,
       persistence_allowed, approval_ref, expires_at, revoked_at)
credentials(id, engagement_id, secret_ref, account_ref, expires_at, revoked_at)
operations(id, engagement_id, request_json, status, fence_token,
           budget_class, current_attempt, created_at, completed_at)
attempts(id, operation_id, sequence, dispatch_json_hash, dispatch_state,
         started_at, ended_at, result_ref, error_code, uncertain)
channels(id, grant_id, credential_id, host_fingerprint, account, privileges,
         epoch, state, last_proof_at, expires_at, capabilities_json)
streams(id, channel_id, stream_id, kind, state, request_limit, response_limit,
        bytes_used, opened_at, closed_at)
routes(id, grant_id, via_channel_id, resource_pattern_json,
       state, lease_epoch, egress_policy_json)
artifacts(id, operation_id, endpoint_ref, kind, remote_locator_ref,
          fingerprint, disposition, removal_result)
observations(operation_id?, attempt_id?, source, digest_ref, timestamp,
             structured_json, safety_label)
leases(owner_id, object_id, fence_token, heartbeat_at, expires_at)
```

Use foreign keys, restrictive directory/file permissions, integrity checks on startup, atomic transactions, and no same-key file-lock copy of the old graph approach. Every budget decrement is committed with attempt authorization before opening the target socket.

**Required state transitions:**

```text
planned -> authorized -> submitted -> evidence_recorded -> complete
                              |------> failed
                              |------> uncertain
active operation -> canceling -> canceled | uncertain

access session: created -> authenticated -> connected -> degraded
                         \-> reauthenticate/revoked
artifact: created -> removed | retained_by_operator | cleanup_failed
```

No direct `submitted -> complete` without required result evidence. A disconnect after dispatch becomes `uncertain`; it is never automatically retried.

**Legacy migration:**

- Do not reset `stealth-state.json`, erase its counters, or move secret material into prompt-visible facts.
- Explicitly import any existing legacy grant as one engagement backed by its exact address list and strict original budgets unless an operator supplies a separate reviewed policy.
- Preserve the original graph and relevant stealth/referee tests during migration.
- Reject merging distinct legacy grants without an operator decision.
- Preserve original observations as historical records, not executable replay requests.

**Tests:**

- Concurrent same `operator_request_id` requests return one operation ID.
- Unknown/expired/revoked grants are denied before any target call.
- Stale lease/fence token cannot complete/alter an operation.
- Broker restart retains pending attempts and session/route/artifact state.
- Disconnection produces uncertainty, not automatic reexecution.
- `cmd_init --force` cannot erase engagement runtime state.

**Gate:** all focused tests green; no protocol/network operations are required in this work order. Stop for state-contract review before more primitives depend on these names.

---

### B. Engagement grants and per-hop scope enforcement — 8 units

**Files allowed:**

- `lib/arena.py` only for engagement/resource import and API result normalization.
- Core state/policy modules from A.
- `lib/sapper.py` only `_bench_store`, `_bench_prepare_graph`, narrow authorization/entry logic needed.
- Migrate tests to `tests/runtime_state/test_authorization.py`, `tests/runtime_policy/test_targets.py`.

Implement:

1. Arena `container_addr` creates proposed authorized resources under an operator/arena-created engagement grant, not unrestricted global access.
2. Keep exact scope checks and explicit `host:port` rules from legacy stealth/referee. Use canonical IPv4/IPv6 representation and consistent transport ports.
3. Each redirect or relay checks target scope **before opening the socket**, not after a remote request.
4. Private/loopback/link-local destinations are explicitly allowed per resource/grant; no magical public `SAPPER_STEALTH_ALLOW_PRIVATE=1` model toggle.
5. Models cannot widen target range, approve lateral movement, install persistence, or increase their own budgets.
6. Grant records explicit permissions: `actions`, `discovery_allowed`, `forwarding_allowed`, `persistence_allowed`, destination-class restrictions, expiry, approval reference, and revocation.
7. Controller and relay evaluate both sides independently: a valid controller grant must not replace the relay's egress grant.

Initial conservative operator policy defaults:

```yaml
tcp_connections: 64
http_requests: 192
authentication_errors: 3
max_active_channels: 16
streams_per_channel: 16
frame_bytes: 65536
request_body_bytes: 1048576
response_body_bytes: 65536
ordinary_beacons: 0
callbacks_or_public_listeners: explicit operator permission only
```

These prevent broad scans/auth spraying by default but do not pretend HTTP request limits remain identical across SSH and arbitrary remote execution. Set explicit per-operation-class budgets (requests, remote jobs, bytes, time, authentication errors) in schema version 1 rather than making transport counters universally interchangeable.

**Gate:** exact legacy scope rejection tests pass; all denied targets demonstrate no socket reached; migration/restart cannot erase counters or broaden a grant.

---

### C. Protected full-capability local execution — 10 units

**Files allowed:**

- Refactor relevant code from `lib/stealth_policy.py` into `lib/runtime_executor.py`.
- Keep `lib/stealth-exec.py` as a temporary forwarding entry only until M.
- `lib/_settings_patch.py` for standard protected launch only during migration.
- `docker/Dockerfile`, `docker/Dockerfile.commander`, narrowly for owned/read-only broker/executor runtime and explicit capabilities.
- New `tests/runtime_executor/`.

Preserve `Output`, bounded pipes, safe regular-file opening, restricted path reading, sanitized argv/environment, timeout, and child-process termination from the old implementation. Include processes spawned below the direct child via Linux cgroups where available; process groups alone are not a complete hostile-process isolation boundary. Document unsupported platforms clearly.

Replace “stealth denies all normal offensive tools” with:

- Prefer typed target API calls such as HTTP requests, SSH execution, and transfer.
- Use approved named local-tool execution profiles for original exploit pipelines and scripted transformations. Profiles use fixed argv, workspace paths, timeouts, byte limits, and no arbitrary shell text interpolation.
- C2 policy does not remove Python, SSH, scanners, or exploit tooling. It routes their target effects through permitted adapters and enforces egress externally to the model process.
- No global environment copying into every worker/tool. Model gateway, scoring/referee, endpoint SSH credentials, and local read secrets stay separate.
- Broker/core runtime files are owner-protected; an interactive `agent` account must not own and modify its own protected scripts as in the current Docker layout (`docker/Dockerfile:93-102`).
- If a deployment cannot enforce target egress, startup visibly reports that limitation and requires explicit operator acknowledgment. Never call an unconfined hook a sandbox.

Tests require normal local-analysis command behavior, bounded file inputs, shell escaping, large output, exit-status collection, explicit environment exclusion, child timeout, and denied egress from attempted network bypass.

**Gate:** local tool behavior is bounded, hidden direct network calls fail as designed, legacy reader behavior remains, and container ownership protects the broker itself.

---

### D. Adopt old HTTP/TCP primitives into normal operations — 8 units

**Files allowed:**

- Move reusable code from `lib/stealth.py` to `lib/runtime_adapters.py`, preserving original tests as migrated `tests/runtime_http/` cases.
- Temporary compatibility dispatch under `lib/runtime_operations.py`.
- Update planner prompts narrowly after new typed calls are available.

`http.request` accepts a validated method, bounded path/query, well-defined headers/body, credential/session reference, explicit redirect action, and timeout. Use the existing bound-connect approach; resolve each destination and reject private/multicast/loopback cases without per-grant permission before network access.

Authentication is an explicit supplied-credential operation, not a broad authentication scanner. Store cookies by access session with domain/path/expiry semantics and an immutable session name/reference. Remove the single `_ACTIVE_LEDGER.cookie_jar` and single cookie file pattern rather than letting it overwrite another account's session.

Do not rewrite raw secret data into facts, graph summaries, error strings, or arbitrary audit JSON. Record request metadata and bounded redacted result references instead.

Preserve negative test cases for redirect-to-unapproved-host, wrong port, DNS rewiring, host identity, timeouts, no automatic retry, authentication failure counts, and protected credential inputs.

Legacy compatibility calls (`sapper stealth ...`) may temporarily map onto new operations, but they no longer assert a different core model. New planners request `http.request`, `tcp.connect`, `authenticate`, `ssh.exec`, `ssh.transfer`, and later routes—not a “stealth action” mini-language.

**Gate:** two named authenticated sessions remain distinct; original request/port/error-policy checks pass under the common request contract; normal Sapper can plan a real HTTP request adapter call without invoking a stealth profile.

---

### E. One protected operation broker — 8 units

**Files allowed:**

- New `lib/runtime_broker.py`, `lib/runtime_operations.py`, `lib/runtime_cli.py`.
- Docker normal startup layout (not any `--stealth` branch).
- New `tests/runtime_broker/`.

**API and security rules:**

- Unix-domain socket under a restrictive operator-owned runtime directory; validate socket peer credentials and real worker identity. Filesystem location and `umask` alone are not authorization against same-UID callers.
- Production worker→broker channel is local authenticated IPC: per-worker capability credential/handle issued by a trusted launcher, restricted engagement IDs, a short expiry and revocation. In-process broker use is permitted only for unit tests.
- Bounded framed JSON messages, schema validation, maximum outstanding requests, request timeouts, bounded results, and backpressure.
- Dispatcher functions: `submit_operation`, `operation_status`, `cancel_operation`, `recover_pending`, `revoke_access`, `close_stream`, `engage_shutdown`.
- `submit_operation` returns a durable operation ID. Remote request submission and retrieval of completion/status are separate; workers can die without losing the remote job record.
- Caller may not claim another worker identity through a literal string. Worker principal and request fence token must be checked against its authenticated lease.
- No public HTTP listener defaults, referee-visible prompts, network routes to scoring credentials, or separate model-spawned referee access.

Tests cover unauthorized socket clients, insufficiently scoped worker identity, frozen caller→returned operation ID mapping, cancellation, stale-worker fencing, model-output completion rejection without operation evidence, and broker restart retaining ownership of new jobs.

**Gate:** all entry paths have the same in-process call schema, but no external network protocol broker is exposed. No one can disable C2 with a forgotten environment flag.

---

### F. Refactor `auto`, `dispatch`, and `bench` to operations without losing broad workflows — 8 units

**Files allowed:**

- `lib/sapper.py`: `3153-3220`, `3956-4105`, `2079-2262` and limited helpers.
- `templates/reason.md`, `templates/explore.md`.
- Relevant migrated lifecycle tests under `tests/runtime_auto/` and `tests/runtime_lifecycle/`.

Add a typed operation proposal to intents while retaining dependency facts, reasoning, human-readable notes, and legacy graph import. Do not turn all facts into access requests or expose secret values during rendering.

Execution becomes:

```text
intent -> checked operation request -> broker attempt -> operation observation/evidence
       -> planner sees the evidence and decides next dependent intent
```

Ready checks incorporate permission, resource availability, denial reason, session class, budget, unresolved attempts, prerequisites, and work lease. Unknown operation kinds reject explicitly. The executor's exit code or model statement alone never creates a successful observation.

`auto` permits unrelated independent intents to continue but blocks dependent intents on denied/in-flight/failed prerequisites. `bench` creates/resumes engagements instead of repeatedly creating a fresh narrow stealth grant per pass.

Wider existing tooling is supplied through operation/adapter profiles. KB command listings remain recommendations to shape requests; they are not authorization to make arbitrary network calls directly from the model process.

**Gate:** a fake plan through `auto` produces real broker requests; model-emitted success without operation results fails rather than concluding; one unconfirmed attempt blocks its dependent intents safely.

---

### G. Refactor commander, tmux workers, and watchdog into controlled leases — 8 units

**Files allowed:**

- `docker/commander/worker.sh`, `watchdog.sh`, `entrypoint.sh`, `SKILL.md`, `SPEC.md`.
- `lib/sapper.py` command/fleet launch and board near `2402-2458`, `2512-2554`.
- `tests/runtime_commander/`.

Replace implicit pane/path authority with a broker-authenticated worker lease and fencing token. Board rows additionally include healthy/degraded/reauthenticating sessions, bytes/requests used, active channels/streams, open uncertain attempts, blocked operations, and residual remote artifacts.

Killing a model pane means releasing/fencing the model work lease—not success and not automatic target closure. Outstanding remote attempts are drained, canceled safely, or marked uncertain via broker operations. Replacement workers can adopt planned/recoverable work only through explicitly authorized lease transfer.

The controller model's gateway credentials remain separate from target credentials; no target access or referee credentials are inherited in arbitrary `tmux set-environment` values. Replace direct model launch with protected broker profiles in new deployments while preserving compatible launcher semantics only long enough to migrate.

Watchdog expiry finalization must call the core shutdown operation in L (after preliminary implementation only as an explicit stop condition until complete) and record pending exceptions rather than using Ctrl-C and three seconds as a cleanup strategy.

**Gate:** killing a fake model worker leaves connection/attempt records in recoverable state without creating duplicates; a replacement worker's stale fence cannot mutate prior state; board exposes real access recovery and residual state.

---

### H. Reference adapter: real Linux SSH access — 8 units

**Files allowed:**

- New `lib/runtime_ssh.py`, `tests/runtime_ssh/`.
- Pinned dependency lockfile and image manifest entries needed by exactly this adapter.

Choose a maintained SSH library such as **pinned Paramiko** rather than implementing SSH/crypto. Record its exact version and required transitive dependencies in a lockfile. Dependency security review remains part of the work order.

Provide `ssh.exec`, bounded upload/download, explicit host-key/fingerprint allow-list, credential references, command cancellation, process-timeouts, bounded streamed stdout/stderr, path policy, and byte/hash verification.

Default no SSH agent forwarding; no automatically trusting a changed host key; no model grabbing arbitrary private keys. Reauthentication occurs via the broker's authorized session registry; cached access keys are tied to endpoint host fingerprint, account, and privilege level.

Use a small **real authorized isolated Linux SSH target** test to demonstrate execute and transfer with non-sensitive redacted output plus wrong-host-key denial before auth. Do not substitute a mock and declare remote adapter coverage.

**Gate:** signed/no replay request→SSH operation→bounded target evidence; unauthorized or credential-revoked SSH request fails before outbound socket; disconnect doesn't blindly duplicate command.

---

### I. Authenticated multiplexed C2 reference channel — 10 units

**This is the first actual C2 milestone.** Implement it only after durable state, broker control, and real SSH access behave correctly.

**Files allowed:**

- New `lib/runtime_channel.py` and narrowly scoped `lib/runtime_agent.py`.
- `lib/runtime_recovery.py`, necessary state schema additions only.
- `tests/runtime_channel/test_streams.py`, `test_recovery.py`, `test_frames.py`.

Use TLS 1.3 mutually authenticated peers for the first reference transport, with per-installation credentials and explicit endpoint identity/hand-pinned host fingerprint. Existing authorized SSH transport can be used as a bootstrap/control transport where authorized. Do not initially add DNS fallback, domain fronting, public beacons, UDP mesh, browser traffic impersonation, or covert security-product evasion.

The remote executor is a narrowly scoped operation runner for one explicitly authorized lab endpoint. It is not a model-driven general attacker and defaults to memory-only operation state.

Handshake fields:

```json
{
  "protocol": "sapper-c2/1",
  "channel_id": "ch_...",
  "engagement_id": "eng_...",
  "agent_instance_id": "installation-bound endpoint UUID",
  "authorization_token_ref": "one-time/session credential ref",
  "channel_epoch": 1,
  "sent_stream_counter": 0,
  "received_stream_counter": 0,
  "capabilities": {
    "exec": true,
    "transfer": true,
    "forward": false,
    "remote_persistence": false
  },
  "max_frame_bytes": 65536,
  "max_streams": 16
}
```

Endpoint certificate/private key and authorized installation credentials must bind to host/instance identity. On a fresh transport or host key change, full authorization and reauthentication are required; never trust a DNS hostname alone.

Frame header is explicitly parsed (a reviewed fixed binary `struct` is fine):

```text
protocol_version | frame_type | flags | channel_epoch |
stream_id | message_sequence | body_length | body
```

Maximum body is **64 KiB** by default. Enforce per-stream/aggregate windows, concurrent stream limit **16**, maximum command/stdin/transfer budgets, half-close, and cancellation acknowledgments. Reject unknown frames, extra trailing bytes aligned to the framing parser, stale epochs, stale/repeated message counters, streams beyond 16, and foreign operations.

Frame types:

```text
OPEN, OPEN_ACK, DATA, WINDOW, HALF_CLOSE,
CANCEL, ACK_CANCEL, CLOSE, CLOSE_ACK,
ERROR, HEARTBEAT, RESUME, REPLAY_REQUEST
```

Each stream binds to `operation_id`, `stream_id`, `kind`, grant, capability, timeout, request/response budget, and an immutable request digest. OPEN_ACK precedes remote execution/transfer. `exec` uses an argument vector and bounded inputs separately accounted. `transfer.get/put` includes path policy, transfer length, digest, and overwrite/ownership precondition.

Separate committed remote states: `accepted`, `dispatched`, `result`, `failed`. Disconnect before OPEN_ACK means no execution; disconnect after accepted means UNKNOWN/uncertain until reconnect queries the endpoint's durable job registry. Never execute again solely because the initial response was not observed.

Heartbeats are mechanism-level, with ordinary **zero idle callbacks/beacons** under the initial authorized policy. Do not keep a connection transmitting forever merely to prove liveness; explicit open request/health probes and bounded idle lifetimes are required.

Tests include:

1. One real authenticated channel executes and transfers concurrently on two streams.
2. Independent cancellation has an explicit propagated/confirmed disposition.
3. Frame boundaries, flow-control violations, oversize data, malformed messages, stale streams, wrong epoch rejected before operation.
4. Disconnect before ACK leads to no execution; disconnect after accepted request recovers the same result or visibly stays `uncertain`.
5. Controller crash/restart and remote job completion cannot cause a duplicate action.
6. Wrong certificate/host fingerprint/refreshed credential rejection prevents session re-use.

**Gate:** actual isolated authorized endpoint demonstrates concurrent bounded streams and testable safe behavior during crashes. No simulated fake channel is sufficient here.

---

### J. Authorized durable access and reboot lifecycle — 6 units

**Files allowed:**

- `lib/runtime_recovery.py`, `lib/runtime_agent.py`, platform-specific service adapters if required; no large new platform framework.
- Linux authorized lab lifecycle tests.
- Update operator documents for persistent versus memory-only access.

Reauthentication always binds the channel epoch, account/privilege, host/endpoint identity, and grant. Bot-produced text cannot authorize a new method or activate public network listening.

Remote endpoint job state must be securely persisted (or explicitly declared memory-only), enabling result reconciliation without blindly repeating a remote exec. If durable remote agent operation is authorized, first reference installation is a narrow Linux service under an explicitly requested/service-managed operator action. Persist metadata: exact unit payload, path, service name/identifier, checksum, credentials/reference, authentication state, owner, installation and cleanup results.

Memory-only access, persistent-until-reboot, and survive-reboot service installation are distinct supported capabilities in results. If the platform lacks a supported authorized adapter, fail `unsupported_adapter` rather than inventing a silent registry/task/service mutation.

Credential revocation, file replacement, foreign modified artifacts, and unauthorized persistence actions must be logged and fail safely. The C2 executor always defaults to no installation/support service until the grant explicitly requests it.

**Gate:** an explicit Linux service install(if authorized) can recover following real reboot with one channel epoch and accurately reconciled operation state; unauthorized request installs nothing; revoke can later remove exactly what the installation created or report residual/foreign files.

---

### K. Authorized scoped relay streams — 4 units

**Files allowed:**

- `lib/runtime_channel.py` approved forwarding implementation.
- `lib/runtime_state.py`, `lib/runtime_policy.py` route/egress model.
- Relay tests; pivot-related prompt guidance.

A `routes` row binds `(grant_id, via_channel_id, authorized_destination, protocol, lease_epoch)`. Controller and next-hop broker/agent both check destination before connecting.

Disallowed adjacent hosts, arbitrary public callbacks, controller/referee gateway addresses, alternative routes through DNS, and remote unexpected interfaces are denied before traffic by scoped egress policies. Hostnames are resolved/validated at each egress hop and cannot silently become a new authorized network range.

Expose route stream allocation, flow control, close/cancellation, requests/bytes counters, and explicit revocation in the same C2 protocol. Normal workers call route request operations instead of independently launching `ssh -L/-D`, `nc`, `socat`, `proxychains`, or downloaded tunnel binaries.

**Gate:** real loopback/isolated authorized route works; unauthorized next hop gets no peer socket; broker/restart/orphan route reconciles without creating duplicate unmonitored forwarding services.

---

### L. Mandatory lifecycle: quiesce, reconcile, revoke, cleanup, report — 4 units

**Files allowed:**

- `lib/sapper.py` close/reinit/bench shutdown paths.
- `docker/commander/watchdog.sh` and closure logic.
- `lib/runtime_recovery.py` and artifact/result lifecycle implementation.
- Full shutdown failure-injection tests.

Every engagement shutdown algorithm:

```text
1. Freeze new operation submissions for this engagement.
2. Fence scheduling leases; allow bounded retrieval of outstanding evidence.
3. Drain bounded result notifications; request cancellation where applicable.
4. Await bounded per-operation cancel/complete results.
5. Preserve `uncertain` attempts; never pretend an unconfirmed remote action did not run.
6. Close streams and channels explicitly; revoke access and ephemeral credentials.
7. Remove created remote/local artifacts or mark explicitly operator-retained.
8. Commit residual-access and unknown-outcome report.
9. Call arena/target shutdown only after those steps, with independent close failures preserved.
10. Keep runtime journal and operator export available; do not erase control state automatically.
```

If cancellation is not acknowledged within the per-operation bound or telemetry can't confirm the target result, the result is `uncertain` and the operator must see a manual-resolution requirement. A lost model process does not mean the target application or installed service went away.

**Gate:** graceful deadline, model exit, broker crash, failed cancellation, altered remote file, and deliberate retention all have distinct outcomes, never blanket `cleaned: true`.

---

### M. Remove alternate production modes only after equivalence — 2 units

**Files allowed:**

- Delete `lib/stealth.py`, `lib/stealth_policy.py`, `lib/stealth-exec.py` **only after** D–L tests replacing their behavior pass.
- Remove `SAPPER_PROFILE`, `--stealth`, `_stealth_model_options`, `_stealth_templates_dir`, model-path stealth dispatch, and stealth-specific Docker/templates installation.
- Remove ordinary production referee entrypoints and documentation references.
- Refactor `referee/` to `evaluation/` as O progresses; keep evaluator-independent tests passing.
- `CHANGELOG.md` and migration notes explicitly describe the user-facing consolidation, not unannounced behavior loss.

Legacy command aliases may map into core operations for one explicitly documented release cycle, but they do not route into weaker behavior and do not restore environment-switchable enforcement.

**Gate:** repository search finds no production `stealth` mode switch or stealth-template dependency; normal build/start scripts not routed through referee; core feature/regression suite still succeeds, and runtime now invokes the same broker for all entry points.

---

### N. Windows/WinRM adapter only after reference approval — 2 units

**Files allowed:**

- `lib/runtime_winrm.py`, minimal pinned dependency/image updates.
- Windows authorized test environment record, unit tests and real lab integration cases.
- Update `docs/platform-capabilities.md` for support states.

Implement WinRM execution/transfer using exactly the same requests, authorized session binding, budget accounting, timeout/cancel, evidence, and uncertainty semantics as the Linux reference. Require explicit endpoint authentication choices; do not disable certificate verification just to make local tests pass.

Windows scheduled task/service remote persistence is separately authorized, tracked, and reversible. Other container/cloud/database platforms are later named adapters rather than a claim of generic arbitrary-platform coverage.

**Gate:** real authorized Windows SSH/WinRM endpoint test and revoke/cleanup pass, or capability explicitly remains `unsupported` rather than silently degrading core behavior.

---

### O. Referee becomes an external adversarial evaluator; release acceptance — 4 units

**Files allowed:**

- Referee implementation and docs move to `evaluation/`.
- `tests/test_referee.py` cases migrate under evaluation, retaining strong signature/replay/redaction/invalid-target/file-offset tests.
- `tests/integration/`, platform capability statement and release checklist.

Synthetic inputs may feed an evaluation observer but cannot grant system readiness or self-score trust. Rename `coverage_ok` in evaluation results to `synthetic_input_coverage` or an explicit assertion about the exact test performed. Do not leave contradictory runtime `coverage_ok: true` next to `production_ready: false` as a meaningful system safety claim.

Provide visible:

```text
synthetic_fixture_test: pass/fail + exact scenario
real_sensor_collected: true/false/unsupported
expected_target_operations: count and requested IDs
independently_observed_operations: count correlated by operation, target, and channel
missing_or_unexpected_observations: explicit list
actual_remote_recovery: tested result
residual_access_and_artifacts: enumerated disposition
```

Evaluation cannot validate its own source without independently produced observation/log data. Bind raw-source parse offsets to operation/target and evaluation result. Require a final drain window before final measurements; no reporting a final alert penalty at close without uncleared sensor streams or explicit reporting of missing evidence.

Retain useful referee tests for request signature binding, player/operator credential separation, canonical target denial, rejection no-secret-audit, stable unknown/negative outcomes, parser offsets, shutdown process-group cancellation, and restart preserving input coverage.

Real lab verifies at least one representative HTTP exploitation chain, Linux SSH command/transfer using reused managed access, actual multiplexed stream operation, approved forwarding, failure/reconnect and revocation lifecycle, and optional authorized persistence. Use real EDR, audit, WAF/network-flow and vendor sensor data when the test operator authorizes it. If coverage does not exist, results say unknown/unsupported, never “stealth proved.”

**Gate:** end-to-end behavior and recovery are demonstrated in a named-authorized lab, real observations are attributed, scoped denial remains negative-proof tested, and operator teardown has residual reporting. Then, and only then, label baseline C2 capability release-ready for supported platforms.

---

## 6. Protocol, data, and safety rules that apply everywhere

1. **All operations have IDs.** Each external action's authorization, attempt, target response/known absence, evidence, cancellation, artifact creation, and cleanup outcome references that operation.
2. **Each connection has identity.** Endpoint fingerprint + account + privilege + authorization revision + authenticated channel epoch form its security binding.
3. **Every hop checks its own grant.** No trusting a peer's previous scope test or inheriting the model's arbitrary next hop.
4. **Authorization before traffic.** Grant, credential, protocol, host destination, timeout, bytes, and forwarding policy are checked before opening a socket.
5. **No silent retry of uncertain side effects.** Reconcile remote accepted/dispatched results, or mark uncertainty for operator decisions.
6. **Stale worker is harmless until reauthorized.** Fencing tokens gate conclusion and channel/route mutation.
7. **Credential separation.** Model gateway tokens, arena/referee secrets, SSH/private keys, access-channel keys, and target web sessions use distinct references/lifetimes.
8. **Audit must be useful but not leak.** Raw secrets, flags, and arbitrary response payloads do not get pasted into normal state/journal responses. Events are redacted, bounded, attributable, and protected from ordinary workers.
9. **Explicit remote material ownership.** Changed foreign files are not deleted based on a filename; known artifacts have disposition including `uncertain` and `retained_by_operator` where appropriate.
10. **Only authorized remote installation.** Persistent access is created at operator request, not opportunistically by default. No beaconing/public listeners/general callbacks by default.
11. **Quietness is reliable behavior—not synthetic anonymity.** Don't invent fake curl/browser User-Agents as proof of hidden traffic. The broker may present selectable protocol-compliant, fingerprint-explicit behavior where necessary; defenders must be able to observe the test. Fewer unnecessary requests, failure loops, callbacks, and ephemeral tools plus reuse of authenticated channels are primary levers.
12. **No disabling monitors or abusing legitimate authentication.** The goal is controlled, transparent-for-the-operator C2, not unauthorized access or evasion of defensive security work.
13. **Every dependency is declared and pinned.** Referenced Docker/SSH/crypto dependencies are tested. No silently skipped necessary installer yields a claimed supported adapter.
14. **No network-stealth claims from unit tests.** Real behavior is tested only in authorized isolated labs; local fixtures exercise logic, and the result clearly names which it is.

---

## 7. Acceptance matrix and release stage labels

| Stage label | What may truthfully be claimed | Required demonstration |
|---|---|---|
| **Controlled operations** | Core authorization, durable evidence, budgets, denial, and controlled original tool use | A–F; invalid targets before egress, no direct socket bypass, repeat IDs |
| **Orchestrated access** | Commander/worker lifecycle safely schedules long bounded jobs | G; worker cessation/replacement produces lease-safe recovery, not duplicates or loss |
| **Reference C2 (Linux)** | Authenticated durable remote execution/transfer and multiplexed recovery | H–I real target, two streams, replay/uncertain tests |
| **Governed persistent access** | Authorized surviving access can be restored, revoked, and cleaned | J–L, real reboot where granted, artifact ownership tests |
| **Scoped routed access** | Valid per-hop C2 route only, with avoidance of arbitrary proxy bypasses | K real lab route, denied-scope cases |
| **Expanded supported platforms** | Explicit matrix stating supported operations per platform and failure cases | N real SSH/WinRM or explicit unsupported result |
| **Externally evaluated baseline** | Independent observations confirm actual activity, recovery, and residual disposition | O real sensors/evaluation window complete |

Required regression cases before release:

- Legacy out-of-scope, wrong redirect target, wrong port, private-network denial, namespace/no-egress cases.
- Repeated same request, worker fencing, controller crash after request acceptance, and delayed result reconciliation.
- Consequent remote files/processes/state across crash/replacement.
- Real SSH authentication and authorized remote agent cancellation/heartbeat disabled-by-default policy.
- Stream cross-talk, incorrect frame lengths, stream stalling/timeout, output limits, wrong key/epoch.
- Out-of-scope relay attempts, unauthorized callback setup attempts, and expired/revoked access.
- Reboot recovery where actually requested, access denied where not authorized.
- Delayed sensor ingestion/evaluator restart: results cannot falsely claim completed shutdown or final safety if new adverse observations arrive.
- Public-facing `sapper auto`/`bench`, commander worker launcher, and interactive path all use the same operation accounting.
- `cmd_init --force` never deletes engagement control state; a reset of an unrelated root-owned state file is not mistaken for engagement cleanup.

---

## 8. Fast-start instruction for a lower-cost implementer

Use the following directive as the first implementation assignment. It restricts scope to A–C so the foundation is reviewed before the C2 control plane is built.

```markdown
Implement approved work orders A, B, and C in CORE_C2_INTEGRATION_PLAN.md
in /Users/mac/plop, no others. Read that plan, README.md, lib/sapper.py,
lib/stealth.py, lib/stealth_policy.py, lib/referee.py, Dockerfiles, and the
related tests before editing. Do not redesign its scope.

Mission:
Refactor the current separate stealth/referee behavior into ordinary core
Sapper operation semantics while preserving original attack capabilities.
Do NOT create an optional stealth profile, an independent production referee,
or a third separately enabled C2 framework. Do NOT yet claim or implement
multiplexed remote C2; later work orders H–K explicitly own that. Do NOT throw
away old behavior or tests: move correct primitives and migrate tests with
explicit equivalence references.

Boundaries for this task:
Only create/modify paths allowed in A/B/C in the approved plan:
- lib/runtime_schemas.py, lib/runtime_state.py, lib/runtime_policy.py,
  lib/runtime_journal.py, lib/runtime_executor.py;
- narrow lib/sapper.py, lib/arena.py, lib/_settings_patch.py edits required by A/B/C;
- focused tests/runtime_state/, tests/runtime_policy/, tests/runtime_executor/;
- narrow Docker ownership/runtime preparations in C.
No unrelated KB, README redesign, banners, or changes outside those paths.
No edits to lib/referee.py/referee_service.py yet.
Do not delete old stealth/referee implementation yet.
Do not write generalized remote agent/network mesh code.
Do not install external packages or contact target networks unnecessarily.

Required proof:
- Unique operator_request_id maps permanently to one operation_id.
- Requests reject malformed schema, unknown/expired grant, wrong credential ref,
  stale fence token, disallowed method, and disallowed egress before sockets.
- Lease transition rejects a stale worker.
- Interrupted submitted operation transitions to uncertain, not automatic retry;
  a restart cannot erase existing request, budget, or access history.
- Incoming legacy stealth grant import is explicit, countable, and audit-listed.
- sapper init --force never removes engagement control state.
- All original no-network-on-denied target behavior from tests/test_stealth.py
  is migrated and still works under the core policy path.
- Move bounded local readers, safe file open, sanitized argv/environment,
  incremental bounded output, timeout and child-group cancellation behavior
  from stealth_policy.py to runtime_executor.py. Run a focused test for all five.
- Explicit original-compatible local operation pointers may invoke local
  analysis/offensive profiles; policy must not merely block all shell/Python.
  Model target access still must use mediated enforced egress; document any
  platform for which network containment is unsupported instead of claiming a
  sandbox.
- Agent user must not own/alter its protected runtime scripts in the released
  Docker model. Fix the ownership path under C; don't copy writable fixtures
  into production.

There must be no user-facing `stealth` or referee runtime `mode` selection added
by this work. Permissions for private targets/discovery/forwarding/persistence
come from the signed operator grant, not a model-controlled profile.

Execution:
- Work on a dedicated task branch; follow repository standing delivery rules.
- Run focused A/B/C tests individually, then relevant old tests as migration
  requires. Report every command and true result. Do not fabricate successful
  tests or conceal errors.
- Final commit stages only owned changes, excludes secrets/generated artifacts,
  and is reviewed before commit. Push the branch only to its intended remote.
- With completed work, fetch origin/master; report exact commit IDs and file
  paths/count from git merge-tree --write-tree <origin/master-commit> <task-commit>.
- Stop at end A/B/C for API/contract review. Do not silently proceed D onward.
- Deliver migration table, tests and limitations, commit/push status, merge
  assessment, and remaining work orders. No C2-ready or live-sensor claim.
```

### Required developer checkpoints

1. **After A–C:** review schema, migration, trust boundary, immutable test expectations, and default budgets. Stop if budget/auth/evidence state still permits silent reset.
2. **After D–G:** verify ordinary commands, original broad exploitation flows, and all lifecycle entry points use one broker contract. Approve actual Linux SSH next—not remote implant/mesh complexity.
3. **After H–I:** review a live reference-protocol packet/stream and real target demonstration. Approve before persistent service or routes are built.
4. **After K–L:** review inaccessible/disallowed next hops, restart/disconnect uncertainty, and teardown evidence. This is the last checkpoint before alternative modes are removed.
5. **Before O release:** independent test operator validates sensor ingestion and resulting observations against operational audit records. Gaps remain explicit, not a synthetic pass mark.

At each checkpoint, show files changed, tests executed, remaining test stubs/mocks versus real endpoints, and explicitly any still-unauthorized platform or deployment caveat.

---

## 9. Deliverable history and planning branch

This document is the single root architecture handoff for this refactor. Preserve it as reviewed design input; replace it with explicit versioned revisions at contract breakpoints rather than quietly changing state/security semantics.

Original design review conclusions motivating this plan:

- Optional stealth is not active in the primary Docker launch paths and its weaker reduced broker did not replace the full original capability.
- Referee functionality was newly added as a local simulation and never validated real sensor coverage; it should not be a core runtime dependency.
- Existing durable tmux model-agent resumption is not durable target control.
- The proper reusable investments are retestable authorization, bounded-execution, accounting, redaction, denial, and artifact-lifecycle building blocks—not more independently enabled subsystems.

The desired end-state is **one ordinary Sapper, with C2 control/recovery and quiet, governed operation built in as its invariants**.
