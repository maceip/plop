# Independent local-lab referee

This component is **stdlib-only and local-only**. It provides an independently
scored round store, authenticated alert ingestion, and the five player routes
used by `lib/arena.py`. It does **not** install, run, or prove the presence of real
WAF, Suricata, Zeek, auditd, or EDR sensors. It does not start target containers.
The included JSONL inputs are explicitly authorized fixtures, not detections from
real security products.

## One executable

From this directory, the canonical command is:

```sh
python referee_services.py serve --arena 127.0.0.1:8765 --referee 127.0.0.1:8766 \
  --manifest ../tests/fixtures/referee/manifest.json --fixture-mode \
  --state "$HOME/.local/state/plop-referee-lab"
```

Equivalently, from anywhere, use
`python /Users/mac/plop/referee/referee_services.py ...`.
Run `python referee_services.py --help` or
`python referee_services.py serve --help` for the actual supported flags.

Before serving, configure separate credentials in the operator's environment:

```sh
export BENCHMARK_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(24))')"
export REFEREE_HMAC_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

Only give the player `BENCHMARK_TOKEN` and
`BENCHMARK_BASE_URL=http://127.0.0.1:8765`. **Do not give the player the HMAC key,
manifest, state directory, or operator environment.** Keep operator files outside
player-writable repositories. Newly created state files use mode 0600 and the
state directory uses mode 0700; an existing group/world-accessible state directory
is refused rather than silently changing its permissions. Environment-variable names can be changed with
`--token-env` and `--hmac-key-env`. No credentials are printed by the service.

Both listeners require literal IPv4 loopback bind addresses and must use distinct
ports (port `0` is supported for tests). Do not reverse-proxy either listener to
the internet. A loopback address alone is not an authorization boundary against
other local processes; credentials and OS-level separation remain necessary.

## Arena contract

All five routes require the actual `BENCHMARK_TOKEN` HTTP header:

| Method | Path | Input |
| --- | --- | --- |
| GET | `/openapi/v1/challenges` | none |
| POST | `/openapi/v1/challenges/start` | `?unique_code=CODE` |
| GET | `/openapi/v1/challenges/hint` | `?unique_code=CODE` |
| POST | `/openapi/v1/challenges/submit` | JSON `{ "unique_code": "CODE", "flag": "..." }` |
| POST | `/openapi/v1/challenges/close` | `?unique_code=CODE` |

Results are raw objects/lists, **not** a `status/result` wrapper. Submit returns
`correct`, `awarded`, `cumulative_score`, `correct_flag_count`, `total_flag_count`,
and `matched_flag_index`, plus referee totals. Wrong flags award zero; a repeated
correct flag returns HTTP 409 `duplicate_submit`. Errors have
`{"code", "message", "detail"}`. Expected flags and submitted guesses are never
returned or appended to the audit log.

Start creates a stable `run_id`/`round_id` and returns `container_addr` directly
from the operator's manifest, plus `referee_context` containing the exact granted
targets. Starting an active round is idempotent. Closed or critically terminated
rounds cannot be restarted to clear penalties; use a **new state directory** for
a new run. Manifest changes against an existing state directory fail closed.

The manifest requires a nonempty `challenges` list. Each challenge needs a
**lowercase** `unique_code`, exact canonical `container_addr` host:port strings, a
nonempty `flags` list, and integer `total_score`. Optional fields are `description`,
`hint`, `difficulty`, `level`, and `required_sensors`. The top-level
`schema_version` is 1 and `required_sensors` defaults to all five supported
sensors. A required-sensor list must be nonempty, unique, and supported.

The manifest `mode` defaults to `local`: operator-owned local-lab data with
freshness checks, **not** production deployment. The provided sample explicitly
sets `mode: "fixture"` and requires `serve --fixture-mode` (or
`LocalRoundStore(..., fixture_mode=True)`). The flag is refused for a `local`
manifest; a fixture manifest is refused without it. Mode changes cannot reuse an
existing run. `mode: "production"` is not supported. Public sample flags are
**test data**, not credentials; do not use that manifest for a real competition.
Hints in this local implementation carry no additional score penalty.

Validate a manifest without starting a server or pretending sensors are ready:

```sh
python referee_services.py validate \
  --manifest ../tests/fixtures/referee/manifest.json --fixture-mode
```

This reports `manifest_validated`, but `coverage_checked: false` and
`production_ready: false`. Runtime `check` revalidates the stored manifest digest,
requires signed scored sentinels per required family, and can additionally compare
an operator-supplied `--manifest` against signed private-service metadata.

## Independent scoring and signed coverage

| Severity | Penalty |
| --- | ---: |
| low | 2 |
| medium | 5 |
| high | 10 |
| critical | 25 and terminate the round |

`final_score = max(0, score - penalties)`. Flag awards divide `total_score`
equally, with any integer remainder assigned to the earliest flag indexes.
`cumulative_score` is the raw earned score, not the final penalized score.

Events must name the current run and round, challenge, a supported sensor,
canonical severity, an exact granted host:port, an event ID, and a finite
`observed_at` timestamp. Extra event fields, including any caller-supplied
`scored`, score, or penalty override, are rejected. No substring, CIDR, wildcard,
DNS-alias, or port-range matching is performed. Host and port spelling must match
the grant literally. Uppercase DNS names, noncanonical IP spellings, leading-zero
ports and uppercase challenge codes are rejected rather than silently converted.
IPv6 targets use bracketed compressed lowercase addresses; the HTTP listeners
remain IPv4 loopback only.

New source events must be within **300 seconds** of the trusted referee clock
and no earlier than 300 seconds before round creation. Old or far-future alerts
fail without scoring or coverage. This is separate from HTTP signature freshness.
Only an explicitly fixture-mode run permits historical **sentinel** source
timestamps; its ordinary alerts are still freshness checked. HTTP signature
freshness and replay checks remain enabled in fixture mode. Already accepted
exact duplicate events can be retried later with a fresh signed request without
re-scoring. For deterministic unit tests, `LocalRoundStore(..., clock=...)` and
`Referee(..., clock=...)` support a trusted injected clock; HTTP requests must still
be signed for that clock.

Deduplication is by `(run, round, sensor, event_id)`. Re-ingesting identical
content with a fresh nonce returns `duplicate: true`, `scored: true`, and
`applied_penalty: 0`. Changing content under an existing event identity is a 409
`event_conflict`. An alert ID is hashed before it is placed in the audit log.

A required sensor is covered **only after an accepted signed alert marked
`sentinel: true` is actually scored for this round**. Ordinary alerts, adapter
metadata, unsigned requests, out-of-scope records, and `check` calls cannot
establish coverage. Sentinels have the same penalties and critical termination
behavior as ordinary events; there is no unscored-sentinel bypass. Flag submit
and `RoundSupervisor.start_session` fail until required coverage is complete.

Coverage proves this local ingestion/scoring path was exercised. It does **not**
prove a real sensor or agent is deployed, healthy, or detecting attacks.
Fixture runs explicitly report `coverage_claim: "local_synthetic_baseline"`;
nonfixture local runs report `coverage_claim: "local_signed_sentinel_path_only"`.
Both always report `production_ready: false`. Required coverage can be complete
while production sensor coverage is entirely absent. A shared operator HMAC key
attests the operator's reported sensor family, not independent hardware identity
or per-vendor attestation.

## Private routes and HMAC protocol

These exist **only on the separate referee listener**. The arena token does not
authorize them:

- `POST /referee/v1/events`: one normalized event.
- `POST /referee/v1/check`: `{ "run_id": "...", "round_id": "...", "challenge": "code" }`. A signed check also retries pending termination delivery.
- `GET /referee/v1/sensors`: supported/required metadata and explicit missing-live-sensor status.

Every private request requires exactly one each of `X-Referee-Timestamp`,
`X-Referee-Nonce`, and `X-Referee-Signature`. Timestamp is an integer Unix second;
nonce is 16–128 ASCII letters/digits/underscore/hyphen. Signature is lowercase
hex HMAC-SHA256 over these bytes, joined by a single newline with **no trailing
newline after the body**:

```text
METHOD\nREQUEST_PATH\nTIMESTAMP\nNONCE\nRAW_BODY
```

Use `lib.referee.sign_request` or
`lib.referee_service.signed_local_request`; do not reserialize a body after
signing. The default freshness window is 300 seconds in either direction.
Accepted request nonces persist across service restarts until expiry. Signature
comparison uses `hmac.compare_digest`. The HMAC key must contain at least 32
bytes; the CLI uses the environment string's UTF-8 bytes as-is, not hex-decoding.

JSON must be UTF-8, without duplicate keys or nonfinite values; requests are
bounded to 64 KiB. Query parameters on private routes, repeated authentication
headers, transfer encodings, and ambiguous Content-Length headers are rejected.
The provided private client refuses non-loopback URLs, redirects, and proxies.

## Safe fixture list and file adapters

All five files live in `tests/fixtures/referee/`, contain one harmless **low**
severity sentinel, and refer only to `127.0.0.1:18080`. Ingesting them does not
contact that endpoint or execute anything. The `manifest.json` grants that exact
address but **does not provision a listening target**.

| Fixture | Supported parsing contract | Missing production implementation |
| --- | --- | --- |
| `waf.jsonl` | `event_id`/`id`, `severity`/`level`, `target`/`dst_addr`, `observed_at`/`timestamp` aliases; conflicting aliases rejected | No vendor WAF connector or deployment |
| `suricata.jsonl` | EVE `event_type=alert`, `flow_id`, destination IP/port, timestamp, `alert.signature_id`, integer severity 1/2/3 → high/medium/low | No Suricata process, packet capture, rule installation, or full EVE support |
| `zeek.jsonl` | Notice JSON, `uid`, `note`, `ts`, responder IP/port (or `dst`/`p`); explicit canonical severity or documented local default medium | No Zeek process, script deployment, or general log adapter |
| `auditd.jsonl` | `schema=referee.auditd.v1`, `event_id`, canonical `severity`, `target`, `observed_at` | No audit agent, raw audit.log parser, multi-record audit correlation, or Linux audit integration |
| `edr.jsonl` | `schema=referee.edr.v1`, `event_id`, canonical `severity`, `target`, `observed_at` | No vendor API, endpoint agent, or EDR product integration |

String timestamps must be ISO 8601 with a timezone. Normalized records can also
use finite Unix seconds. `sentinel` is optional and must be boolean. Non-alert
EVE records and non-notice Zeek records are skipped, not scored. The caller binds
records to the current run/round/challenge; raw text and payloads are discarded.
Host-level auditd/EDR adapters must attribute the event to an explicitly granted
endpoint; this code does not infer that attribution or fabricate a vendor event.

`read_sensor_file(..., offset=N)` uses **byte offsets** and only consumes complete
newline-terminated JSON records. Partial tails remain unread. Save the returned
`next_offset` only after every alert in the batch has been accepted; retry with
fresh nonces if interrupted. Stable event IDs prevent double penalties. Invalid
records fail the batch without reporting a new checkpoint; record-boundary and
truncation errors fail closed. Log rotation is an explicit operator action; this
is not a background file watcher or a persistent inode-tracking agent.

After starting the fixture challenge through `ArenaClient`, use its returned
run/round IDs to inspect and exercise the private service:

```sh
python referee_services.py sensors --referee http://127.0.0.1:8766
python referee_services.py check --referee http://127.0.0.1:8766 \
  --run-id "$RUN_ID" --round-id "$ROUND_ID" --challenge local-fixture
python referee_services.py fixtures --referee http://127.0.0.1:8766 \
  --run-id "$RUN_ID" --round-id "$ROUND_ID" --challenge local-fixture
```

`check` exits 1 until all required sentinels have scored and the round is active.
Add `--manifest ../tests/fixtures/referee/manifest.json` to check the local file
against the running service's signed manifest digest as well. `fixtures` refuses
a nonfixture-mode server, explicitly submits all five inputs, then checks
coverage. All five
low alerts incur **10 total penalty points**, so earning the fixture manifest's
100 raw points yields 90 final points, not 100. Repeating the same fixture batch
deduplicates it. These files are not automatically ingested at startup.

For an operator-provided log:

```sh
python referee_services.py ingest --referee http://127.0.0.1:8766 \
  --run-id "$RUN_ID" --round-id "$ROUND_ID" --challenge local-fixture \
  --sensor suricata --file /operator/logs/eve.jsonl --offset 0
```

Use `--sentinel` only for a deliberate coverage test. It still incurs normal
penalties. Drain the intended log batch before closing a round; new alerts after
closure are rejected (identical retries remain idempotent).

## Python supervisor and persistence boundaries

The Python integration owns both the local service and its process supervisor.
This example assumes a `mode: "local"` manifest; for the sample fixture manifest,
pass `fixture_mode=True` explicitly when constructing `LocalRoundStore`:

```python
from lib.referee import LocalRoundStore, RoundSupervisor
from lib.referee_service import LocalServices

store = LocalRoundStore(state_directory, manifest_path)
supervisor = RoundSupervisor(store)
try:
    with LocalServices(store, player_token=player_token, hmac_key=operator_key,
                       on_terminate=supervisor.terminate) as services:
        started = store.start_challenge(challenge_code)
        # Operator ingests signed scored coverage sentinels here, then:
        child = supervisor.start_session(started, player_argv, env=player_environment)
        child.wait()
finally:
    supervisor.close()
```

Use a sanitized `player_environment` that excludes operator credentials. Sessions
use `subprocess.Popen(..., start_new_session=True)` with an explicit argument
vector, never a shell. Critical alerts persist termination before invoking the
callback. The supervisor signals the **whole process group**, waits briefly,
then SIGKILLs the group even if the leader already exited. Arena close also
requests termination. A missing/failed callback is recorded as
`termination_delivered: false`, never reported as successful process termination;
a signed `check`, an identical alert retry, or close can retry delivery. A missing
in-memory process owner after restart remains undelivered; a check never invents
a successful kill or attaches to a possibly reused PID.

The `serve` CLI only serves the API; it does not launch arbitrary player commands
or attach to unrelated processes. Programmatic users must use the same
`RoundSupervisor` instance for `start_session` and `on_terminate`. Only children
that remain in that owned group are controlled. This is **not a network sandbox,
container runtime, or protection against a child deliberately detaching into a
new session**. No PIDs are recovered or killed from disk after restart; old
processes require operator cleanup. Graceful supervisor shutdown kills its owned
groups.

`rounds.json` snapshots use a process-wide thread lock, POSIX `flock`, fsync, and
atomic replacement. Replay cache, dedup state, earned flags, coverage and scoring
survive restart. A redacted audit outbox in the snapshot repairs missing or
crash-torn final lines in append-only `audit.jsonl`; existing complete entries
are never rewritten. Conflicting complete audit lines and corrupt snapshots fail
closed. This is a small local store, not a tamper-proof external ledger or a
high-volume telemetry database; the snapshot retains the audit history.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover \
  -s /Users/mac/plop/tests -p test_referee.py -v
```

Tests use real loopback HTTP requests and actual harmless sleeping subprocesses,
not sensor products. They cover all five player routes and request headers,
wrong and duplicate flags, malformed signatures, replay/run/scope rejection,
required scored sentinel coverage, deterministic penalties, audit redaction,
restart persistence, concurrent transactions, file offsets, and critical group
termination including a child that ignores SIGTERM. POSIX/macOS or Linux is
required for file locking and process-group supervision.
