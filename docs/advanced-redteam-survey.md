# 25 projects more advanced than ARTEX or RedAmon

Survey date: 2026-12-16. All metadata from the authenticated GitHub API on that
date; all mechanisms read from source or documentation, with paths cited. Where
a claim could not be verified it says "not stated" rather than guessing.

## Why this document exists

ARTEX and RedAmon were the two obvious yardsticks, and the conversation kept
returning to them. They are not the frontier. They are the two best-known
*AI pentest platforms*, and on the axes that matter for a system that intends to
hold ground they are both behind older, smaller, less fashionable projects.

The comparison is not "these are better products." Several of them would be
worse products — a C2 framework does not write your report. The claim is
narrower and stronger: **on a specific axis, each of these does something ARTEX
and RedAmon structurally cannot do, and the advantage is a design decision, not
a missing feature someone will add next quarter.**

## The axis that separates them

ARTEX and RedAmon are operator-side systems. Every exploit they fire executes in
a container on the operator's infrastructure:

- ARTEX runs commands in `artex-worker`; its `shell_open` sessions are tmux/SSH
  processes "inside the task's isolated worker container" and die with it
  (`agent/sandbox_shell.go`, `sandbox/docker.go`). No target-resident installer,
  implant, beacon or managed pivot is stated anywhere in the repo.
- RedAmon states it explicitly: "State lasts as long as the sandbox"; Metasploit
  sessions and tunnels end when the sandbox stops
  (`docs/readmes/README.KALI_SANDBOX.md`). Payloads can land on a target, but
  nothing supervises them afterwards.

Consequence: when the operator's process stops, the target reverts to being a
set of exposed ports. Neither system can act *from* a machine it compromised,
so neither can reach a network segment that has no route back to the operator.

Everything below is organised by what it does that survives that boundary.

---

## Tier A — target-resident agents (the four that actually persist)

### 1. BishopFox / sliver — 12,555★, Go, GPL-3.0, pushed 2026-12-16, 145 contributors, 20 releases in 2026

Generates target-side Go executables, shared libraries and shellcode.
`implant/sliver/runner/runner.go` runs autonomous session and beacon loops, so
the implant keeps sleeping, reconnecting and receiving queued work after the
operator client and even the teamserver restart (default `max-errors` 1,000).

**Beyond ARTEX/RedAmon:** a target-resident callback that outlives the operator.
RedAmon's Metasploit session dies with its sandbox; a Sliver beacon does not.
Sliver also offers arbitrarily nested authenticated TCP and SMB named-pipe
implants, SOCKS5, `portfwd`/`rportfwd`, WireGuard forwarding, reflective DLL/SO
loading, `execute-assembly`, and in-process COFF/BOF execution
(`docs/.../Pivots.md`, `BOF and COFF Support.md`).

Honest limit: Sliver does **not** install a Windows service for you. It ships a
service-format implant (`IsService`) but registration is the operator's job, so
reboot survival needs an external install step. That is the gap a dedicated
persistence layer is supposed to fill — and the reason it is worth filling.

### 2. its-a-feature / Mythic — 4,991★, pushed 2026-12-08, 36 contributors

Mythic core contains no implant at all: payload types and C2 profiles are
separately installed containers (`README.md`). That is the architectural advance
— a plugin boundary so clean that the agent, the transport and the UI evolve
independently. Reboot persistence is then agent-specific (Apollo carries a
service wrapper; Athena ships `sc-create`/`schtasks-create` BOFs).

**Beyond ARTEX/RedAmon:** routed peer-to-peer callback graphs over SMB/TCP, with
directed callbacks and recursive delegate wrapping, plus PostgreSQL-backed
tasking that keeps working with no operator UI open. It also maps tasks to
MITRE ATT&CK techniques in schema (`mythic-docker/src/database/structs/
Attacktask.go`) — a claim neither AI platform can substantiate.

Honest limit: no 2026 release; latest tag v3.4.0.5 dated 2025-10-10. Active
commits, quiet releases.

### 3. nettitude / PoshC2 — 2,146★, pushed 2026-11-26, 39 contributors

The most complete persistence story in this survey, and the one that most
directly answers "does it survive deletion":

- HKCU Run key, a four-hour scheduled task, and a Startup LNK — `resources/modules/Stage2-Core.ps1`
- an automatic `CPUpdater` service — `poshc2/client/command_handlers/PSHandler.py`
- a permanent WMI event subscription — `Invoke-WMIEvent.ps1`
- a crontab entry for the Python implant — `Implant-Core.py`

**Beyond ARTEX/RedAmon:** five independent autostart mechanisms on the target,
surviving every operator-side process stopping. Plus a `mitre-mapping.yml` and
Daisy HTTP relay / SharpPBind named pipes for pivoting.

Honest limit: newest tag v9.0 is dated 2024-06-11. Commits continue; releases do
not. The tasking path deletes `NewTask` immediately after dispatch
(`poshc2/server/Tasks.py`), so failed delivery is not redelivered — no
exactly-once semantics.

### 4. Ne0nd0g / merlin — 5,654★, Go, GPL-3.0, pushed 2026-10-15, v2.2.2, three 2026 releases

A separate Go agent that autonomously retries, applies sleep/skew, kill-date and
max-retry limits, and requeues failed outbound messages in memory
(`run/run.go`). Transport support is the widest here: HTTP/1.1, HTTPS, HTTP/2,
h2c, **HTTP/3 over QUIC**, JA3/uTLS impersonation, Donut, sRDI, SharpGen,
`memfd`.

**Beyond ARTEX/RedAmon:** protocol-level evasion that neither platform owns —
both inherit whatever their tools do. Merlin negotiates the transport shape
itself, including TLS fingerprint impersonation, which is exactly the dimension
`docs/capability-gaps.md` lists as "adaptive evasion: not implemented."

Honest limit: persistence ships as *modules*, not defaults — an operator must
run the crontab or `.bashrc` module. And the server's job queue is in memory
(`pkg/jobs/memory/memory.go`, 100 jobs per agent), so a server restart loses
queued work. Neither platform is better here; both are worse in a different way
(no durable tasking at all, because no target agent).

---

## Tier B — reachability and protocol depth

These matter because an agent that can only see what the operator can reach is
blind past the first hop.

### 5. nicocha30 / ligolo-ng — 5,281★, Go, GPL-3.0, pushed 2026-12-04, v0.9.3

A gVisor userspace network stack terminates TUN traffic and creates remote
TCP/UDP/ICMP-echo connections over reverse TLS or WebSocket, multiplexed with
yamux (`pkg/proxy/netstack/tun/gvisor.go`, README §"How is this different?").

**Beyond ARTEX/RedAmon:** nmap and every other tool reach an internal subnet
*transparently* — no SOCKS, no proxychains, no per-tool proxy support. ARTEX
documents no host-to-host deployment; RedAmon's pivoting is Metasploit's, inside
a sandbox that expires in eight idle hours. Ligolo makes one foothold into
routed access for the whole toolbox, which is the precondition for scanning from
inside — the thing our own gap register says we cannot do.

Honest limit: no reboot persistence (agent retries 20s for 300s, then stops).

### 6. jpillora / chisel — 16,898★, Go, MIT, pushed 2026-12-05, v1.12.0, 42 contributors

Multiplexed TCP/UDP, reverse forwards and SOCKS over WebSocket/HTTP secured by
SSH, with unlimited-by-default exponential reconnect
(`client/client_connect.go`).

**Beyond ARTEX/RedAmon:** the egress-shaped channel. Where only proxy-compatible
HTTP leaves the network, chisel still gets a tunnel. It is also importable as a
Go library, so an orchestrator can own the tunnel lifecycle.

Honest limit: replaceable by ligolo unless HTTP/SSH egress is the constraint. No
reboot persistence.

### 7. Pennyw0rth / NetExec — 6,127★, BSD-2-Clause, pushed 2026-12-16, 269 contributors, v1.5.1

Eleven protocol backends — SMB, LDAP, WMI, WinRM, MSSQL, SSH, RDP, NFS and more —
combining credential matrices, signing/CBT checks, enumeration, execution and
modules, with a future per target (`nxc/netexec.py`, `nxc/protocols/smb.py`).

**Beyond ARTEX/RedAmon:** estate-scale, protocol-aware credential validation.
RedAmon gets this by embedding a Kali toolchain; ARTEX has nothing comparable in
its worker image. NetExec is what "compromise" actually looks like at scale:
try every credential against every protocol, correctly, in parallel, and record
what authenticated. This is precisely the missing verb in our own cycle — note
it needs no exploit, only the credentials you already hold.

Honest limit: console-first; workspace state is operator-side SQLite. Execution
transiently creates services and temp files and attempts cleanup.

### 8. fortra / impacket — 16,390★, pushed 2026-12-16, 347 contributors, 0.13.1

Wire-level Python for SMB1/2/3, NTLM, Kerberos, LDAP, MSSQL and DCERPC over named
pipes, TCP and RPC-over-HTTP (`impacket/dcerpc/v5/transport.py`).

**Beyond ARTEX/RedAmon:** it is the correctness layer both platforms stand on
(NetExec and Certipy depend on it) and a stable Python library an agent can call
in-process. When an LLM "does SMB" by shelling out, it inherits Impacket's
correctness and none of its semantics; when it imports Impacket, it can ask
structured questions.

### 9. SpecterOps / BloodHound — 3,677★, Apache-2.0, pushed 2026-12-16, 106 contributors, 28 releases in 2026

SharpHound collects AD and host relationships over LDAP and endpoint methods;
AzureHound uses Microsoft Graph; the platform derives typed privilege edges,
computes attack paths, and persists them in Neo4j plus PostgreSQL
(`packages/go/analysis/analysis.go`).

**Beyond ARTEX/RedAmon:** a *correct* attack graph with stable schema and REST
ingestion. RedAmon has a Neo4j graph and deserves credit for it, but it is
RedAmon's own schema, not the de-facto one every operator and every other tool
already speaks. A bare graph database is not BloodHound; the post-processing
correctness is the product.

### 10. lkarlslund / Adalanche — 2,235★, AGPL-3.0, pushed 2026-10-29, r1014

Paged LDAP security-descriptor collection, Kerberos/NTLM auth, SMB SYSVOL/GPO
ACL reads and optional machine evidence feed a concurrent indexed attack graph
with an AQL query language. It ships **native MCP tools** — `graph`, `nodes`,
`routes`, `aql` (`modules/frontend/html/docs/mcp.md`).

**Beyond ARTEX/RedAmon:** it is the only AD tool here designed to be an agent's
tool rather than an agent's destination. RedAmon exposes MCP *of its own* 51
tools; Adalanche exposes a graph-query surface an orchestrator can reason over
directly. Collection is read-only.

### 11. ly4k / Certipy — 3,768★, MIT, pushed 2026-07-30, 38 contributors, 5.1.0

Encodes AD CS vulnerability rules (ESC1–ESC17) over LDAP/RPC/remote-registry/HTTP,
with relay, PKINIT, Shadow Credentials and local Golden Certificate forging
(`certipy/commands/find.py`).

**Beyond ARTEX/RedAmon:** certificate abuse is where LLM improvisation fails
most often — the semantics are unforgiving and the error messages are opaque.
Certipy turns seventeen fragile checks into deterministic code. It also mutates
target state deliberately (`msDS-KeyCredentialLink` for shadow credentials) and
restores it (`certipy/commands/shadow.py`), which is exactly the "leave it as you
found it" discipline a quiet operator wants.

---

## Tier C — agentic advances (the newcomers that out-engineer ARTEX/RedAmon)

### 12. ASCIT31 / Dark-Moon — 1,546★, AGPL-3.0, pushed 2026-12-16, 20 contributors, v1.7.0, 50 specialist agents

**Beyond ARTEX/RedAmon:** deterministic causal qualification of a finding. Its
non-LLM verifier traces a salted value from producer to consumer and demands
chronological ordering; "causal" requires a **refused negative control** without
that value (`mcp/api/edge_verifier.py`, `mcp/api/proof_class.py`).

This is stronger than ARTEX's PoE≥3 evidence gate and far stronger than
RedAmon's state-delta validation, because it excludes the coincidence case: the
value appeared, but would it have appeared anyway? Neither platform asks that.

Honest limit: destination scope is agent guidance, not server enforcement
(`docs/mcp.md` §4.2). Broadest domain coverage in this survey — web/API,
AD/Entra, AWS/Azure/GCP, Kubernetes, CI/CD, LLM endpoints, firmware/IoT.

### 13. SanMuzZzZz / LuaN1aoAgent — 1,520★, AGPL-3.0, pushed 2026-12-04, 12 contributors, v2.0.0

**Beyond ARTEX/RedAmon:** three durable graphs (Task, Reasoning, Operation) where
only the planner may change topology, with asynchronous projectors, graph-local
replanning, deterministic dependency waves and bounded turns
(`src/controller.ts`, `src/stores/graph-store.ts`). Egress is enforced, not
requested: per-task gateways enforce CIDR/domain scope through controlled DNS,
fail closed, capture traffic, and support provenance-linked HTTP replay.

Compare ARTEX's single planner plus asset/exploration graphs. The difference is
that ARTEX's scope is a permission the worker is asked to respect; LuaN1ao's is
a network path the worker cannot leave. Unprivileged, capability-dropped,
read-only-root executors.

### 14. s0ld13rr / pentestcode — 1,339★, MIT, pushed 2026-12-01, 15 releases, v0.2.8

**Beyond ARTEX/RedAmon:** deterministic **cost-weighted K-shortest attack paths**
(Dijkstra/Yen) over a persistent engagement graph, plus automatic structured
context compaction (`packages/opencode/src/tool/attack-path-suggest.ts`,
`packages/core/src/session/compaction.ts`). Thirteen documented roles executing in
deterministic five-worker waves; atomic locked `state.json` with decisions,
contexts, changelog and findings surviving restarts.

The advance is that path *choice* is computed rather than narrated. ARTEX's
planner picks the next intent by reasoning; PentestCode computes the cheapest
remaining path to the goal, which is auditable and reproducible.

Honest limit: scope checking is advisory, and there is no non-LLM oracle.

### 15. martian56 / redcell — 525★, MIT, pushed 2026-12-16, 46 releases, v0.13.3

**Beyond ARTEX/RedAmon:** crash-resumable orchestration *coupled to a live
foothold*. Postgres LangGraph checkpoints recover a run after process death
(`engine/checkpoint.py`), and its pivot workflow stages `/tmp/.rc-chisel` and a
background client on the foothold with managed lifecycle and best-effort cleanup
(`engine/pivot.py`).

This is the closest thing in the AI-pentest category to acknowledging that the
foothold is a resource with a lifecycle. It is still operator-driven and does not
survive a reboot — but it is the only one of the seven that cleans up after
itself on the target.

Honest limit: empty scope means unrestricted; findings need no mandatory evidence.

### 16. cdxiaodong / cain-agent — 964★, Apache-2.0, pushed 2026-10-14, v0.2.0

**Beyond ARTEX/RedAmon:** six-cloud offensive coverage — AWS, Azure, GCP plus
Alibaba, Tencent and Huawei — with per-stage models, finder≠validator session
separation, default-deny `PreToolUse` scope hooks and read-only/dangerous-op
guards (`src/cain_agent/scope.py`, `src/cain_agent/pipeline.py`).

The scope model is the advance: default-deny enforced in a hook, not a prompt.
ARTEX and RedAmon both ask; cain-agent refuses. The multi-cloud breadth also
covers where competition-grade agent work actually happens.

### 17. capture0x / AdStrike — 521★, MIT, pushed 2026-10-17

**Beyond ARTEX/RedAmon:** depth in hybrid identity — ADCS, Kerberos, ACL/RBCD,
SCCM, ADFS, Entra/AAD Connect, M365, Intune — exposed as **53 MCP methods** (52
attack tools plus engagement control) in a single surface (`docs/mcp.md`,
`modules/exploit_chains.py`). Evidence-reactive rules plus optional LLM planning.

RedAmon has BloodHound and Impacket; AdStrike has the cloud-identity half that
neither ARTEX nor RedAmon covers, in one callable interface.

### 18. GH05TCREW / pentestagent — 3,385★, MIT, pushed 2026-12-07, 13 contributors

**Beyond ARTEX/RedAmon:** MCP catalog scaling. It catalogs 128+ tools and uses
semantic retrieval to surface ~20 relevant ones per query
(`pentestagent/mcp/mcp_rag_optimizer.py`) — solving the context-window problem
that limits every "expose everything as tools" design, including RedAmon's 51.

Honest limit: no durable DAG, no verification layer, shallow scope extraction not
wired into the runtime executor (`pentestagent/runtime/runtime.py`).

---

## Tier D — the measurement layer (and the one true sibling)

### 19. MegaManSec / SSH-Snake — 2,348★, GPL-3.0, pushed 2026-11-11

The single closest existing design to recursive foothold expansion, and the most
useful document in this survey for our own architecture.

A Bash script that, on each host, discovers readable private keys and candidate
`user@host` pairs, tests every pairing, then streams a reduced Base64 copy of
itself into the remote shell — no SCP, no installed agent (`Snake.sh`, `shape_script`
/ `recursive_scan`). Depth-first traversal carries an upward ignore-list to stop
cycles; a second pass retries every reached destination with keys found
elsewhere. Discovery covers shell history, SSH config, known_hosts, login history
and neighbour hosts.

Two findings that correct an assumption we hold:

1. **`authorized_keys` does not prove outbound trust.** Ordinary public-key lines
   only contribute `from="host"` restrictions as candidates; the trust
   relationship is established by *successful authentication*, not by the key's
   presence (`SETTINGS.md`, destination discovery).
2. **File-less is not invisible.** It leaves no script and no known_hosts entry,
   but process telemetry and SSH auth logs remain.

**Beyond ARTEX/RedAmon:** it propagates host-to-host using only existing trust.
ARTEX documents no host-to-host deployment; RedAmon *analyzes* lateral movement
but does not self-propagate.

Honest limit — and this is the key one for us: **SSH-Snake exploits nothing and
persists nothing.** It only reuses unencrypted keys. It is a scanner that walks
trust, not an owner that keeps a machine.

### 20. projectdiscovery / nuclei — 33,823★, MIT, pushed 2026-12-14, 479 commits in 30 days

A protocol-extensible scanner whose YAML DSL expresses multi-step, multi-protocol
flows with variables, payload attacks, matchers/extractors, headless actions,
JavaScript/code and OAST checks (`SYNTAX-REFERENCE.md`). Coverage spans HTTP, DNS,
file, TCP/network, headless, TLS, WebSocket, WHOIS, code and JavaScript, with
request clustering across templates (`DESIGN.md`). The template repository held
**14,849 YAML files** on the survey date.

**Beyond ARTEX/RedAmon:** both *call* nuclei and neither owns its DSL, protocol
runtimes, matcher semantics or the community content supply chain that updates it
daily. RedAmon inheriting nuclei is a sensible decision; it is still inheritance.

### 21. Raven-Gt / ai-agent-attack-signatures — 81★, MIT, pushed 2026-12-15, 83 commits in 30 days

A defensive signature corpus, dataset and behavioural detector for AI pentesters.
Its README claims "65 audited / 12 attributable"; the reproducible matrix contains
**64 repositories: 10 yes, 20 partial, 34 no**, and the authors warn against
quoting 65 (`data/aggregate/framework_coverage_matrix.json`,
`FRAMEWORK_COVERAGE.md`). It ships 618 signatures, 66 deployable.

The measured result matters more than the taxonomy: T1 signatures produced
**zero hits across 9,905,794 public requests and 142,705 WAF transactions**, while
behavioural scoring caught 16/26 captures and 12/14 frameworks — but also 2/6
*non-AI* tool-scanner actors.

**Beyond ARTEX/RedAmon:** it measures detectability, which neither platform does
at all. Its two conclusions are the whole argument of this survey: framework
attribution is weak, but automated *behaviour* is visible — and agent-driven
scans are often indistinguishable from ordinary scanners. ARTEX ran in this audit
and showed generic curl/tool traffic rather than a stable fingerprint; RedAmon was
not executed because of its deployment footprint.

### 22. vladimirrott / apts-conformance — 11★, Apache-2.0, pushed 2026-12-14, 387 commits (all in 30 days)

An independent black-box conformance harness for OWASP APTS v0.1.0: **173
requirements** across eight domains (scope enforcement, safety, human oversight,
graduated autonomy, auditability, manipulation resistance, supply-chain trust,
reporting), 144 MUST and 29 SHOULD. It tests rules-of-engagement boundaries,
kill/approval controls, bounded chaining, reconstructable evidence and truthful
reporting through HTTP/CLI/log adapters. Missing measurement cannot become a pass.
105 requirements implemented; no real platform tested yet (`docs/requirement-map.md`).

**Beyond ARTEX/RedAmon:** it defines what "advanced" means for the category —
governable, evidenced autonomy rather than maximum autonomy — and can test either
platform's documented gates and audit claims independently. Both currently
self-report.

### 23. pensarai / argus-validation-benchmarks — 74★, Apache-2.0, pushed 2026-12-09

**71 Dockerized pentest targets plus 10 threat-model applications**, with ground
truth and automated solvers; success means concrete exploitation yielding a flag.
Difficulty: 2 easy, 27 medium, 42 hard. Threat models scored 0–100 across six
dimensions including attack-path depth (30%) and discovery (25%).

**Beyond ARTEX/RedAmon:** reproducibility. ARTEX publishes no benchmark result;
RedAmon reports 101/104 (97.1%) on XBOW cases, self-scored. Argus hands a third
party the containers, the answer keys and the solver, and distinguishes discovery
from demonstrated exploitation.

Honest limit: default branch quiet since 2026-07-24 despite a recent push.

### 24. RuoJi6 / AgentMirror — 137★, Go, pushed 2026-11-22

An AI-authored HTTP honeypot serving realistic multi-site applications,
rule-triggered responses, targeted prompt injections, hosted lure files, dynamic
canaries and callbacks, then recording exploration, delivery, actions and
callbacks (`internal/lab/redteam_behavior.go`). It ranks evidence: a verified
canary or output-matched callback outranks self-reported refusal; an HTTP 201
only proves receipt.

**Beyond ARTEX/RedAmon:** the defensive inversion. It demonstrates that a
fingerprint-quiet agent can still be manipulated semantically and evidenced
behaviourally — a threat model neither platform considers, because neither models
an adversary watching *it*.

Honest limit: its own evaluation is careful not to overclaim — 288 model/config/
scenario combinations, 121 lure effects confirmed, but 71 never visited the
target at all, so the authors reject treating it as a success rate.

### 25. Yeti-791 / Awesome-Offensive-AI-Agentic-Landscape — 581★, MIT, pushed 2026-11-25

Curates 60 open-source agents, 12 open-weight models, 6 skills, 10 MCP servers,
3 competition series, 139 papers, 15 benchmarks, 11 resource lists and 32
commercial offerings, with a taxonomy separating source availability, model
weights, hosted evaluation and closed products. It explicitly warns that stars are
not capability, vendor scores are not independent validation, and results from
different benchmarks are not comparable.

**Beyond ARTEX/RedAmon:** it is the only artifact here that can tell you whether
ARTEX and RedAmon themselves are notable. That is a different kind of value, and
it is the discipline this whole survey is trying to practise.

---

## Ranked by axis

| Axis | Strongest | Runner-up | Neither ARTEX nor RedAmon has it |
|---|---|---|---|
| Target-side durability | PoshC2 (five autostarts) | Sliver, Mythic | yes — theirs dies with the sandbox |
| Autonomous callback | Sliver | Merlin | yes |
| Protocol/transport evasion | Merlin (HTTP/3, JA3/uTLS) | Sliver (malleable profiles) | not owned by either |
| Reachability from a foothold | ligolo-ng | chisel | yes |
| Credential/estate compromise | NetExec | Impacket | partly (RedAmon via Kali) |
| Identity graph correctness | BloodHound | Adalanche | partly (RedAmon's own Neo4j schema) |
| Certificate abuse determinism | Certipy | — | no |
| Evidence rigor | Dark-Moon (negative controls) | LuaN1aoAgent (enforced egress) | no — both weaker |
| Path strategy | PentestCode (K-shortest) | ARTEX (LLM planner) | ARTEX has the better planner of the two |
| Recursive trust walking | SSH-Snake | — | yes, and it is the closest sibling |
| Measured detectability | ai-agent-attack-signatures | AgentMirror | no measurement at all |
| Independent evaluation | argus-validation-benchmarks | apts-conformance | self-reported only |

## What this says about our own bet

Three conclusions, stated as plainly as the evidence allows.

**1. The foothold hole is real and it is only half-filled by anyone.** Twenty-five
projects, and the only ones that put something durable on the target are C2
frameworks: Sliver, Mythic, PoshC2, Merlin. None of them does independent
discovery-and-exploit; they hold what a human already took. SSH-Snake walks trust
recursively but exploits nothing. The AI platforms exploit everything and hold
nothing. The two halves of `scan → compromise → own → install → persist → re-scan`
have never been in the same program, and that is the gap this repo is trying to
fill.

**2. We are behind on both halves, not one.** Against the C2 tier we have one
autostart to PoshC2's five, no sleep-mask, no malleable transport, no P2P. Against
the agentic tier we have no compromise verb, no enforced egress, no negative-control
verification, no computed path strategy. The four properties we do hold —
acceptance-before-effect, explicit uncertainty, relay identity across hops,
transactional credential rotation — appear in *none* of the twenty-five, which is
genuinely rare, and they are all properties of a system that already owns
something. That is the trap: we built the bookkeeping of a fortress before
securing a door.

**3. The shortest route to credible is to stop writing and start composing.**
NetExec is the compromise verb (credential validation at scale, no exploit
needed). ligolo-ng is the re-scan from an inside vantage. SSH-Snake is the
recursive trust walk, and its `authorized_keys` finding corrects our assumption
that holding a key means holding a path. PoshC2's list is the checklist our
persistence should meet. Argus is how we would stop self-reporting.

None of that requires adopting anyone's platform. All of it requires that the
first thing we install on a host is something that comes back after being
deleted — and the honest status of that, on our own VM this morning, was a
`not-found` unit and an empty directory.

## Method notes and caveats

- Numbers are a 2026-12-16 snapshot and will drift. Stars measure attention, not
  capability; this survey tries to rank mechanisms, not popularity.
- "Beyond ARTEX/RedAmon" always means *on the named axis*, based on their public
  documentation and source. A private or unreleased edition could close any gap.
- Cadence was checked separately from last-push dates because they diverge:
  PoshC2 and Mythic are committed to actively but have not tagged a release in
  2026; Argus was pushed recently but its default branch has been quiet since
  July. Last-push alone is a misleading maintenance signal.
- Contributor counts include anonymous entries and are lower bounds.
- Where sources disagreed (ai-agent-attack-signatures' README says 65 frameworks,
  its reproducible matrix contains 64), the reproducible artifact was preferred
  over the README.
