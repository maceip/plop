# 22 red team repos more advanced than ARTEX or RedAmon

Survey date: 2026-12-16. Metadata from the authenticated GitHub API on that date;
mechanisms read from source or documentation with paths cited. Where a claim could
not be verified it says "not stated" rather than guessing.

## The brief this answers

Find 20+ **advanced, actively maintained, red team** repositories and document why
each is **better than ARTEX or RedAmon**. The axes are the ones named at the start
of this investigation: **attack pipeline** and **exploitation capability**. Active
maintenance is a gate, not a nice-to-have.

## How each entry is judged

- **Pipeline** — what stages exist and whether transitions are automatic or
  gated. ARTEX leads the AI-platform field here: a planner emits intents, workers
  claim and execute them over Postgres-backed asset and exploration graphs, and
  graph changes wake the planner (`agent/planner.go`, `agent/worker.go`).
- **Exploitation** — what it actually executes against a target, with what tools,
  how deeply: imports/BOFs/assemblies/relays, or HTTP requests.
  RedAmon leads here: a Kali sandbox with Metasploit, Nuclei, Hydra, sqlmap,
  Impacket, BloodHound, Certipy, plus AD and lateral movement.
- **Maintenance** — default-branch commits and tagged releases in the last 90
  days. Both numbers are reported because they diverge: a project can be committed
  to daily and still not have tagged a release in seventeen months.

A project is only listed when it beats at least one of those two platforms **on
one of those two axes**, with a mechanism you can point at.

Persistence is reported where it is a genuine differentiator, but it is not the
organising principle: it is one axis among several, and most of the field does
not have it either.

---

## A. Deeper exploitation than ARTEX, broader reach than RedAmon

### 1. BishopFox/sliver — 12,555★, Go, GPL-3.0, pushed 2026-12-16, 145 contributors, 20 releases in 2026

**Exploitation:** reflective DLL/SO/dylib loading, .NET `execute-assembly`,
in-process COFF/BOF execution via Reflektor, arbitrary shellcode, WireGuard
forwarding, SOCKS5, `portfwd`/`rportfwd`. Payloads are Go executables, shared
libraries or raw shellcode (`docs/.../BOF and COFF Support.md`, `Pivots.md`).

**Why that beats them:** RedAmon runs Metasploit inside a sandbox — real and deep,
but it is Metasploit's capability, not RedAmon's, and it ends when the container
stops. ARTEX's worker image ships nmap, ffuf, curl, ssh, adb and Frida — and
*not* nuclei or sqlmap, which live only in the panel image, so its advertised
scanner suite is not the one its workers actually have (`Dockerfile.worker`).
Sliver's post-exploitation surface is in-process: no new process, no dropped
tool, BOFs and assemblies executed inside the implant.

**Maintenance:** pushed today; 20 tagged releases this year, latest v1.7.9
(2026-10-25).

Secondary: the implant's session and beacon loops (`implant/sliver/runner/
runner.go`) keep reconnecting after the operator client and teamserver die
(default `max-errors` 1,000). Sliver does not install a Windows service for you —
`IsService` ships the format, registration is the operator's step.

### 2. its-a-feature/Mythic — 4,991★, pushed 2026-12-08, 36 contributors

**Pipeline:** no implant in core at all — payload types and C2 profiles are
separately installed containers, so agent, transport and UI evolve independently
(`README.md`).

**Exploitation:** routed peer-to-peer callback graphs over SMB/TCP with recursive
delegate wrapping, routed SOCKS5, reverse port forwarding, plus BOF/COFF and .NET
execution in Apollo/Athena. Commands declare `attackmapping` and tasks link to
ATT&CK techniques in schema (`mythic-docker/src/database/structs/Attacktask.go`).

**Why that beats them:** the plugin boundary is the advance. ARTEX's tools are
baked into images; RedAmon's are baked into one Kali container. Mythic lets an
agent type, a transport and an interface be replaced separately — and it is the
only project here that can substantiate an ATT&CK mapping at the task level,
which neither AI platform does.

**Maintenance:** commits active (2026-12-08) but **no 2026 tagged release**;
latest is v3.4.0.5 dated 2025-10-10. Included because commit activity is real;
the stale release channel is the honest caveat.

### 3. Ne0nd0g/merlin — 5,654★, Go, GPL-3.0, pushed 2026-10-15, v2.2.2, three 2026 releases

**Exploitation:** in-process CLR assemblies, sacrificial-process PE execution,
Donut, sRDI, SharpGen, shellcode injection, Linux `memfd` — plus multi-connection
SOCKS with sequence reordering and recursive SMB/TCP/UDP delegates with cycle
protection.

**Why that beats them:** transport shape is negotiated by the agent, not inherited
from a tool. HTTP/1.1, HTTPS, HTTP/2, h2c and **HTTP/3 over QUIC**, JA3/uTLS
impersonation, padding, OPAQUE/JWT, AES/JWE/RC4/XOR/Base64/hex/gob transforms,
multiple rotating URLs. Neither AI platform owns any of this: both inherit
whatever their scanners do. This is the dimension `docs/capability-gaps.md` lists
as "adaptive evasion: not implemented."

**Maintenance:** three tagged 2026 releases, latest 2026-10-15.

### 4. Pennyw0rth/NetExec — 6,127★, BSD-2-Clause, pushed 2026-12-16, 269 contributors, v1.5.1

**Exploitation:** eleven protocol backends — SMB, LDAP, WMI, WinRM, MSSQL, SSH,
RDP, NFS and more — combining credential matrices, signing/CBT checks,
enumeration, execution and modules across one future per target
(`nxc/netexec.py`, `nxc/protocols/smb.py`).

**Why that beats them:** this is what compromise looks like at estate scale:
every credential against every protocol, correctly, in parallel, recording what
authenticated. RedAmon gets a version of this by embedding a Kali toolchain; ARTEX
has nothing comparable in its worker image. NetExec needs no exploit — only the
credentials already held — which makes it the cheapest expansion primitive there
is.

**Maintenance:** pushed today; 269 contributors; v1.5.1.

### 5. fortra/impacket — 16,390★, pushed 2026-12-16, 347 contributors, 0.13.1

**Exploitation:** wire-level Python for SMB1/2/3, NTLM, Kerberos, LDAP, MSSQL and
DCERPC over named pipes, TCP and RPC-over-HTTP (`impacket/dcerpc/v5/
transport.py`); examples implement relay, execution and secrets extraction.

**Why that beats them:** it is the correctness layer both platforms stand on —
NetExec and Certipy depend on it — and it is a stable library an agent can import
and query in-process. An LLM that "does SMB" by shelling out inherits Impacket's
correctness and none of its semantics; one that imports it can ask structured
questions.

**Maintenance:** pushed today; 347 contributors.

### 6. SpecterOps/BloodHound — 3,677★, Apache-2.0, pushed 2026-12-16, 106 contributors, 28 releases in 2026

**Pipeline:** SharpHound collects AD and host relationships over LDAP and endpoint
methods, AzureHound uses Microsoft Graph, and the platform derives typed privilege
edges and attack paths into Neo4j plus PostgreSQL (`packages/go/analysis/
analysis.go`).

**Why that beats them:** a correct attack graph with a stable schema and REST
ingestion. RedAmon deserves credit for a Neo4j graph, but it is RedAmon's own
schema; BloodHound's is the one every other tool already speaks. A graph database
is not BloodHound — the post-processing correctness is the product.

**Maintenance:** pushed today; 28 tagged releases in 2026, latest v9.11.0.

### 7. nettitude/PoshC2 — 2,146★, pushed 2026-11-26, 39 contributors, 331 forks

**Exploitation:** in-memory PowerShell, C#, Python/JXA and native payloads;
`Assembly.Load`, `runof` BOFs, shellcode injection; SharpSocks, WMI/SMB/PsExec
lateral movement, a Daisy HTTP relay and SharpPBind named pipes.

**Why that beats them:** it is the only entry here that installs *five
independent* autostart mechanisms on the target — HKCU Run key, a four-hour
scheduled task and a Startup LNK (`resources/modules/Stage2-Core.ps1`), an
automatic `CPUpdater` service (`poshc2/client/command_handlers/PSHandler.py`), a
permanent WMI event subscription (`Invoke-WMIEvent.ps1`) and a crontab entry
(`Implant-Core.py`). RedAmon's sessions end with the sandbox; PoshC2's payloads
are still there after every operator process stops and the host reboots.

**Maintenance:** pushed 2026-11-26; commits active but **no tagged release since
v9.0 (2024-06-11)**. It also has a `mitre-mapping.yml`, and its tasking deletes
`NewTask` immediately after dispatch (`poshc2/server/Tasks.py`), so failed
delivery is not redelivered.

### 8. ly4k/Certipy — 3,768★, MIT, pushed 2026-07-30, 38 contributors, 5.1.0

**Exploitation:** encodes AD CS rules ESC1–ESC17 over LDAP/RPC/remote-registry/
HTTP, with relay, PKINIT authentication, Shadow Credentials and local Golden
Certificate forging (`certipy/commands/find.py`).

**Why that beats them:** certificate abuse is where LLM improvisation fails most
often — unforgiving semantics, opaque errors. Certipy makes seventeen fragile
checks deterministic. It also mutates target state deliberately
(`msDS-KeyCredentialLink`) and restores it (`certipy/commands/shadow.py`).

**Maintenance:** last push 2026-07-30 — inside the 90-day gate, but the oldest
entry here. One 2026 release.

---

## B. Pipeline and strategy beyond ARTEX's planner

### 9. ASCIT31/Dark-Moon — 1,546★, AGPL-3.0, pushed 2026-12-16, 20 contributors, 10 releases, v1.7.0, 50 specialist agents

**Pipeline:** OpenCode delegates concurrently across 50 documented specialists;
51 agent-definition files cover web/API, AD/Entra, AWS/Azure/GCP, Kubernetes,
CI/CD/GitOps, LLM endpoints and firmware/IoT (README, "Sub-Agent Orchestration";
Pro adds OT/EV/aerospace).

**Why that beats them:** verification rigor. Its non-LLM verifier traces a salted
value from producer to consumer with chronological ordering, and "causal"
requires a **refused negative control** without that value
(`mcp/api/edge_verifier.py`, `mcp/api/proof_class.py`). ARTEX demands PoE≥3 with
bound proof traffic; RedAmon validates state deltas. Neither excludes the
coincidence case — the value appeared, but would it have appeared anyway?

Also broader domain coverage than either: six clouds, Kubernetes, CI/CD, LLM
endpoints. Caveat: destination scope is agent guidance, not server enforcement
(`docs/mcp.md` §4.2).

**Maintenance:** pushed today; 10 releases, latest v1.7.0.

### 10. SanMuzZzZz/LuaN1aoAgent — 1,520★, AGPL-3.0, pushed 2026-12-04, 12 contributors, v2.0.0

**Pipeline:** three durable graphs (Task, Reasoning, Operation) where only the
planner may change topology, with asynchronous projectors, graph-local
replanning, deterministic dependency waves and bounded turns
(`src/controller.ts`, `src/stores/graph-store.ts`).

**Why that beats them:** scope is enforced, not requested. Per-task gateways
enforce CIDR/domain scope through controlled DNS, fail closed, capture traffic and
support provenance-linked HTTP replay. ARTEX's and RedAmon's scope is a permission
the worker is asked to respect; this is a network path the worker cannot leave.
Executors run unprivileged, capability-dropped, read-only root.

**Maintenance:** 2026-12-04; two releases, latest v2.0.0.

### 11. s0ld13rr/pentestcode — 1,339★, MIT, pushed 2026-12-01, 15 releases, v0.2.8

**Pipeline:** thirteen documented roles, deterministic five-worker waves, a
persistent task graph, atomic locked `state.json` with decisions, contexts,
changelog and findings surviving restarts, and automatic structured context
compaction (`packages/core/src/engagement/orchestrator.ts`,
`packages/core/src/session/compaction.ts`).

**Why that beats them:** path choice is computed, not narrated.
Dijkstra/Yen cost-weighted K-shortest attack paths over the engagement graph
(`packages/opencode/src/tool/attack-path-suggest.ts`). ARTEX's planner picks the
next intent by reasoning; this computes the cheapest remaining path, which is
auditable and reproducible. Coverage spans web, network, AD, cloud, CI/CD and
Docker/Kubernetes.

Caveat: scope checking is advisory and free mode bypasses it; no non-LLM oracle.

**Maintenance:** 2026-12-01; 15 releases.

### 12. martian56/redcell — 525★, MIT, pushed 2026-12-16, 46 releases, v0.13.3

**Pipeline:** LangGraph plan/act with three parallel executors, steering, and
source-code, browser, web/network, shell and pivot workflows
(`packages/core/redcell_core/engine/runner.py`); Postgres checkpoints recover a
run after process death (`engine/checkpoint.py`).

**Why that beats them:** crash-resumable orchestration tied to a real foothold
lifecycle. Its pivot workflow stages `/tmp/.rc-chisel` and a background client on
the foothold with managed lifecycle and best-effort cleanup (`engine/pivot.py`) —
the only AI platform here that cleans up after itself on the target. ARTEX's
sessions live in its worker container; RedAmon's Metasploit sessions expire with
the sandbox.

Caveat: empty scope means unrestricted; findings need no mandatory evidence.

**Maintenance:** pushed today; 46 releases, latest v0.13.3.

### 13. cdxiaodong/cain-agent — 964★, Apache-2.0, pushed 2026-10-14, v0.2.0

**Pipeline:** deterministic recon→test→report stages with per-stage models and
finder≠validator session separation; 46 built-ins and 81 Markdown skill files
(`src/cain_agent/pipeline.py`).

**Why that beats them:** default-deny scope enforced in a `PreToolUse` hook with
read-only/dangerous-operation guards (`src/cain_agent/scope.py`) — ARTEX and
RedAmon both ask, this refuses. And six-cloud coverage: AWS, Azure, GCP plus
Alibaba, Tencent and Huawei, where competition-grade agent work actually happens.

**Maintenance:** 2026-10-14; one release, v0.2.0 (2026-08-25). Two contributors.

### 14. capture0x/AdStrike — 521★, MIT, pushed 2026-10-17

**Exploitation:** evidence-reactive rules plus optional LLM planning across ADCS,
Kerberos, ACL/RBCD, SCCM, ADFS, Entra/AAD Connect, M365 and Intune, exposed as
**53 MCP methods** — 52 attack tools plus engagement control
(`modules/exploit_chains.py`, `docs/mcp.md`).

**Why that beats them:** hybrid identity depth in one callable surface. RedAmon
has BloodHound and Impacket for on-prem AD; AdStrike covers the cloud-identity
half — Entra, M365, Intune, ADFS, SCCM — that neither platform covers.

Caveat: no CIDR allowlist or universal action approval over MCP; no sandbox.

**Maintenance:** 2026-10-17; one contributor; no tagged releases. Weakest
maintenance evidence in this list.

### 15. GH05TCREW/pentestagent — 3,385★, MIT, pushed 2026-12-07, 13 contributors

**Pipeline:** Crew launches concurrent dependency-aware workers over a
LiteLLM/Anthropic/OpenAI backend with 20 MCP management methods
(`pentestagent/agents/crew/worker_pool.py`).

**Why that beats them:** MCP catalog scaling. It catalogs 128+ tools and uses
semantic retrieval to surface ~20 relevant per query
(`pentestagent/mcp/mcp_rag_optimizer.py`), solving the context-window problem that
caps every expose-everything design including RedAmon's 51 tools.

Caveat: no durable DAG, no verification layer, shallow scope extraction not wired
into the executor (`pentestagent/runtime/runtime.py`).

**Maintenance:** 2026-12-07; no tagged releases (commit-only).

---

## C. Reachability — the ability to act from somewhere other than the operator's box

### 16. nicocha30/ligolo-ng — 5,281★, Go, GPL-3.0, pushed 2026-12-04, v0.9.3, 17 contributors, 5 releases in 2026

**Mechanism:** a gVisor userspace network stack terminates TUN traffic and creates
remote TCP/UDP/ICMP-echo connections over reverse TLS or WebSocket, multiplexed
with yamux (`pkg/proxy/netstack/tun/gvisor.go`; README §"How is this different?").

**Why that beats them:** nmap and every other tool reach an internal subnet
*transparently* — no SOCKS, no proxychains, no per-tool proxy support. ARTEX
documents no host-to-host deployment; RedAmon's pivoting is Metasploit's, inside a
sandbox that expires after eight idle hours. One foothold becomes routed access
for the entire toolbox. On reconnect it restores the same TUN, routes and
listeners by `SessionID` (`cmd/proxy/app/app.go`).

**Maintenance:** 2026-12-04; five 2026 releases. No reboot persistence; the agent
retries every 20s for 300s, then stops.

### 17. jpillora/chisel — 16,898★, Go, MIT, pushed 2026-12-05, 42 contributors, v1.12.0

**Mechanism:** multiplexed TCP/UDP, reverse forwards and SOCKS over WebSocket/HTTP
secured by SSH, with unlimited-by-default exponential reconnect
(`client/client_connect.go`).

**Why that beats them:** the egress-shaped channel. Where only proxy-compatible
HTTP leaves a network, chisel still gets a tunnel. It is importable as a Go
library, so an orchestrator can own the tunnel lifecycle rather than shell out.

**Maintenance:** 2026-12-05; five 2026 releases.

### 18. lkarlslund/Adalanche — 2,235★, AGPL-3.0, pushed 2026-10-29, r1014, 5 releases in 2026

**Mechanism:** paged LDAP security-descriptor collection, Kerberos/NTLM auth, SMB
SYSVOL/GPO ACL and content reads, optional machine registry/service/account
evidence, feeding a concurrent indexed attack graph with an AQL query language
(`collecting-active-directory.md`).

**Why that beats them:** it is the only AD tool here built to be an agent's tool
rather than an agent's destination. It ships **native MCP tools** — `graph`,
`nodes`, `routes`, `aql` (`mcp.md`) — so an orchestrator reasons over the graph
directly. RedAmon exposes MCP of its own 51 tools; Adalanche exposes a query
surface. Collection is read-only.

**Maintenance:** 2026-10-29; five 2026 releases.

---

## D. Agentic platforms with pipelines and tooling beyond both baselines

### 19. usestrix/strix — 80,676★, Python, Apache-2.0, pushed 2026-12-16, 9,424 forks

**Pipeline:** recon, fingerprinting, static/dynamic discovery, exploitation,
**explicit post-exploitation agents**, validation, reports and autofix — with
optional approval gates on upload and autofix rather than on every step.

**Exploitation:** persistent bash sandboxes running nmap, nuclei, sqlmap, a
browser and Caido, with Python; credentials, OAuth and MFA login flows supported.

**Why that beats them:** it is the only agent here with a distinct post-exploitation
stage in its own pipeline, and its breadth of *application* exploitation (auth
flows, browser state, MFA) exceeds ARTEX's. It also consumes MCP servers as
tools. Honest limit: its scope is web/API/source despite shipping nmap, and all
execution is operator-side.

**Maintenance:** pushed today; 9.4k forks — the most-installed agent in the field.

### 20. KeygraphHQ/shannon — 54,537★, TypeScript, AGPL-3.0, pushed 2026-12-02, 6,670 forks

**Pipeline:** source analysis → attack-vector identification → exploit validation
→ SARIF/JSON/PDF reporting, running in ephemeral Docker workers or CI.

**Exploitation:** Playwright, bash and curl execute real exploits to *prove* a
vulnerability before production; saved authenticated browser state, credentials,
TOTP and email login.

**Why that beats them:** it reads your source to decide where to attack, which
neither platform does — ARTEX and RedAmon are black-box from the outside. And it
executes proofs rather than reporting suspicions. Honest limit: web/API only.

**Maintenance:** 2026-12-02; 6.7k forks.

### 21. Armur-Ai/Pentest-Swarm-AI — 3,557★, Go, AGPL-3.0, pushed 2026-12-16, 697 forks

**Pipeline:** a swarm of recon, classification/fingerprinting, discovery,
exploit and report agents, with non-LLM **verification oracles** checking
findings, and scope gates at the framework level.

**Exploitation:** real subprocess adapters for nmap, nuclei, sqlmap and nikto; a
beta Metasploit adapter; chain and AD actions; local Ollama, Claude, Gemini or
OpenAI-compatible models.

**Why that beats them:** the non-LLM verification oracle is the point — findings
are checked by something that is not the model that produced them. RedAmon has
state-delta validation, ARTEX has evidence binding; Pentest-Swarm verifies with an
independent oracle. Honest limit: labelled alpha; auth-session handling still
planned; no target persistence.

**Maintenance:** pushed today; 697 forks.

### 22. xalgorix/xalgorix — 1,614★, Go, Apache-2.0, pushed 2026-12-16, 374 forks

**Pipeline:** twenty-two named phases from recon and fingerprinting through
discovery, exploitation, independent verification and CVSS-scored PDF reporting,
with monitor and pause controls but no per-exploit gate.

**Exploitation:** real shell execution of nmap, nuclei, sqlmap and nikto in a
privileged container, with claimed authentication-flow handling and custom
headers.

**Why that beats them:** it is the most explicit pipeline in the field — 22
numbered phases is more granularity than ARTEX's intent graph exposes to an
operator, and its verification step is separated from the exploitation step rather
than being the same agent checking its own work. Honest limit: no Metasploit, no
documented credential/cookie importer, all execution operator-side.

**Maintenance:** pushed today; Apache-2.0.

---

## Kept out of the list: five measurement resources

Not red team tools, so not counted — but they are how you would judge the 22
honestly, and two of them directly test ARTEX and RedAmon.

- **0x4m4/hexstrike-ai** (14,507★, MIT, 2026-08-03) — MCP server exposing 150+
  security tools as subprocess calls. The reason not to write another tool
  wrapper; five months since last push, so just outside the gate.
- **Raven-Gt/ai-agent-attack-signatures** (81★, MIT, 2026-12-15) — audited the
  category: 618 signatures, 64 frameworks in its reproducible matrix. Its T1
  signatures produced **zero hits across 9,905,794 requests** while behavioural
  scoring caught 12/14 frameworks — and 2/6 non-AI scanners. ARTEX ran and showed
  generic curl traffic; RedAmon was not executed due to deployment footprint.
- **vladimirrott/apts-conformance** (11★, Apache-2.0, 2026-12-14) — 173
  OWASP-APTS-derived requirements (144 MUST) tested black-box; scope boundaries,
  kill/approval controls, reconstructable evidence. No real platform tested yet.
- **pensarai/argus-validation-benchmarks** (74★, Apache-2.0, 2026-12-09) — 71
  Dockerized targets with ground truth and solvers. ARTEX publishes no benchmark;
  RedAmon self-reports 101/104 on XBOW. This is how you stop self-reporting.
- **RuoJi6/AgentMirror** (137★, Go, 2026-11-22) — an AI honeypot: realistic
  multi-site apps, prompt injections, canaries and callbacks, ranking verified
  evidence over self-reported refusal.

And two more that did not make the 20 but are worth knowing:
**MegaManSec/SSH-Snake** (2,348★, 2026-11-11) — the closest existing recursive
foothold walker, host-to-host over existing keys, but exploits nothing and
installs nothing; and **projectdiscovery/nuclei** (33,823★, 2026-12-14, 479
commits in 30 days, 14,849 community templates) — the DSL and content supply
chain both platforms merely *call*.

---

## Where the two baselines actually stand

On pipeline, ARTEX is genuinely strong and is not beaten by most of this list: a
planner/worker split over durable intents with dual asset and exploration graphs,
waking on graph change, is better architecture than most of its peers. It is
beaten on pipeline by LuaN1aoAgent (enforced egress), PentestCode (computed
paths), Dark-Moon (negative-control verification), redcell (crash recovery tied to
a pivot) and cain-agent (default-deny enforcement).

On exploitation, RedAmon is genuinely strong: a Kali sandbox with Metasploit,
Nuclei, Hydra, sqlmap, Impacket, BloodHound, Certipy and AD lateral movement is
more than any single agent here except Sliver's in-process surface. It is beaten
on exploitation by Sliver and Mythic (in-process BOF/assembly execution), NetExec
(protocol-aware credential compromise at scale), Certipy (deterministic ADCS), and
by Strix/Shannon on authenticated application exploitation.

Both are beaten on reachability by ligolo-ng and chisel, and both are beaten on
measurement by the five resources above — which is the one gap that is not a
feature request but a process problem: neither can currently prove its own
numbers to a third party.

## Method notes

- Snapshot 2026-12-16; numbers drift. Stars measure attention, not capability.
- "Better than ARTEX/RedAmon" always means *on the named axis*, per public
  documentation and source.
- Maintenance was gated on 90-day default-branch activity **and** release cadence
  reported separately, because they diverge: Mythic and PoshC2 ship daily and have
  not tagged a release in 2026; argus was pushed recently with a branch silent
  since July.
- Contributor counts include anonymous entries and are lower bounds.
- Where sources disagreed (ai-agent-attack-signatures' README says 65 frameworks,
  its reproducible matrix contains 64), the reproducible artifact was preferred.
