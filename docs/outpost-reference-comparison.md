# Outpost reference comparison and written requirement

This file preserves the understanding that was easy to lose between sessions: the
two PDF reviews are not just background reading, and they are not a benchmark.
They change what the outpost system is required to become.

## Sources

1. Affinito et al., *The evolution of Mirai botnet scans over a six-year period*
   (2023), `1-s2.0-S2214212623002132-main.pdf`.
2. Al-Shurbaji et al., *Deep Learning-Based Intrusion Detection System for
   Detecting IoT Botnet Attacks: A Review* (2025),
   `Deep_Learning-Based_Intrusion_Detection_System_for_Detecting_IoT_Botnet_
   Attacks_A_Review.pdf`.

Mirai, Aisuru, KimWolf, JackSkid, and JDY are **reference points only**. Do not
claim superiority over any of them without evidence. No benchmark is included or
implied here.

## How the PDFs change the requirements

The important comparison is not "our three transports versus their protocols."
The PDFs describe systems that must keep operating: they discover targets,
acquire and maintain footholds, communicate through changing infrastructure,
and produce behavior that defenders can observe and classify.

That changes the target from a collection of working mechanisms into an
**active, authorized operational system**. The unit of work is not a transport
or a one-time discovery call. It is a continuing operational cycle:

1. discover bounded adjacent opportunities under an explicit authorization;
2. request/obtain expansion authorization rather than self-authorizing it;
3. establish a separately identified, credentialed outpost;
4. maintain that outpost and its relay/sibling relationships over time;
5. accept and execute authorized work, preserving operation identity and
   durable results across transport changes and reconnects; and
6. use authorized feedback to adjust the next cycle without exceeding scope,
   budgets, or exposure limits.

The current code implements important pieces of that cycle, but not the whole
cycle. A discovery result is not an installed outpost. A relay is not autonomous
expansion. A transport switch is not traffic mimicry. A quiet interval is not
proof of evasion.

This is a clarification of the existing A–O scope, not a new milestone, module,
or architectural layer.

## Written understanding of the current system

At first glance the repository has three carriers, a commander `outpost` command,
a relay implementation, a systemd installer, and lab evidence. That can look like
a finished autonomous low-detection system. It is narrower than that.

The current implementation is an **operator-authorized, durable outpost
runtime** with:

- one transport-independent work/result protocol;
- three explicitly configured carriers;
- durable acceptance before side effects and result refill after reconnect;
- bounded, explicit-target discovery;
- provisioned relay relationships with per-hop identity;
- no idle beacon loop by default; and
- Linux systemd lifecycle support.

It is not yet an autonomous expansion system, an adaptive traffic-shaping
system, or a production-validated detection-evasion system.

## What is implemented

### Transport diversity and durable identity

- `native_ssh`, `https_application`, and `mutual_tls_direct` are real carriers.
- `transport_order` and `auto_failover` control authorized carrier selection.
- Switching carriers preserves installation ID, generation, credential,
  operation ID, request digest, budgets, and durable results.
- All three carriers are encrypted and authenticated. Encryption is not
  invisibility: endpoints, timing, certificates, flow shape, and host artifacts
  remain observable.

### Indirect coordination

- A relay outpost accepts authenticated downstream SSH connections.
- Core work can be nested through a named relay and delivered over a forwarded
  channel to the downstream outpost.
- Results preserve the original operation ID/request digest and the downstream
  installation identity and nested digest.
- This is authenticated relay/indirection, not an autonomous P2P mesh and not a
  covert third-party channel.

### Bounded discovery and operator-directed expansion

- Discovery uses explicit IP/CIDR targets and ports, bounded by target count,
  port count, probe count, and timeout.
- It does not use broadcast, multicast, ARP sweeps, DNS fallback, or arbitrary
  port ranges.
- It reports reachability and, for port 22, the SSH host key.
- It does not by itself enroll, provision, or nurture a new outpost. Expansion
  remains operator-directed and explicitly authorized.

### Persistence and maintenance

- Acceptance is committed before side effects.
- Terminal results are persisted and refilled after reconnect or carrier change.
- Reconnect does not blindly re-execute non-idempotent work.
- The Linux service survives process restart and reboot.
- The relay relationship and downstream identity survived the verified two-hop
  scenario.

### Contact discipline

- Contact occurs for forced work, refill, recovery, or a recorded wake.
- There is no idle beacon loop.
- Retry windows and retry caps bound autonomous attempts.
- Pause/wake is durable.
- Cadence is deterministic/operator-configured. It is not adaptive.

## Remaining gaps

Only these gaps should be carried forward unless new work is explicitly added.

1. **Adaptive evasion is a gap.** No mechanism measures a legitimate-traffic
   baseline and adapts timing, padding, cadence, protocol shape, or behavior to
   it. Jitter alone would not close this gap.
2. **Autonomous expansion is a gap.** Bounded discovery exists, but discovered
   hosts are not autonomously enrolled, provisioned, and nurtured into new
   outposts. Current expansion is operator-directed and explicitly authorized.
3. **Production-sensor evidence is a gap.** Evidence comes from disposable
   Linux VMs and test/loopback observation. No production sensor, external EDR,
   or production network has validated the exposure claims.

## What the PDFs contribute

The Mirai paper focuses on:

- TCP SYN scan behavior;
- the `TCP.seq == IP.dst` signature;
- source-host and probe counts;
- destination-port distributions, especially Telnet 23/2323 and SSH 22; and
- changes in scanning behavior across variants and time.

The IDS review focuses on:

- packet, flow, graph, and statistical features;
- packet size, inter-transmission time, and packet counts;
- protocol behavior, including DNS, HTTP, and MQTT;
- source/destination relationships and peer-discovery patterns; and
- machine-learning/deep-learning classification.

Together they change the requirement: the outpost must be designed as a
continuing operational actor, and its exposure must be evaluated using
behavioral and protocol features. Standard protocols and quiet scheduling can
reduce unnecessary exposure, but they do not establish that traffic blends into
a legitimate baseline.

## Verification watermark

These criteria were recovered from the earlier plan. They are not a new
benchmark and must not be replaced with a synthetic score.

Before claiming detection resistance or "stealth" for an exact
scenario/carrier/platform, provide:

1. **Positive sensor controls.** The configured sensors must detect known
   canaries. Zero alerts with unvalidated collection is `not_measured`.
2. **Passive-baseline delta.** Record per-destination connection counts,
   request counts, bytes, distinct destination/service pairs, burst rate,
   connection lifetime, timing distribution, and failures against an approved
   native-protocol baseline.
3. **Application and identity controls.** Include known request, authentication
   failure, and unexpected protocol/port canaries where those controls apply.
4. **Host-artifact accounting.** Record services, processes, listeners, files,
   credentials, logs, and residue. No unexplained artifacts.
5. **Independent review.** Someone who did not implement the carrier reviews
   the clean deployment and captured telemetry.
6. **Explicit uncertainty.** Report per-scenario coverage and gaps. Do not use
   an aggregate "stealth score" to hide missing measurements.

Existing functional evidence remains valid for what it covers: 217 tests, the
single-VM lifecycle with real reboot and all three carriers, and the two-hop
relay proof returning `two-hop-ok`. That evidence does not satisfy the
production-sensor or adaptive-evasion criteria above.
