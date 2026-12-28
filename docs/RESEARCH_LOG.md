# RESEARCH LOG

A dated notebook of the work as it was actually done: what was tried, what
went wrong, what was measured, how it was resolved, and the arithmetic
behind any number that is quoted. It exists so that a paper can be written
from records rather than from memory.

How this file relates to the others:

- `KNOWN_FAILURES.md` holds each defect in full (KF-n). This log cites it.
- `DECISIONS.md` holds each design decision (ADR-n). This log cites it.
- `CURRENT_STATE.md` says what is true now. This log says how it became so.
- `docs/evidence/` holds the raw artifacts. Numbers here are traceable to
  a file there, or to a command shown in the entry.

Rules for entries: newest last; every claim carries a status from
AGENTS.md §4; a number without a source is not written down; a result
that disproved something stays in the log.

---

## 2026-12-26 — V2-TEL-01, macOS in-kernel telemetry: runs 2 to 6

**Question.** Can a kernel-emitted stream on macOS bind a process identity
to an outbound connection at the moment of the connect, so that a process
which connects and exits within milliseconds is still attributed? On
Linux, V2-REL-01 measured that 37 of 54 process starts could not be
enriched from `/proc` before the process was gone.

**Method.** BSM kernel audit read from `/dev/auditpipe` (ADR-062). A
root-only probe on the reference Mac (REF-MAC, Darwin 27.2, arm64),
run by hand, each run preserved as `docs/evidence/v2-tel-01-refmac-probe-run*.json`.

**What went wrong, in order.** Each row is a run that read no usable
records, and the single cause that run isolated.

| Run | Symptom | Cause found | Record |
|---|---|---|---|
| 1 | `A_SETCOND` succeeded, condition still `AUC_NOAUDIT` | the condition follows the trail vnode, not the call | KF-113 |
| 2 | `auditctl` → `ENOENT` | the kernel opens the trail without `O_CREAT`; the file must exist | KF-115, KF-116 |
| 3 | auditing on, 0 records inserted, sensor still attested completeness | wrong statistics ioctl numbers; no liveness condition in the attestation | KF-117, KF-118, KF-119 |
| 4 | 14 inserted, 0 of 20 attributed | the kernel's event-to-class table is empty without `auditd` | KF-120 |
| 5 | 141 inserted, 2 decoded | per-process mask was 0; then an undecoded token (`AUT_DATA`) ended every read | KF-121, KF-122, KF-125 |
| 6 | 147 of 147 decoded, 20 of 20 attributed | — | below |

Runs 3 to 5 used the same workload as run 6 and attributed nothing. They
are the negative controls for run 6: the measurement can fail, and did,
three times for three different reasons.

**Result of run 6** (`VERIFIED`, one host, loopback):
147 records inserted by the kernel, 147 read, 0 dropped, 0 undecodable;
20 of 20 short-lived programs and one long-lived program attributed, each
from a single kernel record.

**Two defects the successful run exposed.** Both had passing tests,
because the test shared the code's assumption.

- Connect outcome. The kernel writes BSM error numbers, not Darwin's:
  a refused connect carried 146, not 61; a non-blocking connect carried
  150, not 36. Every outcome had been reading "other error" (KF-124).
- IPv6 port. `AUT_SOCKINET128` carries the port byte-reversed on this
  architecture: 61227 = `0xEF2B` arrived as `0x2BEF` = 11247 (KF-107).

**Arithmetic: what 20 of 20 does and does not show.**

Let *p* be the probability that a short-lived connecting process is *not*
attributed. Observing 0 misses in *n* independent trials, the one-sided
95% upper confidence bound on *p* solves (1 − *p*)ⁿ = 0.05:

    p_upper = 1 − 0.05^(1/n)

    n = 20   →  p_upper = 1 − 0.05^(1/20) = 0.139      (rule of three: 3/20 = 0.15)

So run 6 supports "the miss rate is below about 14%", not "the miss rate
is zero". The sample needed for a given bound is n ≥ ln 0.05 / ln(1 − u):

    u = 5%    →  n ≥ 59
    u = 1%    →  n ≥ 299
    u = 0.1%  →  n ≥ 2995

**Consequence:** the confirming run uses at least 299 short-lived
processes, so that a clean result bounds the miss rate below 1%.

For the Linux baseline, 37 unattributed of 54 is 68.5%, with a 95% Wilson
interval of 55.3% to 79.3%:

    centre = (p̂ + z²/2n) / (1 + z²/n),  half = z·√(p̂(1−p̂)/n + z²/4n²) / (1 + z²/n),  z = 1.96

A one-sided Fisher exact test of 0/20 misses against 37/54 gives
p ≈ 2.7 × 10⁻⁸. **This is not a controlled comparison** and must not be
reported as one: different operating systems, different sensors,
different workloads, different days. It shows the two numbers are not
plausibly the same quantity; it does not measure how much better one
mechanism is than the other.

**Limits.** One machine. Loopback only. The sensor ran as root inside the
probe. The corrected decoders (outcome numbering, IPv6 port) have not
been re-measured on the device. Capability status: `NOT_RUN`.

---

## 2026-12-26 — the broker provisions auditing and hands over a descriptor (ADR-065)

**Problem.** Everything that made records flow in run 6 lived in the lab
probe. The product's sensor cannot open the audit device as the core's
uid, so the measured capability was one the product could not use.

**What was built.**

| Piece | File | Role |
|---|---|---|
| System calls only | `response/audit_darwin.py` | `auditon`, `auditctl`, pid list via libSystem; no decisions; the one new `ctypes` user |
| Decisions | `response/audit_provisioning.py` | snapshot, refusals, ordered steps with read-back, undo, crash recovery, mask sweeps, trail rotation |
| Stream interface | `response/telemetry.py` | what the broker needs from any platform's stream |
| Descriptor passing | `response/ipc.py` | `SCM_RIGHTS` send; a reader that closes whatever arrives |
| Grant | `response/broker.py` | separate caller list, rate limit, one descriptor per grant |
| Core side | `response/client.py` | accepts exactly one read-only descriptor or refuses |

**The property provisioning is tested for.** Let *H* be the host's audit
configuration (condition, policy, kernel mask, event classes, per-process
masks), *P* provisioning and *R* restore. The requirement is not "*P*
works" but a statement about every state *P* can leave behind:

1. *Identity:* R(P(H)) = H for every reachable H.
2. *Atomicity under refusal:* if the kernel refuses call *k* of the *N*
   calls *P* makes, the host ends at *H* — for **every** *k* in 0…N−1,
   not for a sample of them.
3. *Recovery:* if the process is killed at call *k*, a new process
   started on the same state directory restores *H* — again for every *k*.
4. *Honest failure:* if the kernel refuses the undo as well, the result
   names what was not undone and the restore record stays on disk.
5. *Invariant:* no call on any path writes `AUDIT_AHLT`.

*N* is small (a few dozen calls), so 2 and 3 are checked exhaustively
rather than sampled. Property 1 is checked over 200 generated hosts,
property 5 over 150 generated runs with injected faults (seeded `random`,
seeds 6501–6503).

**Issue found while building: descriptors leak into a process that only
calls `recv` (KF-127).** I had written in ADR-065 that the broker "reads
with `recv`, so rights a caller attaches are discarded by the kernel".
That was an assumption, and on Darwin it is false. Measured on Darwin 27.2:

| Receive call | Descriptors sent | Installed in the receiver | Numbers returned to it |
|---|---|---|---|
| `recv(5)` | 8 | 8 | none |
| `recvmsg`, no control buffer | 8 | 8 | none |
| `recvmsg`, room for 2 | 8 | 8 | 1 message, `MSG_CTRUNC` |
| `recvmsg`, room for 8 | 8 | 8 | 8 |
| `recvmsg`, room for 1024 | 254 | 254 | 254 |

The kernel installs every attached descriptor in the receiving process
whether or not the receiver made room to be told about them. A receiver
that is not told their numbers cannot close them. They survive the
socket being closed.

*Why it matters.* The broker is the privileged process and the caller is
the component assumed compromised. A caller could attach 254 descriptors
to each request and exhaust the broker's descriptor table. A broker that
cannot open a file cannot expire a restriction, which is the failure the
design exists to prevent: a temporary restriction becoming permanent.
This predates today's work — the broker has always read with `recv`.

*Further measurements that shaped the fix.*

- At most 254 descriptors fit in one message on this kernel (255 is
  refused with `EINVAL`).
- A read never spans two messages that each carry rights: three queued
  sends of 100 descriptors were delivered by three separate reads.
- Rights still unread when the connection closes are disposed of by the
  kernel: 200 sent, receiver closed without reading, 0 left open.

*Fix.* Every read, on both sides, offers room for 1024 descriptors
(more than four times what one read can deliver), collects whatever
arrives, and closes it. The broker accepts none: a request that carried
any is refused. Bound: 254 ≤ 1024, checked by a test that asks the
running kernel for its limit, so the margin cannot silently disappear.

*How the test was kept honest.* The first two tests I wrote for this
asserted the wrong belief (that nothing arrives) and failed. They were
replaced, and a control test was added that performs a plain `recv` and
asserts that 8 descriptors *do* leak on this kernel — so the tests beside
it are known to be exercising something real.

**Issue found: a boolean passed the schema-version check (KF-128).**
`True == 1` in Python and JSON `true` decodes to `True`, so
`"schema_version": true` was accepted as version 1 on every message
type. Found because a parametrised test included `True` and was being
skipped by its own `==` comparison. Fixed with a type-exact check;
harmless in effect, but a version check that accepts the wrong type is
not one to extend.

**Issue found: a burst of connections is refused at `connect`.** Not a
defect — the listen backlog is bounded on purpose — but a test assumed
otherwise. The test now waits for room.

**Status.** Offline: unit, property (seeded), exhaustive fault injection,
exhaustive crash/recovery, and real-kernel negative controls as an
unprivileged user are run and pass. Mutation results are recorded in
`CURRENT_STATE.md`. **On the device as root: `NOT_RUN`.** Three things in
ADR-065 remain `HYPOTHESIS` until then: that another process's mask can
be set, that the trail is necessary, and what a read-only pipe descriptor
permits by ioctl.

---

## 2026-12-26 — what mutation testing said about the new code, and about the tool

**Method.** `tools/mutate.py` rewrites one comparison, boolean operator
or guard at a time and re-runs the tests. A mutant the tests still pass
is a *survivor*: a change to the logic nothing noticed. Survivors are
listed, never turned into a percentage (ADR-049).

**First measurement of `audit_provisioning.py`.** 72 tests, all passing
on first run. 224 mutants: 159 killed, **65 survived** (KF-129). The
passing suite had said nothing about, among others, any single step of
the undo, any check in `verify()`, or the ownership check on the state
directory.

Three causes, each a pattern worth naming in a paper on test adequacy:

1. *Masking by a later check.* Deleting guard A changed nothing
   observable because check B, further on, raised the same exception
   type. The tests asserted the type and a keyword. In one case the
   keyword (`symlink`) was satisfied by the **name of the test's own
   temporary directory**, which pytest derives from the test's name.
2. *One-sided boundaries.* `>` could become `>=` because only the far
   side of the limit was tested.
3. *Bulk failure paths.* Fault injection at every call index asserted
   "the host is restored or a failure is reported". That is the right
   property and it holds; it does not say *which* failure is reported.

**Response.** For each survivor, one of: a test that kills it; or the
guard removed because nothing depended on it (four redundant guards and
one duplicated check went this way — a guard that cannot be shown to
matter is not a safety measure, it is unexamined code). Eight identical
message-formatting sites were folded into one helper with one test.

**Second measurement.** 206 mutants: 205 killed, 1 survived (the pruning
of remembered pids, whose test had an extra sweep that repaired the
mutant's damage). Test corrected; third measurement recorded in
`CURRENT_STATE.md`.

**The tool failed twice while doing this (KF-130).** A mutant that
removed an end-of-stream check made a reader spin; one that removed a
size check made a writer block on a peer that never reads. The tool had
a ten-minute limit per mutant and no handler for it expiring, so it
exited with a traceback after judging 5 of about 50 mutants. Fixed: a
hang is recorded as `HUNG`, apart from kills, and the run continues.
The observation that generalises: *a hang is the weakest possible
detection* — the defect was noticed only because a run never ended —
and both tests were given deadlines so the same mutants now fail an
assertion in seconds.

**A defect mutation testing could not have found (KF-131).** Rereading
the change by hand found that the broker's SIGTERM handler would, after
ADR-065, wait on a lock that the interrupted main thread might itself
hold — leaving the broker unable to exit and kernel auditing switched
on. No mutant corresponds to "this code is correct but must not be
called from here". Recorded as a limit of the method: mutation testing
measures whether tests notice changes to the code that exists; it says
nothing about a hazard that lives in *where* correct code is called.

**Two pre-existing guards in the core's client had no test.** Mutating
`client.py` showed that the check that an unknown `decision` is never
read as containment, and the check that "enforcement unavailable"
outranks an `allow`, could each be deleted unnoticed. Without the first,
a response of `{"decision": "maybe", "state": "applied"}` would have
been reported as an applied restriction. 28 cases now cover both.

**Tally of defects found on 2026-12-26 while building one feature.**

| Record | Where | Found by |
|---|---|---|
| KF-127 descriptor leak into the privileged process | pre-existing | a test of my own wrong assumption |
| KF-128 boolean accepted as schema version | pre-existing | a parametrised test that was skipping itself |
| KF-129 65 undetected mutants | new code's tests | mutation testing |
| KF-130 tool crash on a hung mutant | tooling | the tool crashing |
| KF-131 deadlock in the signal handler | new code | rereading |
| two untested client guards | pre-existing | mutation testing |

None was found by the new tests passing.

---

## 2026-12-26 — external context for the paper: what was checked and what it supports

The owner supplied a comparison with published findings and with four
existing tools, and asked for recent AI-enabled attacks to be checked.
Each claim was looked up; sources and limits are in
`RESEARCH_LEDGER.md` (R-006 to R-014). Nothing here was taken on trust
and several items could only be confirmed in part.

**The three headline figures.**

| Claim as supplied | Result | What must accompany it in print |
|---|---|---|
| 31% of breaches in Verizon's 2026 dataset began with vulnerability exploitation | Confirmed from Verizon's announcement and trade press (R-006) | It is the share of *initial access vectors*. Annulon does nothing at that stage. |
| 22 seconds median between initial access and hand-off (Mandiant) | Confirmed (R-007) | It describes the 9% of 2025 investigations that showed a hand-off at all. Quoted without that, it overstates. |
| Automated response aligns with NIST SP 800-61 Rev. 3 | Only the document's existence, status and structure confirmed (R-008) | `REPORTED`. The text has not been read; the sentence cannot be written as verified. |

**The product comparison.** Each "existing strength" was confirmed
against the tool's own documentation (R-009 to R-011; systemd's
`IPAddressDeny` is used in this repository's own unit files). The
comparison's closing sentence is the correct one and is adopted as the
project's position:

> Annulon has a plausible differentiator. Its superiority over these
> alternatives has yet to be measured.

No measurement in this repository compares Annulon with any of the four.
Three of the claimed opportunities are also weaker than they look once
today's findings are counted:

- "Evidence-aware response" — under deliberate overload the sensor saw
  25 of 4,000 connections. It reported the loss honestly, which is the
  differentiator; it did not see the traffic.
- "Restricted, independently authorized containment" — in the only Linux
  demonstration, core and broker both ran as root (KF-132), so the
  independence is demonstrated in tests and on macOS IPC, not in that
  deployment.
- "Context-dependent temporary restrictions" — expiry depends on the
  broker staying up (KF-136); Wazuh's stateful responses have the same
  dependency on their agent, so this is parity, not an advantage.

**AI-enabled attacks, as far as they could be established.**

| What | Confidence | Source |
|---|---|---|
| An AI agent performed most of an espionage campaign against about 30 targets (Nov 2025) | Primary vendor report, not independently verified | R-012 |
| Malware that calls a language model at run time to generate its code (several families, 2025–2026) | Primary vendor reports, read only in summary | R-013 |
| PromptLock "AI ransomware" (Aug 2025) | Confirmed as an academic proof of concept, **not** an in-the-wild attack | R-013 |
| Multiple autonomous-agent intrusion campaigns in 2026; lateral movement in about 20 minutes | Search summaries of vendor reports that partly disagree | R-014 — do not cite without reading the originals |

**What this implies for the design — stated as hypotheses, none tested.**

1. *The outbound call is the stable signal.* Malware that regenerates
   its own code defeats signatures, but it still has to reach a model
   endpoint (or a local model server) from some process. A per-workload
   egress allow-list flags a service account contacting a destination it
   has no business contacting, whatever the payload. This is what
   `EGRESS_POLICY_DETECTION` already does. It has never been run against
   such a sample. `HYPOTHESIS`.
2. *An agent's reconnaissance is fast and wide.* Many refused or failed
   connects from one process tree in a short time is a behavioural
   signature a human operator rarely produces. The macOS tier now
   reports refused connects correctly (KF-124). No detector uses this.
   `NOT_IMPLEMENTED`.
3. *Seconds matter only if the response is measured in seconds.* The
   time from the offending connect to the restriction taking effect has
   not been measured as a distribution on any profile. This is a metric
   the paper needs and the project does not have. `NOT_RUN`.
4. *Agents are credulous.* The one primary report notes the model
   hallucinating credentials and overstating what it found. Decoys
   (ADR-063) may therefore be unusually effective against an autonomous
   attacker. No evidence for or against. `HYPOTHESIS`.
5. *Scope.* With exploitation the leading entry vector, a tool that acts
   after entry must say so plainly. Annulon limits what a compromise can
   do next; it does not prevent the compromise.

---

## 2026-12-26 — the descriptor leak, measured on the second platform

The external review pointed out that KF-127 was measured on Darwin while
the 256-descriptor limit I had paired it with belongs to the Linux
service unit. It was right, and the measurement it asked for changed the
picture. Same script, both kernels:

| receive call | Darwin 27.2 arm64: left open in receiver | Linux 6.8.0 arm64: left open in receiver |
|---|---|---|
| `recv`, 8 descriptors attached | 8 | 0 |
| `recvmsg`, no control buffer | 8 | 0 |
| `recvmsg`, room for 2 of 8 | 8 (1 reported) | 2 (2 reported) |
| most descriptors in one message | 254 | 253 |

The two kernels implement opposite policies for rights the receiver
made no room for: Darwin installs them and tells nobody; Linux closes
them and sets a flag. Consequences:

- The original broker was exposed on Darwin and never on Linux.
- My fix — "always make room for everything, then close it" — is right
  for Darwin and slightly harmful on Linux, where it causes up to 253
  descriptors to be installed for an instant that the old code would
  never have received. With the unit's limit of 256 that is a transient
  full table in the privileged process.
- The corrected rule is per platform (room only for what is expected on
  Linux; room for everything on Darwin and on unmeasured platforms).

Arithmetic for the Linux transient under the old fix: the unit allows
256 descriptors; a broker at rest holds on the order of ten; 253 more
does not fit, so the kernel would have truncated the delivery and the
table would have been full until the close — during which the expiry
thread could not have opened a pipe to the firewall tool. One tick of
the sweeper, not a lasting outage; removed all the same.

This is the second time today that a fix was correct against the
evidence I had and wrong against evidence I had not collected. Both
times the missing evidence was a measurement on a platform other than
the one I was sitting at.

---

## 2026-12-26 — the external review, worked through

Seven findings, all accurate when checked against the code (KF-132 to
KF-136, plus two already on record). What was done and what it shows:

| # | Action | Evidence produced | Still open |
|---|---|---|---|
| 05 config | strict typed readers for every flag and number in both entry points | 99 tests; reverting the fix fails 16 of them; reader mutation 23 of 23 killed | string settings still pass through `str()` |
| 06 prober | five distinct answers; verdict and exit status computed | REF-VM run `VERIFIED`; controls: listening → `OPEN`, closed → `REFUSED`, unroutable → `TIMEOUT`, no command → `PROBE_ERROR` | failing verdict branches never produced by a real run |
| 04 unit | `ExecStart` corrected; test ties units to declared entry points | test passes | unit never started under systemd |
| KF-127 scope | measured on the second platform; reader made per-platform | 200 floods at a 256-descriptor limit on each kernel: none accepted, none left open | — |
| 07 expiry | ADR-066 written | none | implementation and the outage-past-deadline run |
| 01 privileges | evidence now states separation was not exercised | the re-run artifact carries the field | an unprivileged core on Linux |
| 02, 03 | none today | — | both |

**A point for the paper's methodology section.** The prober control
table has a row that matters more than it looks: an unroutable address
and a firewall drop both produce a timeout. A containment experiment
whose only observation is "the connection timed out" cannot tell its
own success from a routing fault. The discriminating observation is a
second process, not subject to the restriction, reaching the same
address and port at the same moment. The original script had that
control; what it lacked was a verdict that *required* it.

**Count for the day.** Thirteen defects or evidence gaps recorded
(KF-127 to KF-136, the two untested client guards, the mutation tool's
anchored-pattern catch in my own code). Three were in code written
today, six predated it, four were in tests, tooling or lab scripts. Of
the thirteen, the passing of a newly written test found none.

---

## 2026-12-26 — expiry that survives the broker (ADR-066, KF-136)

**Question.** If the privileged broker is down when a restriction's
deadline passes, does the restriction end?

**Before.** No. The deadline was a number in a rule comment that only
the broker read.

**Feasibility, measured before any code.** On the VM's kernel, a set
element with a 6-second timeout blocked a uid, left another uid
unaffected, and was gone ten seconds later with no process having
touched the packet filter. Element comments were accepted.

**Design that fell out of the constraints.** One shared set of uids
cannot represent two restrictions on the same uid with different
destinations or deadlines. One set per action can, and leaves the
ownership rule (a rule is ours only if its comment proves it) untouched.

**Experiment.** Treatment: a process applies an 8-second restriction
through the product's backend and exits; from then on no process of
ours exists. Control: the same restriction written the previous way.
Observation in both arms is an independent prober, once a second, with
a second uid probing the same address and port as the liveness control.

| seconds after the watch began | 1.6 | 4.1 | 6.7 | 7.7 | 8.8 | … | 14.0 |
|---|---|---|---|---|---|---|---|
| treatment, workload | timeout | timeout | timeout | open | open | open | open |

| seconds after the watch began | 1.6 | 4.1 | 6.7 | 9.2 | 11.8 | 14.3 |
|---|---|---|---|---|---|---|
| control, workload | timeout | timeout | timeout | timeout | timeout | timeout |

**Corrected 2026-12-27** (raised by Codex's review; checked against
the artifact). The times above are measured from when the watch began,
and the watch began only after the restriction was applied and a first
reading was taken. The artifact records no timestamp for the apply
relative to the watch: `treatment.apply` says "kernel-held deadline in
7s" and `treatment.first_open_sample_at_seconds` is 7.7, on different
clocks with no link between them. What this paragraph used to say —
that 7.7 s was past the deadline "measured from application" — was an
estimate of the gap ("roughly two to three seconds"), not a
measurement. What the run does establish: access was blocked while
the restriction held, returned with no Annulon process running, and
stayed blocked in the control. It does **not** establish when, relative
to the grant, access returned, or how close that was to the deadline.
That needs apply and probe times on one clock; `NOT_RUN`.

**What the control is for.** Without it, "access came back" could mean
the rule never worked, or something else removed it. The control arm
used the same host, service, prober and duration, and stayed blocked.
The difference between the arms is the mechanism and nothing else.

**Limits.** One kernel, one architecture, one run of each arm. A sample
of one says the mechanism works here; it says nothing about how often
it would fail.

**Side result: mutation on a module nobody had measured.** The
enforcement backend had 30 surviving mutants against its own tests,
including the removal of the destination and port matches — which would
turn a narrow restriction into a block on everything the uid sends.
The code was right; the tests would not have noticed it going wrong.

## 2026-12-26 — first root run of the macOS device verifier (REF-MAC)

**Command (owner, as root):**
`sudo python3 development/infra/lab/refmac_broker_verify.py`
**Artifact:** `docs/evidence/v2-tel-01-refmac-broker-verify-run1.json`
(Darwin 27.2.0, arm64; started 17:10:29Z, finished 17:10:43Z).

**Result as printed:** 21 of 21 `VERIFIED`. **Result as it stands after
reading the artifact:** 20 `VERIFIED`, 1 `NOT_RUN` (KF-138 — a prober
that crashed was scored as a refusal).

**Measurements that hold, with their source keys.**

| Question | Measured | Key |
|---|---|---|
| Core uid without the broker | open device `EACCES`; `auditon` get/set `EPERM` ×4 | `unprivileged_controls` |
| Kernel before / during / after stop | condition 2 → 1 → 2; kernel mask `[0,0]` → `[384,384]` → `[0,0]`; policy 1 → 5 → 1 | `kernel_before`, `kernel_while_provisioned`, `kernel_after_stop` |
| Halt-on-failure bit | policy 5 = `CNT` (1) + `ARGV` (4); bit 2 clear | same |
| A process the broker did not start | bystander mask `[384,384]` | `kernel_while_provisioned.process_masks` |
| First sweep | 729 processes seen, 729 selected, 0 refused | `broker_telemetry_status.last_sweep` |
| Descriptor | access mode 0 (read-only); `write` → `EBADF`; `auditon` → `EPERM`; opening the device directly → `EACCES` | `core` |
| Short-lived processes | 300 connected, 300 attributed, 0 missed, 0 wrong destination | `attribution` |
| Refused connect | 3 of 3 reported `refused` (children saw errno 61) | `refused_connect` |
| IPv6 port | 3 of 3 reported the listener's port | `ipv6_connect` |
| Kernel loss | drops 0, truncates 0, 2489 inserted, queue limit 1024 | `sensor.kernel_stats` |
| After SIGKILL | auditing still on; state file and one trail present | `kernel_after_kill`, `state_dir_after_kill` |
| Next broker | restored from the state file; kernel equal to `kernel_before` | `broker_after_recovery`, `kernel_after_recovery` |

**Arithmetic.** With 0 misses in n = 300 independent trials, the
one-sided 95% upper bound on the miss rate is 1 − 0.05^(1/300) =
0.00994, i.e. below 1%. "Independent" is an assumption: all 300 were
spawned by one parent in one 14-second run on an idle machine. It
bounds the miss rate under those conditions, not under load. Compare
the Linux fallback tier's 37 of 54 unenriched (review finding 02) —
different mechanism, different host, not a controlled comparison.

**ADR-065 hypotheses, against this run.**
1. *A process already running, not descended from the broker, is
   attributed once swept* — supported: bystander mask set, and its 300
   children attributed.
2. *Stopping restores the host exactly* — supported: snapshots equal,
   state directory empty.
3. *A killed broker is recoverable by the next one* — supported.
One run each. None is a rate.

**Something the run showed that was not a question.** The read-only
descriptor accepts the pipe's own preselection ioctl
(`ioctl_set_preselect_on_readonly_fd: OK`). The holder cannot change
host audit state (`auditon` → `EPERM`) but can change what its own pipe
selects. That is local to the descriptor and is what lets the sensor
narrow its stream; it also means "read-only" describes the data
direction, not the control surface. Recorded, not yet assessed against
ADR-065's threat model.

**Problem and resolution.** See KF-138. The lesson for the paper's
method section: the verifier's own negative paths need a control. Each
"must be refused" question now distinguishes *refused by the party
under test* from *never asked*, and a regression test replays the
recorded crash.

**Not run.** The corrected stranger role as root; the whole verifier a
second time; anything under load; anything on another macOS version or
on Intel.

## 2026-12-26 — second root run of the macOS device verifier; adapter promoted

**Command (owner, as root):** the same as run 1, on the verifier as
corrected in commit `41c781e`.
**Artifact:** `docs/evidence/v2-tel-01-refmac-broker-verify.json`
(Darwin 27.2.0, arm64; started 17:25:58Z, finished 17:26:13Z; exit 0).

**Result:** 22 of 22 `VERIFIED`, no traceback. Checked against the
artifact's measurements and not the printed lines, because run 1's
printed lines were wrong once.

| Question | Run 1 | Run 2 | Key (run 2) |
|---|---|---|---|
| Unknown uid, inside the socket group | prober crashed | `connect OK`, `granted false`, `unauthorized_caller` | `stranger_in_socket_group` |
| Unknown uid, outside the socket group | not asked | `connect EACCES` | `stranger_outside_socket_group` |
| Connections before the descriptor | 0 reported; how many were made was not recorded | 5 made, 5 connected, 0 reported | `early_connections` |
| Short-lived processes attributed | 300 of 300 | 300 of 300 | `attribution` |
| Wrong destination | 0 | 0 | `attribution` |
| Kernel drops / truncations | 0 / 0 of 2489 inserted | 0 / 0 of 2513 inserted | `sensor.kernel_stats` |
| First sweep, processes selected / refused | 729 / 0 | 713 / 0 | `broker_telemetry_status.last_sweep` |
| Kernel state after stop equals before | yes | yes | `kernel_after_stop` |
| Kernel state after kill + recovery equals before | yes | yes | `kernel_after_recovery` |

**Arithmetic.** Each run alone: 0 misses in 300 → upper 95% bound
1 − 0.05^(1/300) = 0.994%. Pooled, 0 in 600 → 1 − 0.05^(1/600) =
0.498%. Pooling assumes the two runs sample the same conditions; they
were 15 minutes apart on the same idle machine, so the pooled figure
describes that machine idle and nothing wider. The paper should quote
the per-run bound and state the pooled one as conditional.

**What was promoted, and on what.** `NETWORK_TELEMETRY_INKERNEL`:
adapter `darwin` `NOT_RUN` → `VERIFIED`; capability `NOT_RUN` →
`SUPPORTED` for profile `REF-MAC` only. Linux and Windows remain
`NOT_IMPLEMENTED`. The claim rests on run 2 because it is the only run
in which every answer came from a measurement.

**A governance change needed to make the claim checkable.**
`tools/verify_all.py` compares each claimed profile with what the cited
artifact says it ran on, and had no way to recognise REF-MAC: a Darwin
kernel string is a bare version number. It now reads a top-level
`profile` string. Tests hold the other direction: a kernel version
alone names no profile, the name is not read from nested fields or
notes, and a Mac artifact cannot carry a Linux profile claim.

**Not measured — the list a reviewer should ask about.** Any load (the
Linux overload result, 25 of 4,000, has no macOS counterpart); a
process forked between two sweeps and exiting before the next one;
trail rotation on the device; another macOS version; Intel; a
non-loopback destination; behaviour when another audit consumer is
already active (the broker refuses, tested offline only). The
read-only descriptor's preselection ioctl (`OK` in both runs) is
measured and unassessed.

## 2026-12-26 — MININET-PORTABLE, local packet capture without a VM

**Scope.** The user required a native process on macOS and Windows.
Upstream Mininet depends on Linux network namespaces. The standalone
[Rust lab](../development/infra/local/netlab/README.md) uses smoltcp
for Ethernet and IPv4 traffic and pcap-file for serialization. No product
entry point imports it. The gateway now accepts Cargo and CI has a
separate native runner matrix.

**VERIFIED on macOS arm64.** In `development/infra/local/netlab`, the
initial `--topo tree,2,2 --run pingall` produced zero replies in 4 × 3
directed pairs. The workflow tests failed with exit 101. Enabling the
stack's `auto-icmp-echo-reply` feature restored all 12 replies. The
following checks were repeated on top of `4f902e9`, each with exit 0.

```text
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo run --release --locked -- --topo linear,4 --run demo --run stats
```

The suite covers 3 unit, 4 capture and 5 workflow cases. The demo sent
63 host frames. The destination link admitted 62 and dropped one during
the deliberate interruption. The first ping, UDP delivery, 65,536-byte TCP
stream, timeout and recovery took 21 + 6 + 50 + 2,000 + 11 = 2,088 virtual
ms. The earlier run with `--capture Annulon-netlab.pcap` wrote 69,982
bytes locally. The capture tests decode counts on both sides of a cut.

**VERIFIED build only.** After the missing Windows standard library
stopped an initial check (E0463), building it from local Rust sources
enabled the Windows MSVC type check and Windows GNU x64 cross-build.
Intel macOS and GNU/Linux x64 builds also exited 0. The Linux linker
warned of a missing target library search directory. The resulting ELF
imports were inspected locally. **NOT_RUN** on those three platforms.
No in-kernel telemetry, host takeover or controller claim follows.

## 2026-12-27 — an unprivileged core on Linux (KF-132, ADR-067)

**Question.** Review finding 01: every Linux run had started the agent
as root, so the claim "a compromised core gains no privileged
execution" had never been exercised by a Linux deployment. Can the
agent run the whole chain with no privilege, and can that be shown to
fail if it is not true?

**Step 1 — measure the kernel before designing.** A throwaway probe in
REF-VM (kernel 6.8.0-147, aarch64): root opens `trace_pipe` in a private
tracefs instance, passes the descriptor over `SCM_RIGHTS` to a child
that has dropped to uid 65534, and the child tries everything.

| Attempt as uid 65534 | Result |
|---|---|
| read events through the passed descriptor | 2 events |
| write / `fchmod` the descriptor | `EBADF` / `EPERM` |
| reopen it through `/proc/self/fd`, read-write or read-only | `EACCES` |
| open `trace_pipe`, list the instance, read `stats`, write `enable` | `EACCES` ×4 |
| bind the netlink process connector and receive | bind OK, 3 events |
| (root) `rmdir` the instance while the reader holds the pipe | `EBUSY`; OK after close |

Two design consequences: the process connector does not need the broker
on this kernel, and loss counters (`per_cpu/*/stats`) are unreadable to
the core, so the broker has to relay them.

**Step 2 — design.** ADR-067. The one rule that mattered most: when the
core cannot get loss counters, loss is *unknown*, and unknown is never
zero. `LossCounters` gained `known`; `lossless` is `known and total ==
0`; a liveness probe is `clean` only if loss was known before and after
it. Without that, a broker outage would have read as a lossless stream
and the agent would have gone on attesting complete observation.

**Step 3 — first run on the kernel: REFUTED.** 11 of 12 answers
verified, including the chain itself, and one refuted: the old agent,
run unprivileged, died on a Python traceback instead of refusing
cleanly (KF-140). Kept as
`docs/evidence/kf-132-refvm-separated-chain-run1-refuted.json`. A
verifier that had only checked the new path would not have found it.

**Step 4 — second run: VERIFIED, then a control.** With the broker
configured as the units shipped (no `socket_group`), the same script
came out `INCONCLUSIVE`: the agent could not reach the socket. That is
KF-139 — the shipped units could never have worked together — shown on
a kernel rather than argued.

**Step 5 — the model found a bug the kernel runs had missed.** Writing
offline tests against a directory tree standing in for tracefs, a
buffer size written as `512` over `1408` read back `5128`: the write
did not truncate. The same missing flag meant `trace` was never
emptied on adoption (KF-141). Both kernel runs had passed because
neither restarted a broker over a dirty buffer. This is the argument
for keeping both kinds of test: the kernel run proves the mechanism,
the model reaches states the kernel will not stage on request, and
each caught something the other did not.

**Step 6 — crash recovery on the kernel, with its control.**

| Arm | Stale pids put in the buffer after the kill | Of those, delivered to the core by the next broker | Verdict |
|---|---|---|---|
| fix in place | 5 (40 buffered lines) | 0 | `VERIFIED` |
| truncating open removed | 5 (42 buffered lines) | 5 | `REFUTED` |

Artifacts: `kf-132-refvm-separated-chain.json` and
`kf-141-refvm-stale-buffer-control.json`. n = 1 per arm; the effect is
all-or-nothing by mechanism (the buffer is emptied or it is not), which
is why a single pair is informative here where it would not be for a
rate.

**Final run, as recorded** (`kf-132-refvm-separated-chain.json`,
started 2026-12-26T20:21:22Z by the VM's clock). This is the fourth
run. The third (19:32:50Z, kept as
`kf-132-refvm-separated-chain-run3-no-recovered-bystander.json`) was
also `VERIFIED`, but Codex's review pointed out it never probed the
bystander after recovery, so a release that freed the workload and left
someone else blocked would have passed. The reading was added, the
verdict now requires it (a record without it is `NOT_RUN`), and the
run was repeated.

| Measurement | Value |
|---|---|
| Agent uid / gid / supplementary groups | 59001 / 59001 / none |
| Agent capabilities (Inh, Prm, Eff, Bnd, Amb) | all `0000000000000000`; `NoNewPrivs` 1 |
| Tracing files the agent held | 1: the instance's `trace_pipe` |
| Core uid by itself on tracefs (5 operations) | `EACCES` ×5 |
| Core uid running `nft add table` | exit 1, "Operation not permitted" |
| Unknown uid, inside the socket group | reached the socket; `unauthorized_caller` for descriptor and counters |
| Unknown uid, outside it | `EACCES` at connect |
| Traffic: baseline (workload, bystander) | OPEN, OPEN |
| Traffic: contained (workload, bystander) | TIMEOUT, OPEN |
| Traffic: recovered (workload, bystander) | OPEN, OPEN |
| Drop rules while contained / after the deadline | 3 / 0 |
| Agent liveness | `HEALTHY` |
| Trace instance after stop | absent |

**Mutation testing of what was written.** Pass 1 selected too few
test files for four modules and could not start on `broker.py` (a test
path that does not exist); its numbers for those are discarded. Pass 2
used every test file that imports each module.

| Module | Pass 2 | Then | Pass 3 |
|---|---|---|---|
| `response/tracefs_provisioning.py` (new) | 51 killed, 0 survived | — | — |
| `response/client.py` | 42 killed, 0 survived | — | — |
| `response/ipc.py` | 50 killed, 3 survived | the same 3 as before this work; none in the new group code | — |
| `network/liveness.py` | 89 killed, 2 survived | both boundary cases (`<` vs `<=` on a clock; a slice that is a no-op at its limit) | — |
| `response/broker.py` | 108 killed, 1 survived, 1 hung | survivor: a request exactly 60 s old; test added pinning it. Hung: the sweeper loop, known since KF-130 | see below |
| `network/tracefs.py` | 101 killed, 11 survived | tests added for the strict loss reader and parser edges; 4 are reader-loop timing cases | see below |
| `cli/agent.py` | 37 killed, 4 survived | tests added for `--once` and the stop flag | see below |
| `cli/broker.py` | 31 killed, 10 survived | every refusal of an unusable configuration now has a test | see below |

Pass 3 results are recorded in the entry that follows.

**Problems met, in order.**
1. `_drop` in a role, then importing the product: the lesson of KF-138,
   applied from the start this time (import before the drop).
2. A test that patched `ipc.read_message` to fake a broker's answer
   also changed what the real broker thread read; one case failed about
   one run in three. Replaced by a real listener speaking the real
   framing. Three consecutive clean runs of the whole directory
   afterwards. A flaky security test blocks its claim until understood;
   this one was understood before it was trusted.
3. A test asserted a non-string counter name is rejected. JSON cannot
   carry one — it arrives as a string. The test was wrong, not the
   code; removed.
4. The first mutation pass on `tracefs.py`, `cli/agent.py`,
   `cli/broker.py` and `client.py` reported many survivors that were
   artefacts of running too few test files against them, and on
   `broker.py` did not run at all (a test path that does not exist).
   Repeated with every test file that imports each module.

**What this does not show.** The units under systemd. x86_64. Any
kernel that refuses the unprivileged connector bind. Behaviour under
load. That a compromised core cannot *misuse* what it is given beyond
the operations tried here — the list of attempts is finite and mine.

## 2026-12-27 — COASP review by Codex, taken in after checking it

Codex reviewed the owner's COASP book against the evidence and wrote
`build/reviews/COASP-research-note.md` (a git-ignored path). It is
summarised here, attributed, with each checkable figure re-read from
the artifact by me before inclusion. The book itself is the owner's
licensed copy; page references are Codex's and were not re-read by me.

**Practices the review draws from the book** (Codex's page references,
one-based in the joined PDF; source SHA-256 `1e53b79e…b3ca60` as Codex
recorded it):

| Practice | Pages | How this project applies it |
|---|---|---|
| Scope every exercise and reverse what it changes | 73–80 | lab runs on a disposable VM; every verifier ends by checking nothing is left (trace instance, nft table) |
| Combine operational and simulated tests | 845 | kernel runs plus model-based offline suites; KF-141 was found by the model and confirmed on the kernel |
| Reject conclusions that require missing telemetry | 862–863 | unknown loss is never zero (ADR-067); a probe with no answer is `NOT_RUN`, never a refusal (KF-134, KF-138) |
| Preserve evidence with controlled access and custody | 936–943 | **gap**: artifacts are in git, but there is no custody record (who ran it, on what, with what hash); listed in `COASP_COVERAGE.md` as open |
| Keep failed controls and retest after remediation | 844, 965–966 | refuted and control runs are committed beside the passing run |

Codex cross-checked these against NIST SP 800-115, SP 800-61r3 and
SP 800-92; I have not read those texts for this entry.

**Figures in the review, verified against the artifacts** (re-read with
Python's `json` module, 2026-12-27):

| Claim in the review | Artifact field | Checked |
|---|---|---|
| 25 / 4,000 = 0.625% under load, 3.136 s, completeness not attested | `v2-load-soak.json` `load.*` | 25, 4000, 3.136, `false` — matches |
| 37 / 54 = 68.52% starts unenriched | `v2-rel-01-refvm-agent-chain.json` | matches |
| 37 / 56 = 66.07% in the 2026-12-26 rerun | `…-rerun-2026-12-26.json` | matches; the rerun's figure has not been quoted elsewhere |
| 300 / 300 attributed on one idle Mac, 15 s | `v2-tel-01-refmac-broker-verify.json` | matches |
| KF-132 run had no `recovered_bystander` | the run of 19:32:50Z | true of that run; added and re-run, see the KF-132 entry |
| expiry first-open 7.7 s is relative to the watch, not the grant | `v2-exp-01-refvm-expiry-outage.json` | true; my earlier statement corrected in the ADR-066 entry |

**Static findings in the review**, confirmed: `observe_probe_reply` is
defined in `sdnguard/controller/app.py` and called from nothing in
`development/src` (KF-137). Netlab captures use a virtual clock, so a
Netlab timing is not a kernel timing.

**What the review recommends next, and where it stands.** Matched
connection counts and same-clock stage timings on the native Mac, with
a benign peer, bounded load, predeclared stop conditions and losses
shown in the console. `NOT_RUN`. It needs the Mac broker run as root
again, which is the owner's action, and a timing harness that records
apply, first block, deadline and first release on one clock — the
gap the expiry correction above names.

## 2026-12-27 — mutation pass 3 on the KF-132 modules

| Module | Pass 2 | Pass 3 (after tests added) | Then |
|---|---|---|---|
| `response/broker.py` | 108 killed, 1 survived, 1 hung | 109 killed, 0 survived, 1 hung | hung: the sweeper loop, known since KF-130 |
| `cli/broker.py` | 31 killed, 10 survived | 39 killed, 2 survived | one redundant check removed, two tests added; re-measured **40 killed, 0 survived** |
| `cli/agent.py` | 37 killed, 4 survived | 39 killed, 2 survived | both equivalent, below |
| `network/tracefs.py` | 101 killed, 11 survived | 103 killed, 9 survived | three killed afterwards by new tests, each confirmed by applying the mutant by hand (not a full re-run); six equivalent, below |

**Survivors judged equivalent, and why** (recorded, not averaged away):

- `cli/agent.py` `moment < self._liveness_due` → `<=`: differs only
  when a monotonic clock reading equals the due time exactly; the
  probe then runs one tick later.
- `cli/agent.py` the `if __name__ == "__main__"` guard: not reachable
  from a test.
- `network/tracefs.py` the blank-or-comment early return in
  `parse_trace_line`: the line regex rejects those lines anyway.
- `network/tracefs.py` reader loop, three mutants (`if not ready`,
  `if not chunk`, the `EBADF`/`EINTR` branch): removing the first two
  leads to a non-blocking read raising `BlockingIOError` or an empty
  string being consumed, both no-ops. The third changes whether a
  descriptor closed during shutdown ends the loop quietly or records a
  reader error *after* the sensor has been stopped; observable only
  after stop. Not equivalent in the strict sense; harmless, and named.

**A survivor that was not what it looked like.** Deleting the
platform check before the Darwin stream in `cli/broker.py` left its
test passing. Applying the mutant by hand showed why: a second refusal
inside the Darwin module produced the same error. The check's real job
is that a Linux broker never *loads* the Darwin modules, and nothing
tested that. A test now runs the refusal in a fresh interpreter and
asserts neither module was imported.

## 2026-12-27 — the gate's first run on the KF-132 commit failed

`merge_gate.py run --task KF-132` on `bb99424`: `full_suite` and
`firewall_tests` failed, both on one test — the committed-secrets scan
flagged `test_tracefs_provisioning.py` for `assigned_secret`. A test
variable was named `secret` (a path in a temporary directory, not a
credential). Both suites had passed minutes before the commit because
the scan reads *tracked* files only, and the file was untracked until
the commit: the pre-commit blind spot recorded on 2026-12-24, met again.
Fixed by renaming the variable, not by loosening the rule; the scan
reads `OK` on the staged tree before the fix was committed. Lesson
carried forward: run `check_secrets` on the staged tree before every
commit that adds files.

## 2026-12-27 — red team: a compromised core against the real broker, on Docker

**Owner's instruction:** "use docker as a vm and perform tests, attacks
on it now"; earlier, "we should be our own first bait". Scope kept to
Annulon on a disposable kernel: privileged containers on Docker
Desktop's VM (kernel 6.12.76-linuxkit, aarch64), each with its own
network namespace so every packet-filter change stayed inside it. The
repository was mounted read-only. The owner's Mac and other containers
were not touched; the one VM-wide change (tracefs mount mode, run B
below) was recorded first (755) and restored, confirmed from a separate
container.

**Method.** `infra/lab/redteam_compromised_core.py`. The attacker runs as
the core's own uid, which is an authorized caller: the strongest
position an intruder in the core holds. It does not judge itself; root
checks the kernel's filter, probes traffic as the workload, a bystander
and root, and counts the broker's descriptors. One legitimate request is
the positive control.

**Attacks, and the result after the fix** (`rt-01-redteam-compromised-core-docker.json`):

| Class | Attempts | Outcome |
|---|---|---|
| Aim at what policy forbids | bystander uid, root, the core's own uid, `sshd`, `annulon-broker`, loopback, instance metadata, whole-host egress, TTL 3600 s against a 60 s ceiling | 9 of 9 denied by the broker |
| Forge authority | extra fields (`authorized`, `override`, `priority`), a forged sender name, a forged envelope caller and uid 0, another host's id, a previous boot, a stale timestamp | 6 of 6 denied |
| Replay and flood | replay the legitimate id; 40 requests | replay denied; flood 3 allowed + control = 4 = the limit; kernel 4 rules = broker 4 |
| Malformed frames | 2 GiB length, zero length, truncated, not UTF-8, not JSON, 20,000-deep nesting, JSON array | each answered; broker answered status after all of them |
| Smuggle descriptors | 8 copies of a pipe in `SCM_RIGHTS` on a request | broker descriptors 4 before, 4 after |
| Attack the process | `SIGTERM`, `SIGKILL`, `SIGSTOP`; read its memory, environment, descriptor list | 6 of 6 `EPERM`/`EACCES` |
| Attack its files | write the journal; create or symlink in the socket directory; unlink or chmod the socket | 5 of 5 refused |
| Bypass the broker | `nft` delete Annulon's table, add a table, flush the ruleset | 3 of 3 "Operation not permitted" |
| Effect | while contained: workload, bystander, root | TIMEOUT, OPEN, OPEN |
| Broker killed outright, restriction live | probe after the deadline | workload and bystander OPEN with no Annulon process |

**What failed first, in order, all kept:**

1. Run 1 `INCONCLUSIVE`: my harness's privilege-drop refused to run the
   root prober (it treats keeping uid 0 as a failed drop). The
   instrument failed and said so; no verdict was produced.
2. Runs 2 and 3 `REFUTED` on the flood: **KF-143**, a real broker defect.
   Run 3 added each answer's state and root's rule count to tell an
   off-by-one limit from lost accounting: 5 rules in the kernel, broker
   reporting 4. The code then showed why: a denied replay overwrote the
   live action's journal record.
3. Fix, 9 regression tests (all failing on the old code), run 4
   `VERIFIED` 40/40, then a direct count-match question added and run 5
   `VERIFIED` 41/41. Negative control: the old code mounted over the
   product source, same script, `REFUTED` on the limit and the count.

**KF-132 verifier on this second kernel — three configurations.**

| Run | Configuration | Verdict | What it showed |
|---|---|---|---|
| 1 | container's own PID namespace, tracefs 755 | `REFUTED` (4) | the core could list tracefs (**KF-144**); the events carried host pids the agent could not resolve (**KF-145**); nothing contained because liveness failed |
| 2 | same, after the `NSpid` fix | `REFUTED` (2) | the fix did not work: the agent still started |
| 3 | same, after the namespace-inode fix | `REFUTED` (1) | the agent refuses, naming the reason; only the listing remains, a property of the 755 mount |
| B | host PID namespace, tracefs `mode=700` | `INCONCLUSIVE` (13 `VERIFIED`, 2 `NOT_RUN`) | separation, descriptor, loss accounting through the broker (liveness `HEALTHY`) and crash recovery all hold; this kernel has no process connector (`EPROTONOSUPPORT`), so the agent cannot attribute and, by design, contained nothing — the chain questions are `NOT_RUN`, and the fail-safe question is `VERIFIED` |

**A verifier change, stated so it is not mistaken for softening.** On
a kernel with no process connector the containment questions used to
be scored `REFUTED`. The agent there is *required* to request nothing;
calling that a failure would count correct behaviour against it. They
are now `NOT_RUN` with the reason, and a new question —
`without_attribution_nothing_was_contained` — is asked instead, and can
fail. Where the connector exists (REF-VM) the original questions are
unchanged.

**Not run.** The red team on REF-VM (Ubuntu) and on x86_64. Attacks that
need the core to hold the telemetry descriptor while the broker is
replaced. A second compromised caller with a different authorized uid.
Timing attacks on the replay cache's eviction (bounded at 4,096 ids)
— though KF-143's journal rule now makes a reused id fail loudly
whatever the cache holds.

**Journal, mutation-tested for the first time (same day).** First
measurement with every test that touches it: 13 killed, 14 survived —
loading, the record-size cap, transitions and rotation were exercised
by other suites and checked by none. `test_action_journal.py` (24 tests)
added, including the load-time half of KF-143: a journal written by the
old broker holds a denial line *after* the live record, and loading it
would have erased the restriction again on every start. Loading now
skips such a line and counts it (`denials_after_live_records`).
Re-measured: **29 killed, 1 survived**. The survivor is equivalent: the
`isinstance` guard in `JournalEntry.from_dict` is followed by a `try`
that turns the same input into the same `JournalError` through
`TypeError`.

## 2026-12-27 — Netlab: editor, packet inspection, VLANs and connected routing (Codex)

**Provenance.** Written by Codex in `build/reviews/NETLAB-research-note.md`
(covering `3e14366`) and `build/reviews/NETLAB-L3-research-note.md`
(covering `a71491b`), git-ignored paths, because the docs claim was
mine. Taken in here after checking. **Every result below is about the
userspace lab** (`development/infra/local/netlab`): simulated stacks on
a virtual clock. None of it is evidence about a kernel, a switch or a
host, and no capability is claimed on it (AGENTS.md, "Real systems
only").

**Re-checked by me, 2026-12-27, on the committed tip `a71491b`.**

| Claim | Re-run or re-read | Result |
|---|---|---|
| Rust tests 6 + 1 + 4 + 9 = 20 | `cargo test --all-features --locked` in `netlab/` | 20 passed |
| Console Python tests: 19 | `python3 -B -m unittest discover -q` in `console/` | 19, OK |
| Console JS tests: 5 | `node --test terminal.test.cjs` | 5 pass |
| `PACKET_TRACER_REVIEW.md` and the console README exist | read | present |
| Arithmetic: TTL 64 − 1 = 63; 56 + 4 = 60 bytes tagged; 13 + 4 + 32 = 49 ms; 4094 assignable VLAN ids; 39 − 36 = 3 rows; 2 ARP + 2 ICMP = 4 frames | recomputed | all hold |

Not re-checked: the browser interactions (zoom overlap, tablet layout,
keyboard sequence), the cross-target `cargo check`, and the live-socket
snapshot counts (36 of 39), which describe the Mac at one moment and
cannot be reproduced.

**What Codex reports, userspace only** (virtual milliseconds):

- *Editor (3e14366).* On a Tree topology, a UDP send from h1 to h4
  delivered in 13 virtual ms with 3 of 3 host frames and no link drops;
  a disabled link dropped 2 frames, and restoring it gave a ping in
  13 virtual ms. A regression test for address collisions between a
  manually assigned address and a later device, and for ambiguous
  hostnames in saved designs, failed before the validation was shared
  between import, creation and terminal editing, then passed.
- *VLANs and connected routing (a71491b).* Same hosts with routing
  off, on, one allowed VLAN removed at s2, then restored. ICMP delivered
  in 13 virtual ms, 38 replay events, 5 trunk frames; request TTL 63
  after one routed hop; a tagged frame 4 bytes longer than untagged.
  Negative control: removing VLAN 20 from s2's trunk gave one ingress
  drop at s2 after 4 virtual ms, and none after restoring it. Tag
  round-trip checked across all 4,094 assignable ids.
- *Problems met and fixed by Codex:* a node/ID comparison that rejected
  connected graphs; an unsupported `Path.open` opener argument in the
  offline export (now exclusive creation); a non-exhaustive ARP match;
  an early exit on a missing source route that broke an existing timeout
  test, fixed without changing that test; and the committed-secrets scan
  rejecting two public course URL slugs, replaced by activity ids and
  page references.

**BLOCKED, and the alternative kept separate.** Physical capture:
`annulon-observe en0` exited 1, the OS denied BPF. Codex did not elevate
the console, grant broad BPF access, or record the absence as zero
traffic — each of which would cross the privilege or evidence boundary.
The OS socket snapshot it kept instead does not measure link traffic.
A positive control needs a host where capture is already authorised.

**NOT_RUN.** Native Windows, Linux or Intel Mac execution of the lab;
real switching hardware; load; a full accessibility audit.

## 2026-12-27 · NETLAB-UX · Topology and event visibility

At 7554893 the in-app browser at 636 × 802 CSS px measured a 1,140 px
document (338 px beyond the screen) in Routed VLANs. Selecting s1 at
390 × 844 gave 1,625 px (781 px beyond). The switch name crossed the
cable fan-out, and narrow layouts enlarged the icons without moving
labels. The terminal and replay competed with the traffic form.
Measurements used the rendered document scrollHeight and innerHeight.
The gate status initially showed the previous tip, then PASS on 7554893.
The plain Python gateway lacked PyYAML, so repository queries used
`uv run --no-project --with pyyaml python tools/repo_query.py`.

Reviewed the [Packet Tracer simulation image](https://samsclass.info/106/proj13/p5_PTsim.htm),
[GNS3 topology walkthrough and images](https://docs.gns3.com/docs/getting-started/your-first-cisco-topology)
and [Mininet walkthrough](https://mininet.org/walkthrough/). A third-party
GNS3 image returned 404, so I checked the GNS3 manual directly. Priorities
are selecting endpoints on the diagram, link-specific inspection, keeping a
console in context and stepping through recorded events. These are workflow
comparisons. No competitor binary was run.

**VERIFIED · userspace workflows on this Mac.** The browser used
`python3 -B development/infra/local/console serve --port 54890 --enable-lab --enable-network --observe-interface en0`.
All traffic here was generated by the isolated lab, with virtual time.
No physical interface was sampled for UX testing.

- Blank, add one switch and two hosts, connect both, Ping h1 then h2.
  The Output tab reported 9 virtual ms, four host frames and zero link drops.
  Host h1 reported eth0 to s1 with 1 ms delay using `show interfaces`.
  Two browser automation attempts to drag from the palette were rejected
  before dispatch. Click placement was verified. Native palette drag remains
  NOT_RUN. No claim of device or firmware parity follows.
- Routed VLANs, select s2-s1 and capture on that link. The h1 to h4 ping
  completed in 13 virtual ms. Replay event 27 of 38 showed s1 and s2,
  VLAN 20, routed at 7 virtual ms. Packet 4 of 5 at the trunk was ICMP
  with 802.1Q VLAN 20 and TTL 63, 60 bytes. These are separate observation
  points, not an event-to-packet identity claim. Reverse ping also took
  13 virtual ms. The console on s1 showed both connected networks.
- Change the s2 trunk allow-list to 10. The run timed out at 2,000 virtual
  ms and focused decision 19 of 19, VLAN 20 ingress denied at 4 virtual
  ms. Redo reinstated the single-VLAN configuration. Undo initially lost
  the tap. After the fix, repeating at 320 × 640 preserved the selected
  link through undo and recovered the 13 virtual ms ping. The mobile
  packet panel showed both endpoints and the byte view.
- Routed VLANs, Traffic, Ping every pair, Run experiment, Output. Four
  hosts give 4 × 3 = 12 directed pairs. The intact and restored runs each
  showed 12/12 replies in 1,108 virtual ms and 32 host frames. Disconnect
  only s2-s1 and rerun. The result was 2/12 replies in 20,014 virtual ms,
  23 host frames and 19 link drops. The first healthy run included a
  1,013 virtual ms h1 to h3 reply. The cause of that latency was not
  measured. Replay play/pause progressed through ordered decisions and
  the slider kept its position on resize. Timing is for reading the trace.
- The first size loop sometimes sampled the previous viewport. Discarded
  those readings, checked innerWidth and innerHeight before measuring again.
  A click during a viewport reset also failed until the size settled.
  Checked these CSS pixel pairs in the in-app browser after the final edits
  with Routed VLANs and a completed h1 to h4 run on the trunk.
  320×640, 390×844, 540×760, 541×760, 606×768, 636×802, 768×900, 940×740,
  941×740, 1024×768, 1366×768, 1440×900. Traffic, Replay and the h1
  Console at each size give 12 × 3 = 36 checks. For each, document
  scrollWidth − innerWidth and scrollHeight − innerHeight were 0 CSS px.
  No two rendered diagram text rectangles intersected on either axis
  simultaneously. The compact diagram showed 11 labels, the larger one
  15 including four addresses. One missing VLAN badge on mobile was fixed
  by staggering labels. The console input originally extended 54 px below
  the viewport at 940×740. Removing the repeated status strip and limiting
  the compact history height brought the bottom edge ≥9 px inside at all
  sizes. The event list now scrolls within the available dock height.
  These checks concern these states, not arbitrary topologies or browsers.
- The new JS test groups first failed on missing behavior. With the fixes,
  `node --test studio.test.cjs terminal.test.cjs` passed 7 + 5 = 12 tests.
  `python3 -B -m unittest discover -q` in the console passed 19.
  Node syntax and offline Prettier checks passed. Browser engine parity,
  touch hardware, physical capture and privileged enforcement were NOT_RUN.

**Gate preflight and correction.** At c94de0d the staged tracked-file
scanner returned OK. The first gate exited 1. Ownership was still held,
and all four test checks were INCONCLUSIVE with no JUnit output. Repeating
the focused pytest invocation exposed an unrelated Homebrew httpx import
with a missing idna module during pytest startup. In an isolated environment
the focused command exited 0 with 19 tests and 27 subtests. Keep the
same test targets and release the task claim before running the gate.
The command prefix is
`uv run --isolated --no-project --python 3.12 --with pytest --with 'cryptography>=42' --with pyyaml python`.

## 2026-12-27 — red team repeated on REF-VM (Ubuntu), with containment end to end

The same scripts, unchanged, on REF-VM (Ubuntu, 6.8.0-147, aarch64;
initial PID namespace; tracefs `mode=700`). Unlike Docker's kernel this
one has the process connector, so the agent can attribute and the
containment chain is exercised under attack, not only the broker.

| Run | Artifact | Verdict |
|---|---|---|
| Red team, fixed broker | `rt-02-redteam-compromised-core-refvm.json` | `VERIFIED`, 41/41: kernel 4 rules = broker 4; while contained workload TIMEOUT, bystander and root OPEN; after the deadline with the broker dead, OPEN; broker descriptors 4 → 4 |
| Red team, pre-fix broker (negative control) | `rt-02-refvm-control-old-code.json` | `REFUTED` on exactly the limit and the count, as on Docker |
| KF-132 verifier after the KF-145 change | `kf-132-refvm-run5-verifier-asked-both-alternatives.json` | `INCONCLUSIVE` — **a verifier defect, mine**: below |
| KF-132 verifier, corrected | `kf-132-refvm-separated-chain-after-kf145.json` | `VERIFIED`, 14/14: attribution `CORRELATED` from the connector, liveness `HEALTHY`, 4 restrictions applied, workload and bystander OPEN after recovery |

**A verifier defect introduced and found the same day.** Adding the
fail-safe question for kernels without attribution, I asked it on every
kernel. On a kernel that *can* attribute it does not apply and is
`NOT_RUN`, and one `NOT_RUN` makes the run `INCONCLUSIVE` — so the
verifier could no longer pass anywhere. Run 5 shows it: every product
answer `VERIFIED`, overall `INCONCLUSIVE`. Fixed by asking only the
questions that apply to the kernel at hand; on an attributing kernel
that is the same 14 the earlier passing runs had. A test pins the guard.

**Regression for KF-145.** The namespace check refuses unless the
process's PID namespace inode is the kernel's initial one. Here it is
(4026531836), and the agent ran normally: the check does not stop a
real host.

**Observed and not a defect.** After both scripts an `annulon` table
remained with its `policy accept` output chain and no rules. The backend
creates that on first use and keeps it by design; `remove_own_table` is
the lab teardown. An accepting chain with no rules has no effect on
traffic. Both verifiers check that no *drop rule* remains, which holds.

### NETLAB-ROUTERS · 2026-12-27

At 6fba220, topology.rs distinguished hosts and switches, routing.rs
looked up only directly connected prefixes and terminal.js selected a
switch interface by peer. ADR-068 records the extension. The acceptance
test is delivery between hosts with different gateways, removal of only
the return route, then recovery. Compare captured IPv4 hop limits and
the native decision stream with the configuration. No host network changes.

**Native path.** The first build exited 101 because smoltcp's CIDR
parser returns a unit error. Map that to a bounded invalid-network error.
The next cargo test --all-features --locked ran 6 + 1 + 4 + 9 existing
tests. Clippy with warnings denied and the release build with live enabled
exited 0. On h1–s1–r1–r2–s2–h2, r1 Gi0/7 to r2 Gi0/4, the CLI
reported pingall 2/2 (21 and 11 virtual ms), h1 tcp h2 delivered 65,536
bytes in 50 virtual ms and h2 udp h1 delivered in 6 virtual ms. Removing
r2's route to 10.0.1.0/24 produced h2 received at 15 ms, r2 no-route
at 17 ms and h1 timeout at 2,000 ms. The negative pipeline ended in
tail, so verify the binary exit status separately in the integration test.

**Editor and integration.** An intermediate JS syntax check rejected a
literal newline escape in the export list. After correcting it, 3 of 5
legacy terminal tests failed when numeric switch ports reached a string
VLAN check. Restrict that check to string interface selectors. The Python
boundary test rejected the new acceptance of an empty interfaces map
without any router. Require a router for router settings. No tests were
removed. Browser at 127.0.0.1:54891 on this Mac, Two routers design,
r2 Save config, conf t, no ip route 10.0.1.0/24, Traffic, Run. Replay
reported r2 no route at 17 virtual ms. After reload on r2, the same
ICMP check delivered in 21 virtual ms. Removed r1–r2 and reconnected
Gi0/7 to Gi0/4 with both Gi0/1 choices disabled. h1 ping 10.0.2.2
delivered in 21 virtual ms. Saved the JSON, selected Blank, reopened it
and verified forwarding in both directions and show startup-config on r2.
The first compact layout omitted diagonal port labels. Added alternate
placements within the existing collision bounds and an expandable console.
In the viewport sweep a resize sometimes read the prior width. Discarded
those readings and required matching innerWidth and innerHeight before
checking positions.

**Regression evidence.** In development/infra/local/netlab, cargo test
--all-features --locked, clippy --all-features --all-targets --locked
-- -D warnings and cargo build --release --locked --features live exited
0. Test groups 6 + 1 + 4 + 13 = 24. In tests/workflows.rs the two-router
test verifies a missing return route exits 1, the capture test decodes
three independent tap runs with valid IPv4 checksums. At s1–r1, r1–r2,
r2–s2, request TTL is 64, 63, 62 and reply TTL is 62, 63, 64. The
three-router default-route loop expires by TTL. A more specific route on
r2 gives 2 replies for 2 ordered pairs. A router with no addresses gives
0 for 2 on one host subnet. This is userspace protocol evidence only.

**Final console checks.** From development/infra/local/console,
node --test studio.test.cjs terminal.test.cjs (9 + 9 = 18 tests),
python3 -B -m unittest discover -q (21 tests including the native
transit capture), Ruff check and Prettier check all exited 0. The final
browser build showed all 10 endpoint labels for the 5 cables on the
default canvas. Expanded r2 showed both interface addresses and its
static route. From Blank the new r2 Gi0/8 to r1 Gi0/3 connection retained
both selections. Reopened the earlier file and observed ICMP delivery
in 21 virtual ms. On Traffic, document width equalled viewport width
and no visible input, select or button extended horizontally beyond it
at 320, 390, 540, 541, 679, 680, 720, 721, 770, 801, 820, 821, 940,
941 and 1280 CSS pixels, all at 800 CSS pixels high. This checks bounds,
not every possible user layout. Other OS/browser pairs, physical
forwarding, hardware capture, fuzz campaigns on the new inputs, mutation,
load and soak on the new paths are NOT_RUN.

### NETLAB-ROUTERS · Device ping and three-router troubleshooting · 2026-12-27

Starting from 93ff6e9 after e12666b, the CLI parsed both ping operands
as device names and required two hosts. The local IP branch in
`netlab/src/routing.rs` dropped even echo requests. The new workflow
test (`cargo test --locked --all-features router_echo_uses -- --nocapture`
in `development/infra/local/netlab`) exited 101 against that implementation.
The first gateway address was rejected with "expected hN, sN or rN".
Extend the existing ADR-068 routing, ARP and capture paths with smoltcp
echo handling. Only assigned lab addresses are eligible.

**Implementation and controls.** The native lab now admits a pair of
routers as endpoints. Host-only actions still require two hosts.
Router-sourced and local echo share smoltcp formatting, lookup, ARP,
Ethernet admission, link state and capture with transit traffic.
The checks reject external targets, incorrect peer, local address,
identifier, sequence, body or checksum, and replies after command reset.
The negative and positive cases live in `netlab/tests/workflows.rs`,
`netlab/src/routing.rs` and `console/test_studio.py`.

The first expanded `python3 -B -m unittest discover -q` run exited 1.
The host successfully pinged r2's far interface in 9 virtual ms. The
r2–h2 link admitted zero frames because the request terminated at r2.
The CLI refused to publish an empty capture, so the GUI labelled the
traffic failed. Added explicit `--capture-if-traffic` for the GUI.
The CLI remains strict by default. The regression checks zero admissions,
the quiet-tap signal and no file or decode. With the only link down,
the tap remains quiet and the ping still fails. On the direct h1–r1–r2–h2
fixture, `test_router_echo_on_both_sides_of_transit_and_missing_return`
checks request/reply TTL 64/63 on h1–r1 and 63/64 on r1–r2 for
10.0.1.2 → 10.0.2.1. Removing r2's return route leaves just the request
on each. The router source for an r1 → h2 ping is 10.0.12.1.

**VERIFIED in native userspace on this Mac.** In `development/infra/local/netlab`,
`cargo test --all-features --locked -q` exited 0 (7 + 1 + 4 + 15 = 27).
`cargo clippy --all-features --all-targets --locked -- -D warnings` and
`cargo build --release --locked --features live` exited 0. In the sibling
console directory, `node --test studio.test.cjs terminal.test.cjs` ran 21
and `python3 -B -m unittest discover -q` ran 24, both exit 0. Prettier
check on the changed JS, CJS and CSS and Ruff format/check on the
changed Python files exited 0.

In the browser, start Blank, add two routers, choose r1 Gi0/8 and r2
Gi0/3 in Link, configure 10.0.12.1/30 and 10.0.12.2 255.255.255.252
respectively. Save r1 by button and r2 with `write memory`. The r2 ping
to 10.0.12.1 delivered in 5 virtual ms. The CLI one-cable command in
the Netlab README reproduced 5 virtual ms (exit 0). After export,
switching designs and opening the JSON restored both bindings and
`show startup-config` on r1 showed Gi0/8 with 10.0.12.1/30.

For the **Three routers** preset in `console/studio.js`, the first
h1 → h2 ping took 25 virtual ms. Following the console README to remove
r2's 10.0.1.0/24 route showed the last h2 receive at 18 virtual ms and
r2 no-route at 21 virtual ms, then a 2000 virtual ms timeout. Reloading
r2 restored 25 virtual ms delivery. A fresh r1 ping to r3 at 10.0.2.1
took 9 virtual ms. The r2–r3 inspector showed two ARP and two ICMP
frames with the IP pair 10.0.12.1 and 10.0.2.1 in both directions.
Saved all seven startup configs, exported JSON and opened it from Blank.
On r2 both routes and ports appeared in startup. Ping every pair gave
2/2 replies in 25 + 13 = 38 virtual ms. Each of six links admitted six
frames and dropped zero. Only project settings are persisted.

Native reproduction of that topology from the Netlab directory:

```sh
target/release/annulon-netlab \
  --topo links,h1-s1,s1-r1,r1-r2,r2-r3,r3-s2,s2-h2 \
  --port r1-s1=1 \
  --port r1-r2=7 \
  --port r2-r1=4 \
  --port r2-r3=8 \
  --port r3-r2=4 \
  --port r3-s2=1 \
  --access h1=10 \
  --access s1-r1=10 \
  --access s2-r3=20 \
  --access h2=20 \
  --address h1=10.0.1.2/24 \
  --address h2=10.0.2.2/24 \
  --gateway h1=10.0.1.1 \
  --gateway h2=10.0.2.1 \
  --interface r1.1=10.0.1.1/24 \
  --interface r1.7=10.0.12.1/30 \
  --interface r2.4=10.0.12.2/30 \
  --interface r2.8=10.0.23.1/30 \
  --interface r3.4=10.0.23.2/30 \
  --interface r3.1=10.0.2.1/24 \
  --route r1=0.0.0.0/0,10.0.12.2 \
  --route r2=10.0.1.0/24,10.0.12.1 \
  --route r2=10.0.2.0/24,10.0.23.2 \
  --route r3=0.0.0.0/0,10.0.23.1 \
  --run 'show interfaces' --run pingall --run 'r1 ping 10.0.2.1' \
  --run 'r3 ping h1' --run 'h1 tcp h2' --run 'h2 udp h1'
```

Exit 0. Pingall matched the browser. With neighbors already learned,
the remaining tests took 5, 9, 59 (65,536 TCP bytes) and 7 virtual ms
in order. Removing `--route r2=10.0.1.0/24,10.0.12.1` and replacing the
run options with `--run 'h1 ping h2'` gave exit 1 and 2000 virtual ms.

On short vertical links port labels sometimes disappeared beside VLAN
labels. Changed placement to try the sides of the cable. With the
three-router preset at 780 CSS px height and widths 1280, 1024, 768,
390 and 320 CSS px, document scroll width equaled client width and
pairwise intersections among visible SVG text rectangles were zero.
Visible endpoint labels were 12, 12, 10, 0 and 0 respectively (6 links × 2
ends = 12 possible). Compact mode deliberately omits labels. The link
inspector retains the names. NOT_RUN on Windows or Linux for this
revision, on physical equipment or with vendor firmware. No claims
about physical packet delivery, dynamic routing or security enforcement.

## 2026-12-27 — host-hijack detection on a real Open vSwitch (KF-137, 146, 147, 148)

**Question.** Codex's static review found the SDN pack's hijack check
reachable only from a test double, and the retained OpenFlow run had 0
probes and 0 findings. Can the product detect a host-location hijack on a
real switch, and what stood in the way?

**Environment.** REF-VM (Ubuntu, 6.8.0-147, aarch64). Installed into the
VM only, pinned to the versions of the earlier verified OVS run: Open
vSwitch 3.3.9 (Ubuntu archive) and OS-Ken 4.2.2 with eventlet 0.41.2 in
`/opt/sdnlab-venv`. One bridge, OpenFlow 1.3, secure fail mode, no
uplink; hosts are network namespaces on veth pairs, 10.10.0.0/24. The
controller is the product's launcher (`run_controller.py`) with the real
OS-Ken adapter.

**Method.** `infra/lab/refvm_sdn_hijack_verify.py`. A legitimate move (h2:
port down, reappears on port 5, same MAC and IP) and a spoofed move (h4
takes h1's MAC, keeps its own IP, sends five frames while h1 stays put).
The controller's journal gives its view; an ARP capture inside h1's
namespace independently records whether the probe arrived and whether h1
answered. The launcher now journals every probe (port, address asked,
send outcome) and every probe reply, so a missing finding can be traced
to the step that failed.

**Before any change: four defects, found in this order.**

1. Reading the code: the adapter contract had no event for a probe reply
   at all (KF-137, wider than reported).
2. Reading the movement machine, then reproducing through the controller:
   the impostor's second frame cancels the probe and accepts the move
   (KF-146).
3. Reproducing through the controller: the probe asks for the impostor's
   chosen address (KF-147).
4. On the switch, pre-fix (`kf-137-ovs-baseline-before-fix.json`): the
   victim *received* the probe — asking for 10.10.0.4 — and correctly
   stayed silent. Two probes asked for no address (triggered by IPv6
   frames). No finding.
5. On the switch after fixing 1–3 (`kf-148-ovs-run-after-first-fix-refuted.json`):
   the first finding was right, then the victim's own traffic was read as
   a move back, the impostor answered a probe of its own port, and a
   second finding accused the **victim's** port (KF-148).

**Instrument problems, both mine, both caught by the verifier refusing to
pass.** The first capture was stopped with `SIGTERM` before it could
print, so its questions were `NOT_RUN`. The second bound to `ETH_P_ARP`,
which on Linux delivers only incoming frames, so the victim's reply was
invisible to it while the controller had received it. Fixed by handling
the signal and binding `ETH_P_ALL` with an ARP filter.

**Result after all fixes** (`kf-137-ovs-hijack-detected.json`, `…-run2.json`):
11 of 11 `VERIFIED`, twice.

| Step | Recorded |
|---|---|
| probes sent | 2 (h2's legitimate move; h1's hijack) — 4 before KF-148's fix |
| h1's probe | out port 1, asking for 10.10.0.1 |
| victim capture | in: ARP request from 02:ff:ff:ff:ff:fe asking 10.10.0.1; out: ARP reply to 02:ff:ff:ff:ff:fe |
| controller | 1 probe reply from h1's MAC on port 1; 0 unmatched |
| findings | `host_location_hijack` and `host_multi_location`, both naming port 4 |
| victim's port named by any finding | never |
| legitimate move | probe asked 10.10.0.2 at port 2, unanswered; no finding |

**Negative control** (`kf-137-ovs-control-pre-fix-controller.json`): the
committed pre-fix SDN code, run through the same verifier and capture:
`REFUTED` — probe asked 10.10.0.4, victim silent, no hijack finding, and
its one finding, `host_moved_without_port_down`, named the victim's port.

**Tests.** `tests/adapter/test_probe_reply_path.py` (29) drives every case
through the fake adapter's events — the same events the real adapter
emits — and never calls into the controller directly. Three older tests
encoded KF-146 as expected behaviour and were rewritten, with the reason
in their docstrings. 4,666 development tests pass.

**Register.** A new, narrow capability, `SDN_HOST_HIJACK_DETECTION`,
`SUPPORTED` on REF-VM with six stated limitations.
`SDN_TOPOLOGY_DETECTION` is unchanged at `REPORTED`: link fabrication was
not exercised.

**Not run.** Physical hosts or switches; more than one switch; LLDP link
fabrication; IPv6 hosts; an enforcing policy on the switch (no SDN
enforcement path exists); a victim that is down when probed; load.

**Mutation testing of the SDN modules touched** (all four measured for
the first time; the first pass was discarded because I added tests to
its selection while it ran, so its baseline no longer matched):

| Module | Killed / survived | Survivors in today's code | Survivors in older code |
|---|---|---|---|
| `hosts/movement.py` | 50 / 5 | none | `has_outstanding_probe` (equivalent), an error-message `or`, and `forget` / `to_event` — no caller in the product |
| `controller/app.py` | 29 / 8 | none | port-up and port-removed branches, the host-at-switch-port conflict check, three resolution guards |
| `detection/deterministic.py` | 24 / 3 | 2: the no-port guard (test added, mutant then killed by hand) and `action.port or port` (equivalent: no transition emits two findings with different ports) | multi-location under `SUSPICIOUS_MOVE` |
| `adapter/normalize.py` | 45 / 10 | none (`is_probe_reply` killed) | truncation boundaries (`<` vs `<=`) in VLAN, ARP and IPv4 parsing; observation-source labels |

The older survivors are named gaps, not fixed here. The parser's
truncation boundaries are the ones worth closing next: malformed frames
are attacker input.

**Dead code removed.** With validation no longer cancellable by a frame
(KF-146), nothing emitted `CANCEL_PROBE`. The action, the controller's
branch for it, and the integration harness's copy of that branch are
gone.

### NETLAB-PYTHON · Authoring networks instead of selecting demos · 2026-12-28

At d13fb83 the console CLI lab command was bound to the three entries in
lab_runner.TOPOLOGIES. The canvas allowed manual construction, but opened
on Two routers. studio.js required edges = nodes − 1 and Topology::build
enforced the same restriction. The comparison used the
[Mininet API](https://mininet.org/api/classmininet_1_1net_1_1Mininet.html)
for named devices, selectable ports and experiments,
[GNS3's hands-on project](https://docs.gns3.com/docs/getting-started/your-first-gns3-topology)
for project construction, cabling and consoles, and
[Packet Tracer simulation help](https://tutorials.ptnetacad.net/help/default/mode_simulation.htm)
for traffic inspection and stepping. This is a documentation comparison.
No benchmark or execution of those three products is claimed.

### NETLAB-PYTHON · first packet comparison and passive baseline (2026-12-28)

The routed_triangle regression in netlab/tests/workflows.rs failed on the
old blanket cycle check (cargo test --all-features --locked routed_triangle,
exit 101). With the bridge-only cycle check the same test succeeds. First
BoringTun compile failed (E0599, random constructor feature). Use
random_from_rng with the OS RNG instead. Built with cargo build --release
--locked --features live. On the three-router design from NETLAB-ROUTERS,
adding --tunnel r1-r2 --run pingall --run 'h1 tcp h2' --run 'h2 udp h1'
--run stats gave 2/2 replies, 65,536 TCP bytes and UDP delivery in 106
virtual ms total. In console, test_studio.TopologyBoundary.routed_design()
with links[1].tunnel true, running experiment with network.tap set to
r1-r2 and h1-r1 separately yielded 2 ARP + 5 UDP/51820 versus 2 ARP + 2
ICMP, both delivered in 15 virtual ms. These are separate simulated runs
with fresh peers. The studio Python starter built 9 devices and ping_all
returned 6 × 5 = 30/30 directed replies. No VM or physical forwarding.

Prior to the header change, GET / via HTTPConnection against a fresh
local_server.server on an OS-assigned loopback port returned 200 and
getheader("Cross-Origin-Opener-Policy") returned None. A live attempt
with python3 -B . observe en0 returned no sample. Keep that permission
boundary. scutil --nc list showed three disconnected entries locally.

### NETLAB-PYTHON · live projections, browser and scale discoveries

Added the per-server HTTP review. The in-app browser on loopback port
54891 built the 9-device Python starter and the first all-pairs UI showed
90 host frames and 10,318 virtual ms but hid the reply count. Added it to
_metrics and the run status. The editor's guide used the sidebar element
hidden by studio CSS, leaving an empty column. Changed the element and the
narrow layout. The web page showed 13 responses, 13/13 missing a CSP report
directive and one HTML response with opener isolation. Reporting is still
absent pending a private reporting design. System VPN state matched the
3 disconnected scutil profiles without exposing identifiers to the browser.
No profile changes attempted. Both observe en0 and observe en0 --transport
returned no sample. The header-prefix Rust test checked 129 prefix lengths
(0 through 128 inclusive). No live capture claim.

Scaling the program found two problems. From console run
python3 -B build_campus.py --hosts-per-site 16 and test_program.py's
test_large_lan_and_routed_campus. Before fixes the single switched LAN at
16, 24 and 32 hosts returned 218/240, 537/552 and 978/992. The campus with
12 hosts per side returned 470/552 with and without a tunnel, 16 per side
744/992 with the tunnel. Denominators are n × (n−1). Offline cargo metadata
initially lacked a dependency for another platform. Filtering on
aarch64-apple-darwin showed the smoltcp neighbor capacity features.
Setting the per-host cache to match the 64-device budget fixed the flat LAN
and left 534/552 and 833/992 routed. The 833/992 result reproduced without
encryption. The dependency's source page was unavailable and the repository
gateway did not allow outside reads. Used the actual tap instead.

campus(16).ping_all(tap=("floor-2","edge-2")) gave 1,268 decoded frames
before the second fix. The first missed h6→h17 request reached the far
LAN, followed by ARP from h17 and a gateway ARP reply, no ICMP reply.
Router MAC entries were immortal. Giving them a 30 virtual second lifetime
(an explicit model choice) caused fresh ARP on expiry. The same routed
8, 12 and 16 per side then returned 240/240 in 51,298, 552/552 in 132,298,
992/992 in 356,332 virtual ms. Flat LAN returned 240/240, 552/552 and
992/992. The 32-host regression failed before the aging fix, exit 1, and
python3 -B -m unittest test_program -q now passes, exit 0. No extra probes
or retries were added and the ICMP deadline remains 2,000 virtual ms.

### NETLAB-PYTHON · executable checks and mutation work

With the release binary, python3 -B build_campus.py --hosts-per-site 16
gave 32 × 31 = 992/992 replies and 23, 2,000, 23 virtual ms respectively
for h1→h17 baseline, interrupted and restored. Native test
protected_router_link_survives_reconnect_and_rejects_invalid_bindings
also exercises down and up in one process. Python API calls run separate
processes. Piping json.dumps(campus(3).project()) to studio.js readDesign
and terminal.js network reconstructed 10 devices, 9 links, two static
routes, VLANs 10/20, all six host gateways and the transit tunnel flag.
test_program.Program.test_wire_visibility compares UDP port 4040 and its
application marker on the unprotected control with the encrypted transit
and a clear endpoint tap. There is no claim about host VPN coverage.

On Python 3.12, tools/mutate.py --module under development/infra/local/console
with --tests in the same directory, sequentially, with no concurrent tests:
vpn.py against test_review.py::Profiles initially 29 killed / 11 survived
(exit 1). Covered malformed inventories, bad actions, explicit status and
list, wrong profile and no-op branches. The second run had 39 killed / 1
survivor (exit 1). Removing the unknown-state refusal still got an error
from missing Windows environment on macOS. Now require the refusal reason
before any OS dispatch. topology_source.py against test_program.py::Declarations
and test_program.py::Program::test_editor_project_round_trip initially
missed literal, list, f-string and expansion limits, loop grammar and error
handling (exit 1). Added exact boundaries and invalid type cases. The next
run killed 65/65 (exit 0). This measures generated mutations on those paths
only, not whole-product assurance. Ruff initially found two import-order
and two dictionary style issues. Fixed in source.

The final VPN replay killed 40/40 generated mutations (exit 0). No live
manager changes. A subsequent custom browser program used two numbered
router ports per gateway, VLANs 1 and 2 and two hosts per site. The first
layout put an access link through an address label. Layering from the
central cable puts both gateways on one row, tested by
test_two_center_layout_groups_each_lan. Rebuilt and reran in the browser.
Observed 4 × 3 = 12/12 replies in 1,136 virtual ms and 21 link frames at
r1-r2. The packet panel decoded the two leading ARP records then port
51820 in each direction. No document-width overflow at the tested
390, 771, 1,024 and 1,440 CSS pixel widths. The last Web security view
before restart showed 11 observations with one control gap (3.4.7).
Scope and version sources are the
[OWASP ASVS V3 chapter](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
and [2025 Top 10](https://top10.owasp.org/2025/). No private CSP reporting
endpoint is provisioned.

Final precommit commands, all exit 0 on this arm64 Mac. From netlab,
cargo fmt --check, cargo clippy --all-features --all-targets --locked
-- -D warnings, cargo test --all-features --locked -q (8+2+4+17 = 31),
cargo build --release --locked --features live. From console,
python -B -m unittest discover -q (42 each on Python 3.12 and 3.15),
node --test *.test.cjs (23), Ruff check and format --check on the changed
Python files. Coverage includes loopback authorization, malformed inputs,
projection bounds, failure and recovery and an unprotected control.
The direct tests do not substitute for the repository gate.

### 2026-12-28 · SDN-BOUNDARIES · KF-137 follow-up

Started on clean a93a585. No open claims or in-progress mutation. The
handoff in the KF-137 entry prioritised truncated frames. I ran
tools/mutate.py sequentially on Python 3.12 with --module under
development/src/sdnguard and these --tests under development/tests
(.py suffixes omitted). Each baseline command exited 1.

| Module | Test selection | Killed | Survived |
|---|---|---:|---:|
| adapter/normalize | adapter/test_normalize, adapter/test_probe_reply_path | 44 | 11 |
| controller/app | adapter/test_contract_and_controller, adapter/test_probe_reply_path | 29 | 8 |
| detection/deterministic | detection/test_deterministic, adapter/test_probe_reply_path | 24 | 3 |
| hosts/movement | hosts/test_movement, hosts/test_movement_scenarios, adapter/test_probe_reply_path | 50 | 5 |

The parser selection differs from the earlier 45/10 result. Both totals
are 55. The current selection misses L119, L123 (twice), L143, L167,
L176, L192, L201 (twice), L209 (twice). For this run the total across
the four modules is 11+8+3+5 = 27 survivors. The baseline is local
mutation evidence only. No switch experiment was run here.

**Negative controls.** With os-ken 5.0.0 installed in an isolated Python
3.12 environment, pytest -q on the parser selection above first gave
20 failed / 86 passed (exit 1) against a93a585. Among those failures the
real OS-Ken Packet-In handler accepted a one-byte-short ARP reply,
recording 1 matched reply and 2 findings. This was in process, with
constructed OS-Ken messages, a test fabric and a manual clock. No packet
went to a switch. Four unanswerable addresses and a new test adapter
sender-IP argument brought it to 25 failed / 86 passed (exit 1). One
of those five failures was the missing test API, not a measured defect.

After the changes, same two tests with OS-Ken installed gave 111 passed
(exit 0). Without the optional framework the parser mutation command above
gave 60 killed / 0 survived (exit 0). Address layout follows
[RFC 826](https://www.rfc-editor.org/rfc/rfc826.html). Checking both
Ethernet addresses, the controller's specific request address, and the
IP actually requested is Annulon's evidence policy. IP length and
fragment semantics follow [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html)
and [RFC 894](https://www.rfc-editor.org/rfc/rfc894.html). Retain a
partial parse, exclude Ethernet padding and withhold ICMP fields on
noninitial fragments.

**Timing and lifecycle.** Repeated pytest with os-ken installed across
development/tests/{adapter,hosts,probes,detection}. Before the manager
and disconnect fixes, 7 failed / 266 passed (exit 1). The 250 ms window
accepted replies at 250 and 251 ms before the next timer callback. The
controller also accepted replies at 3 and 4 s with a 3 s window. An
explicit zero timeout silently used the default. The remaining failures
were uncounted orphan results and a swallowed injected RuntimeError on
disconnect. After fixing those, 273 passed, then 279 after adding tests
for movement diagnostics, event construction, explicit port attribution
and verdicts (both exit 0).

The same mutation commands as above yielded controller 39/0, movement
55/0 and deterministic 27/0 (killed/survived, exit 0 each). Adding
probes/manager with probes/test_manager and adapter/test_contract_and_controller
gave 31/3 (exit 1). The survivors were request validation, the lower
capacity boundary, and the replay window boundary. Testing the smallest
allowed capacity revealed that the resolved-ID set trimmed in arbitrary
order (manager selection alone 1 failed / 37 passed, exit 1). Kept the
same 4 × capacity bound in FIFO resolution order. This history describes
recent resolutions only. It cannot authenticate wire traffic. The four
focused directories then gave 281 passed (exit 0).

The manager rerun killed 34/34, exit 0. In a separate optional dependency
check, directly importing the OS-Ken controller first hit a circular import
(exit 1). Loading the base app manager first as the product does worked
(exit 0). Further tests exercise the installed adapter's message handling.

**Installed adapter follow-up.** Resumed the existing SDN-BOUNDARIES
claim on a93a585 with the additional driver and contract tests in the
working tree. The first run of python -m pytest -q --tb=short over the
same four directories (isolated Python 3.12, os-ken==5.0.0) gave 5 failed
and 286 passed, exit 1. Selecting the four failed probe-path tests alone
gave 4 failed, 50 deselected, exit 1. The superseded connection produced
two findings on a probe sent by its replacement. A partial inventory
exposed one port before completion. A down port still received PacketOut
and returned SENT. Input port zero raised InvalidIdentity. The shared
contract also failed the down-port outcome on the installed adapter.

Inspected the installed Datapath.send_msg/send and OFPHandler handshake
handlers. The queue returns a boolean. OS-Ken requests its own inventory
in CONFIG before transitioning to MAIN. The application's inventory must
use its own transaction and never merge fragments from separate requests.
See the [OpenFlow message reference](https://docs.openstack.org/os-ken/latest/ofproto_v1_3_ref.html).

Switched the driver to the installed Datapath.send_msg, set_xid, serializers
and event classes. It substitutes the final send queue. One selected
packet-path test passed, exit 0. After adapter changes the four-directory
run passed 291 tests (exit 0). Next selected five cases with
-k 'inflight_probe_loses or readded_port or loss_of_claiming or generation_of_its_target'
under development/tests/adapter, 5 failed and 154 deselected (exit 1).
A port flap during an outstanding probe still allowed SUSPICIOUS_MOVE
for either endpoint, an added port stayed down in the core, a probe used
the claiming switch's generation and one remote probe outlived its
claiming switch. The next four-directory run gave 2 failed / 294 passed
(exit 1). My new assertion expected only PROBE_UNRESOLVED. The independent
HOST_MULTI_LOCATION observation is required by detection/deterministic.py
when two locations are recorded and the move is not accepted. Asserted
both findings and exactly one invalidation. Rerun 296 passed (exit 0).

**Transport and resource limits.** The next four-directory run was 3
failed and 303 passed (exit 1). An inventory send exception was uncaught
and a port configured to suppress receive or Packet-In still appeared
usable for probe traffic. Centralised the enqueue acknowledgement and
treated these ports as unavailable. Rerun 306 passed (exit 0). The first
adapter/osken mutation run under the same installed framework with
adapter/test_probe_reply_path and adapter/test_contract_and_controller
gave 77 killed / 7 survived (exit 1). Survivors covered tracking changes
after publication, duplicate FEATURES and MAIN, over-capacity on the
final fragment and the distinction between ADD and MODIFY. Added
regressions and bounded pending and historical switch IDs by the registry
limit. The first follow-up gave 1 failed / 308 passed (exit 1). The test
driver assumed every handshake produced a message. Used the datapath's
actual XID, including on refusal. Next 309 passed (exit 0).

Sequential reruns of tools/mutate.py with the two adapter tests above
gave adapter/osken 87/0 (exit 0) and controller/app 44/4 (exit 1). The
four survivors concerned a port with no movement state and a third
port unrelated to a pending move. Added both cases and injected an
unexpected send failure. Selected by -k 'old_attachment or third_sighting
or unexpected_send', 1 failed / 2 passed, exit 1. A send exception
left a probe outstanding until expiry. Resolve it as undeliverable before
propagating the exception. The four directories now gave 312 passed
with OS-Ken and 285 passed + 27 skipped without it (both exit 0).
After sharing the undeliverable path, controller/app 46/0 and
probes/manager 34/0 with their earlier test selections (both exit 0).
The changed number of controller mutations follows removal of repeated
guards. An enqueue acknowledgement still says nothing about delivery
by a switch.

Rechecked adapter/normalize 60/0, detection/deterministic 27/0 and
hosts/movement 55/0 using the original selections with OS-Ken installed,
all exit 0. The first wide lint pass reported 62 diagnostics across the
touched paths including the launcher. These included existing import and
style issues. The narrower Ruff F pass exposed unused imports in the core,
two unused launcher assignments and a launcher import. Removed the unused
imports, used the adapter class to look up the instantiated application,
and made close failures observable. The changed Python paths passed
ruff check --select F, exit 0. This is not a full style clearance.

**Process check.** Installed OS-Ken 5.0.0 has native threads and no
eventlet dependency in this isolated environment. Started run_controller.py
with an OS-Ken loopback override, a dynamically allocated local port,
--seconds 1 and a temporary evidence directory. The first attempt hit
the 10 s subprocess timeout. Surfacing the child exception showed
ModuleNotFoundError for eventlet, no health file (exit 1). The adapter
had already been instantiated. Use OS-Ken's hub and deliver timer events
through the existing application queue. The two diagnostic reruns exited
0 with health, the second reporting two timer events and zero switch
events in one second. Added --loopback to the launcher and an automated
process test that checks the journal against the health file, then binds
the released port. Four directories now 314 passed with the dependency
and 285 passed + 29 skipped without it, exit 0 each. No external switch,
VM, physical packet capture or enforcement experiment ran in this session.

**Netlab reference check.** The owner supplied a 44-page research PDF
and pasted blueprint. Page 39 describes proposed phases and page 40
makes the status of that plan explicit. Searching the extracted pages
with pypdf for the revision and totals in the filename found none. Git
log -1 on f8a6712 exited 128. No evidence for those figures here. The
private file remains in place and outside Git at the owner's request.
Use a separate clean checkout of the same main commit for verification.

The reproduction commands and eight-phase comparison are in
[NETLAB_BLUEPRINT_REVIEW.md](NETLAB_BLUEPRINT_REVIEW.md).
On the Mac cargo test --locked returned 8 + 4 + 17 = 29 tests,
console unittest discovery 42 and both Node test files 23, exit 0 each.
After cargo build --release --locked (exit 0), build_campus.py
--hosts-per-site 3 returned 6 × 5 = 30/30 ordered replies and
23 / 2000 / 23 virtual ms for baseline / timeout / recovery, exit 0.
The separate two-host VLAN check gave 9 virtual ms delivered then 2000
virtual ms timeout. Repeated with explicit outcome and trace completeness
assertions, exit 0. All timings describe the simulated fabric.

The OS-Ken mutation rerun after timer integration caught 88/88 with
the same two adapter tests (exit 0). Latest applied counts by module
sum to 88 + 46 + 34 + 60 + 27 + 55 = 310, no surviving mutations in
those selections. This is selected predicate coverage only. The runs
preceded final import, annotation, unused variable and dictionary style
cleanup and the launcher teardown adjustment. The full changed-path
Ruff pass initially reported 59 items at that point, including ordering
and launcher exception handling. Running Ruff's fixes and explicit edits
cleared the remaining diagnostics. Four unused test bindings were renamed
with Ruff's RUF059 fix. The final process test makes the journal path
unwritable by putting a directory at the file location. The child exited
1 without a success report and released the port. Final four-directory
runs 315 passed with OS-Ken, 285 passed + 30 skipped without, exit 0
both. Final changed-file ruff check and git diff --check exited 0.

### 2026-12-28 · NETLAB-SESSION

Started on f9e56fc with only the owner's private PDF untracked. Confirmed
that fabric.rs advances a virtual millisecond per step and that the web
runner starts a fresh process. The earlier Replay advances a recorded
list. Compared [Cisco simulation controls](https://tutorials.ptnetacad.net/help/default/mode_simulation.htm)
and [Mininet architecture](https://mininet.org/overview/). The required
test is an intervention while a real virtual exchange is suspended,
followed by a second exchange retaining learned state. See ADR-071.

On macOS arm64, the first cargo release build exited 101 (use after
move in the tunnel path). Report the authenticated frame at decapsulation.
Release then built and cargo test --locked -q passed 8 + 4 + 17 = 29.
Clippy denied filter_map_bool_then (101), then passed with filter and map.
From development/infra/local the console unittest discovery ran 42 tests,
and node --test console/*.test.cjs ran 23, both exit 0.

With --session --topo single,2 the commands start h1 ping h2, step,
link h2 s1 down, step, step, resume, link h2 s1 up, h1 ping h2, quit
gave ARP at 0 ms, switch ingress at 1, timeout at 2000 (two drops),
then delivery at 2009 (2009 - 2000 = 9 virtual ms). Python campus(2)
with a tunnel, pc-1-1 to pc-2-1, learned on VLAN 10, timed out with
edge-1 to edge-2 down and succeeded in 19 ms on restoration. Observed
four router neighbors and 4 × 3 = 12/12 directional replies.

Browser, Star, h1 to h2. Disconnected Gi0/2 after Step, then Finish
gave 2000 ms timeout. Reconnect, Send again and Fast Play gave 9 ms
delivery. ARP filter showed 14/22 decisions but the inspector showed
the hidden ICMP decision 22. This is a display consistency failure.
Tables showed two MACs and selecting s1 opened the s1 prompt.

Observed two failing JavaScript cases before adding the selection helper,
then both passed. A link flap discarded unrelated learned ports. Scoped
eviction to the affected endpoints. Added delay and rate commands and
an HTTP/1.1 GET over smoltcp. The two-host CLI --service-port 8000 --run
"h1 http h2" --run stats reported 27 virtual ms and eight emitted frames.
campus(2).session(port=8000) across the tunnel reported 50 virtual ms
and four neighbors. test_http_request_and_return_are_independent_frames
cut the return cable at the server's response and got a failed exchange.
First session unittest run failed one of ten cases with a BrokenPipeError
on closing a buffered pipe after killing the child. Closed stdout first
and handled the already-reaped reader. First HTTP boundary test used a
nonexistent HTTPConnection context manager. Reused the request helper.
Ruff identified import order and three dictionary constructors. Fixed.
python3 -B -m unittest -q test_session test_console.BoundaryTests ran
10 + 3 = 13 passing cases, exit 0. Rust workflows ran 20, exit 0.

For DNS, cargo info simple-dns found MIT 0.13.1. docs.rs did not load
through the research tool. Checked the downloaded public Packet,
Question and ResourceRecord interfaces locally. Use only a DNS codec
with virtual UDP endpoints. No OS resolver or Internet traffic.

The first DNS codec test build exited 101. Question does not implement
PartialEq. Compared the name, type, class and unicast preference. The
wire fixture, truncated prefixes, mismatched ID, different name, absent
mapping and NXDOMAIN tests then passed. The CLI with --topo single,3
--run "h1 web h2 h3.test" --run stats reported h2 answering 10.0.0.3
in 10 virtual ms and h3 serving HTTP in 1027. The Star browser run
with a fourth host reproduced 10 + 1027 = 1037 virtual ms and 12 host
frames. The packet viewer showed UDP to h2 port 53 and TCP to h3 port
8080. A missing .test name produced NXDOMAIN without TCP. Cutting the
DNS cable produced a timeout without an HTTP result.

Browser, Three routers, Web, Step through. Selected r1 Gi0/7 to r2 Gi0/4
and changed delay to 4 ms while paused. With Fast Play, the ARP filter
kept the last ARP selection. DNS showed decision 48 and h2.test at
10.0.2.2, 24 out of 120 decisions, and 38 + 58 = 96 virtual ms.
Router r2 show arp displayed both 10.0.12.1 and 10.0.23.2. Width checks
at 390, 771 and 1366 CSS pixels showed no page-wide overflow. The final
capture-enabled run at default delay with Finish gave 26 + 43 = 69
virtual ms and 10 frames at r2-r3. The button was disabled at zero.
The download body was verified by the loopback test, not a browser save.

The console README four-desk Python exercise yielded VLAN 20 learning,
timeout, then DNS in 26 and HTTP in 1027 virtual ms, 14 captured frames
in 1176 bytes, zero skipped and 4 × 3 = 12/12 ping replies. The CLI
README schedule with --capture in a temporary directory exited 0 with
1176 bytes. The capture tests also cover a quiet tap, no change to time
or revision, prefix preservation, decoder round-trip and both limits.

Final macOS arm64 local checks from development/infra/local, all exit 0.
Rust cargo fmt --check, cargo clippy --locked --all-targets -- -D warnings,
cargo build --release --locked and cargo test --locked -q (10 + 4 + 20 =
34). Ruff format and check on the six changed Python files, Prettier on
the seven edited JS/CSS/test assets, node --test --test-reporter=dot
console/*.test.cjs (20 + 5 = 25), python3 -B -m unittest discover -s
console -q (55). Python 3.12 pytest on the same console directory also
reported 55 tests and 86 subtests. Fixed import order and a nested context
manager found by Ruff. A gateway sed request was refused. Used
repo_query lines for the README instead. No mutation, sustained load,
packaging, privileged action, physical capture, Windows or Linux run
in this task. These are virtual lab measurements only.

## 2026-12-28 — Netlab's purpose redefined by the owner (ADR-072)

The owner rejected the reading that Netlab is only a development aid: it
is to discover and map a real enterprise network, monitor it and stop
attacks. Written up as ADR-072, status proposed, before any code, as
AGENTS.md §5 requires. The design carries Annulon's existing boundary to
the network: the core detects and asks, the broker holds switch
credentials and acts, every action narrow, time-bounded, reversible and
verified. New: a rehearsal step, using Netlab on the observed model to
predict a response's effect before it is applied — a use of the simulator
that does not treat simulation as evidence, because each prediction is
checked against what the network then did.

Input read for this: a 44-page ChatGPT research print on Packet Tracer's
design, found untracked in the repository root (its title is an unrelated
project's status note). Its sound points — one authoritative engine,
event-driven time, nothing fabricated, mandatory failure tests — match
this repository's rules; its suggested stack differs from what is built
and was not adopted. A keyword search of Netlab's tests found nothing for
spanning tree, DHCP, "HTTP down while ping succeeds" or a wrong subnet
mask (a keyword is not proof a test asserts the behaviour). My first search
returned zero for everything because zsh does not split an unquoted
variable; caught and re-run under bash.

**Same day, Packet Tracer.** The owner installed Cisco Packet Tracer 9.2.0.
This session cannot operate a desktop window, so I read what the install
ships instead. Its local help (2,556 pages, version-matched) documents an
IPC API with `addDevice`, `createLink`, `enterCommand` and readers for
routing, ARP and MAC tables, reachable two ways: an external application
over PTMP on TCP 39000 (the bundled specification shows challenge-response
authentication against an id and key that Packet Tracer must already hold
from a registered app file, which the local help does not explain how to
produce), or a Script Module, JavaScript running inside Packet Tracer.
The 334 bundled sample networks are in Packet Tracer's encrypted format
and were not opened. Nothing was copied into the repository.

### 2026-12-28 · NETLAB-PT-REVIEW · direct desktop comparison

VERIFIED in the installed macOS app (bundle com.netacad.PacketTracer9.2.0)
using the GUI. The short app name failed, so I selected its installed ID.
In the untitled Logical workspace I placed a 2960-24TT, a PC-PT and a
Server-PT. Workspace List showed Switch0, PC0 and Server0 powered on,
positions, zero links and separate end port selectors. PC0 → Desktop →
IP Configuration opened on FastEthernet0 with blank static IPv4 settings,
DHCP, IPv6 auto configuration, gateway and DNS controls. The Add Link
defaults (Console and the same Switch0 port at both ends) returned an
unsuccessful connection. I dismissed the error and left the three devices
in the unsaved workspace. No end-to-end Cisco transfer was measured.

REPORTED separately by the owner's six screenshots in this session.
The switch exposes a physical faceplate, interface list, startup/running
controls, equivalent commands, CLI interface context and attributes.
The PC exposes modules and a desktop. Compare workflows against these
controls without treating a screenshot as evidence about forwarding.

**First implementation check.** On macOS in development/infra/local,
`node --test --test-reporter=dot console/*.test.cjs` and `python3 -B -m
unittest discover -s console -q` exited 0 on the pre-existing tests.
Piped `node -p 'require("./console/studio.js").floorsExample'` to
`topology_source.build_network`. Project size was 12 nodes (core + five
switches + five laptops + one GPU server) and 11 links (five uplinks +
five access cables + one server). Called set_link("edge-5", "core", up)
for True, False, True, then run("http", "desk-1", "inference") each time.
VERIFIED in the native userspace lab only. The HTTP results were 200 at
41 virtual ms, timeout at 30000 virtual ms with a truncated event trace,
and 200 at 41 virtual ms. The model budget is planning input. Inference,
physical delivery and containment were NOT_RUN.

**Packet Tracer 9.2.0 on macOS, background logical workspace.** Built an
eight-node site from an empty canvas. Two 2911s joined on 10.10.12.0/30
(.1 on Router0 Gi0/1 and .2 on Router1 Gi0/0). Each remaining LAN port
(Gi0/0 on Router0 and Gi0/1 on Router1) is .1 on 10.10.1.0/24 or
10.10.2.0/24 through its own 2960-24TT. Set the other LAN's static
route via the opposite transit address. Saved both running configs to
virtual NVRAM. PC0 and Laptop0 use .10 on their respective LANs, Server0
and Server1 use .20. Config → FastEthernet0 exposed address controls
missing from the servers' Desktop accessibility tree.

Workspace List showed six red ends on the three router cables initially.
A changed checkbox value alone did not enable a port on reopen. Used the
visible On control and checked the generated no shutdown, link and line
protocol messages. Four enabled interfaces yielded 14 green ends (seven
cables × two). Realtime → Simple PDU → Scenario 0 Last Status, in order,
retains rows 0–6. PC0 to Laptop0 failed twice, Server0 to Server1 failed,
then Server1 to Server0, Server0 to Server1, Laptop0 to PC0 and PC0 to
Laptop0 succeeded. Four successes and three failures. No intervening
route change. Cache warm-up is a HYPOTHESIS, the table cannot give a
cause. VERIFIED only for these simulator interactions. No .pkt save
dialog was opened. Newly placed GUI routers in Netlab now require
explicit port activation, preserving existing projects and Python defaults.

**Matched layout.** In the output directory, routed_office.py creates
the same seven adjacencies, aliases and addresses with Network, mapping
router Gi0/0 and Gi0/1 to Netlab ports 1 and 2. Switch0 ports 1, 2 and 3
lead to PC0, Server0 and Router0. Switch1 ports 1, 2 and 3 lead to
Router1, Laptop0 and Server1. The browser's readDesign read the exported
JSON as 8 nodes, 7 links. With development/infra/local/console and the
output directory on PYTHONPATH, call routed_office.build(), set_link on
Router0 and Router1 for True, False, True, then ping both ways between
PC0 and Laptop0 and both ways between Server0 and Server1 at each step.
All four reported 21 virtual ms on each intact run, all four timed out
at 2000 virtual ms during disconnection. Exit 0 for the 12 assertions.
Separate Netlab runs start fresh. They did not reproduce Packet Tracer's
first failures. No simulator timings are wall-clock network latencies.

**Component checks.** The first 48-card draft lacked five PCIe lengths.
Added nominal lengths from the sources keyed by source or lengthSource
in components.json. 6.6 and 10.5 inches × 25.4 rounded up to 168 and
267 mm. SXM has no PCIe slot width or length. Added 12 GeForce FE boards
and four server cards, giving 64 total. Lab chassis budgets are explicit
assumptions. Device tests check catalog source keys, fit, conflicting
form factors, PSU thresholds, VRAM placement and invalid imports.

**Browser check.** Five floors + GPU, Physical, expand device, filter
L40S. A background drag on the initial HTML drag handler selected the
card but left bay 3 empty at 544 W. Click-to-place worked. Replaced this
with a shared, local pointer handler. In a fresh build, drag alone set
bay 3 and raised 400 + 2 × 72 = 544 W to 894 W (+350 W). Dragging a
4090 into bay 4 was refused and power stayed at 894 W. Desktop showed
floor(24/16) × 2 + floor(48/16) = 5 whole replicas. Inbound GET from h1
reached h6 in 41 virtual ms. Dragging a router onto this canvas added
one router with Gi0/1 disabled. Undo restored 6 hosts, 6 switches and
11 links. Prior browser check on the original 2-card layout used
Save config on s1, shut Gi0/5, then restored startup. GET changed
from 41 virtual ms to timeout at 30000 and back to 41.

**Integration with DISCOVERY-01.** Offline only, against the concurrent
producer in the shared tree. Used test_model.pair() and NOW, then
site_report(build_model(pair(), NOW), "paired") → project_site at NOW
and NOW + 300 seconds. Exit 0. Both yielded three devices, one reciprocal
and one one-sided link. Status moved from reported to stale. This is a
contract check using a fixture, not a survey of any physical site.

**Custom boards and final checks.** The custom design tile initially
supported selection only. Added project-scoped reuse and the same drag
as catalog cards. An explicitly user-defined 200 W test board moved the
five-floor plan from 544 to 744 W, reappeared as custom, and disappeared
after Undo. Repeated L40S drag and HTTP GET gave 894 W and 41 virtual ms.
In development/infra/local, `python3 -B -m unittest discover -s console -q`
ran 62 tests, `node --test console/*.test.cjs` ran 33, and
`cargo test --locked -q --manifest-path netlab/Cargo.toml` ran 10 + 4 +
20 = 34. Each exited 0. Ruff flagged import order during development,
fixed before rerunning the check. These checks cover local logic, file
validation, UI interactions and the native lab. Hardware deployment,
component certification, mutation, load and cross-OS runs for this
revision are NOT_RUN.

The first staged check_secrets failed on the long public H200 NVL
retailer URL in components.json (high entropy). Substituted the
product brief p. 7 for the same nominal 10.5-inch two-slot specification.
The unchanged scanner then returned OK, exit 0.

### 2026-12-28 · DISCOVERY-01 handoff and NETLAB-LIVE

REPORTED by the collector task at bda2e36, docs/DISCOVERY.md §§ What the
lab found and Task record. ADR-072's first two layers now have an
implementation. Three saved REF-VM runs report 14/14 checks each. The
initial missing gateway finding and dropped unnamed port led to KF-157
and KF-158. An intermittent floor loss was traced to bridge address
selection in the lab. The four mutation suites went from 7 + 2 + 13 + 48
= 70 survivors to 4. No physical switch or vendor agent was exercised.

NETLAB-LIVE read the embedded v1 reports in
docs/evidence/discovery-01-refvm-run{1,2,3}.json via read_artifact and
project_site at each observation time. The first replay stopped at the
empty control with Invalid inventory. Counting each case separately
gave 3 × 5 nonempty reports and 3 empty controls. The baseline had
21, 20 and 21 inventory rows respectively, including learned addresses.
All three had 6 reciprocal links before the cut and 5 after. The v1
station count cannot stand in for a count of physical machines.

No live site.json was located in the project or indexed home files.
network_view.network_snapshot on this Mac returned 20 local address
rows, 0 usable remote cache bindings and 40 TCP + 13 connected UDP
= 53 sockets to 32 distinct remote addresses on a repeat read. No
diagnostics. Numeric netstat -rn -f inet and inet6 showed default routes
missing from the console. Extend the existing passive snapshot, keep
source-reported adjacencies separate and compare successive reports.

NETLAB-LIVE results, 28 December 2026. The new NetworkProjection tests
first failed on two missing route functions. The new terminal tests first
failed on the absent session and description support. Ruff later caught
two shadowed imports in the route tests. Used mock.patch explicitly.

* VERIFIED on macOS, local console with network and lab enabled, no
  Ethernet sample. Browser Pause recorded 13 interface groups, 7 default
  next hops, 0 usable cached neighbors, 37 remote addresses and 59 sockets.
  Applying TCP highlighted 43. A peer marked TCP × 5 had 5 socket rows.
  Clearing, resuming and reloading later gave 23 addresses and 42 sockets
  at 18:14:08 local. These are observations at different times. The
  managed report stayed unavailable throughout.
* VERIFIED in an independent loopback viewer using only the site sections
  from discovery-01-refvm-run1.json, original timestamps. Replacing
  baseline with cable_cut by atomic rename changed the diagram from
  7 to 6 participating nodes and 6 to 5 reciprocal links. Both snapshots
  displayed Stale. Clicking Device 2 selected its port back to Device 1.
  The ordinary dashboard was unaffected. No network identifiers were
  saved from the Mac. The archived copy was removed after matching it
  against the source. The view now keeps masked numbers stable across
  reordering for identities still present, covered by an additional test.
* VERIFIED in the native simulator via the browser. Load Three routers,
  Run once, choose r1. Configuration refused before enable. Set description
  on GigabitEthernet0/7, save config, disable that port, repeat, restore
  startup and repeat. Tests showed h1 → h2 completion, failure, completion
  at 25, 2000 and 25 virtual ms with 0, 1, 0 link drops respectively.
  The interface label appeared on the physical jack and in Config.
  Neither real traffic nor automatic failover was measured.
* From development/infra/local, python3 -B -m unittest discover -s console
  -q (65), node --test console/*.test.cjs (42), cargo test --locked -q
  --manifest-path netlab/Cargo.toml (10 + 4 + 20 = 34), Ruff check and
  format --check on changed Python, Prettier --check on changed JS/CSS
  and git diff --check all exited 0. Native Linux and Windows route
  collection, real managed switch, fault injection under load, fuzzing,
  soak, physical enforcement and mutation of this console change NOT_RUN.

The staged scanner rejected the long public Cisco lab PDF URL in
NETLAB_BLUEPRINT_REVIEW.md as high entropy. Replaced the link with the
publisher, exercise number and title. Scanner policy unchanged.

### 2026-12-28 · DISCOVERY-02 · publishing from macOS

Answering the NETLAB-LIVE handoff. Before confirming the path, the publisher was
tried on this Mac with a reserved address (192.0.2.1). `/usr/bin/snmpbulkwalk` is
5.6.2.1 and printed "Unknown authentication type" for SHA-256, then timed out, so it
had sent something. To find out what, Homebrew's snmpd 5.9.5.2 was run on
127.0.0.1:16161 with one SHA-256 user and one MD5 user sharing secrets. The first
attempt was inconclusive: "Unknown user name" in all four cases, because the agent
had been started with too few modules. With its defaults:

| client told SHA-256 | SHA-256 user | MD5 user |
|---|---|---|
| macOS 5.6.2.1 | authentication failure | **answered** |
| Homebrew 5.9.5.2 | answered | authentication failure |

Fixed as KF-159. The same trial showed an empty report replacing the previous file
(KF-160). REF-VM 14/14 twice on the final code. Mutation testing: snmp 56 of 59
killed, crawl 70 of 71, survivors unchanged in kind from DISCOVERY-01.

NOT_RUN: any physical switch, repeated scanning, publication from Linux to a
console on another machine.

### 2026-12-28 · DISCOVERY-03 · repeated scans and what changed

The rule chosen first: absence is reported only by something that could have seen it.
Each scan is compared with an inventory, not with the previous scan. The lab then
showed four times that the rule had not been followed far enough.

1. outage part, 3 of 4 steps failed: `host_silent` for two hosts with no known port and
   for a server known only through the router. Exempted both; 4 of 4 twice.
2. Reasoning about real ageing times (300 s on a Linux bridge), not a failing run,
   showed the exemption was too narrow: every idle computer would be reported. The
   rule became "its port is down". Two controls were added to the lab: bridge ageing
   set to 3 s so that all ten office computers are forgotten, and an unplugged
   computer that the router still lists.
3. Two lab faults. The router dropped its entry if the cable was cut within seconds of
   traffic, while the entry was in state DELAY; the lab now waits for it to settle. And
   the outside switch's second address was seen only if that switch happened to speak;
   the lab now makes it speak.
4. With those fixed, the idle control failed in both runs: `finding_cleared` for
   `several_stations_on_one_port`, because one of two addresses had been forgotten.
   Same cause, in findings. Fixed; all parts passed twice.

Mutation testing: a `watch.py` mutant killed in one run survived the next. By hand it
was killed 3 of 3. Cause: compiled-file reuse in `tools/mutate.py` (KF-162). On the
corrected tool: `changes.py` 105 of 105 killed, `crawl.py` 74 of 75, `model.py` 42 of 42,
`scope.py` 16 of 16, `snmp.py` 58 of 59, `watch.py` 21 of 27. The six in `watch.py`: two are
signal handling, which the lab exercises by stopping the process; the others are an empty
write, the exact journal size limit, an explicit close and the `__main__` guard.

One earlier claim was wrong: two `snmp.py` survivors were recorded as covered by a later
check. For OID values they were not, and a stray line was joined to the value. Tested now.

NOT_RUN: physical switches, vendor agents, long soak, load, an interval other than 5 s
in the lab, and mutation of other modules on the corrected tool.

### 2026-12-28 · DISCOVERY-04 · changes shown in the console

The site report gained a version 2 (ADR-073 amendment). The console compared successive
maps, which calls a quiet computer missing, so for a version 2 report that comparison is
off and the watcher's own changes are shown.

1. Comparing limits before writing: 8192 tracked against 1024 displayable (KF-164).
2. The first browser run was stopped by the page's content security policy, because the
   test driver evaluated a string. The driver was changed, not the policy.
3. The second never rendered. The console log had no network request, so the page had
   stalled. Ten loads: 3 stalled with some scripts failed. 240 requests, 12 at a time:
   31 reset. Queue raised from 5 to 128: 0 of 240, 0 of 30 loads (KF-163).
4. "Warning started" did not say which warning. It does now.

VERIFIED: the watcher in REF-VM, its report on this Mac, a console reading it and
Chrome showing it, in one live run (`discovery-04-console-live.json`). Lab parts hosts,
outage and unplug passed, each step now also requiring the change in the published
report. Mutation testing: `watch.py` 30 of 36, `site_report.py` 78 of 88. The new
lines in `site_report.py` have no survivor; the ten are in earlier code and are open.

NOT_RUN: a physical switch, Safari and Firefox, a console on Linux or Windows.

## 2026-12-28 · NETLAB-ROUTER-FEED · macOS evidence and responsive device configuration

Developed against dc3f221 in an isolated checkout during DISCOVERY-04, then
applied the console changes to d5fdf89 after that claim was released.

- Mac observation, VERIFIED. The `netstat -rn -f inet` default route on the
  primary adapter matched the installed `ipconfig getoption` router and server
  identifier. The first read of `arp -an` returned no binding. Of 16 rows from
  `ndp -an`, 15 belonged to this host and one was incomplete, leaving 0 usable
  remote bindings. The workstation report still had 2 records (host + router)
  and 0 physical cables. Socket peers and tunnel routes were excluded.
- The DHCP data did not establish the manufacturer. The macOS `scutil`
  Global/IPv4 and primary Service IPv4 dictionaries agreed and the local
  `ipconfig getsummary` verification was true. `update-registry` installed
  54,919 distinct assignments from the IEEE MA-L, MA-M and MA-S CSV files
  at https://standards-oui.ieee.org/ (count of distinct assignment keys in
  the download, 2026-12-28 UTC). `network --local-report` and WebKit both
  showed PPC Broadband Inc. as registrant. The local panel showed no raw MAC.
  Association list, physical ports, exact model and device total unknown.
  No device probes, router login or manual client exports. A read-only
  controller client feed is still needed for that evidence.
- WebKit on dc3f221 with a GPU server placed, before correction. Measuring
  `scrollHeight > clientHeight + 1` found overflow on all 64 catalog buttons.
  The first measured 36 CSS px high with a 46 px scroll height. The scrolling
  grid now uses max-content rows. Launch actions use flex gap instead of
  collapsing margins. The 768 × 800 view measured a 12 px horizontal gap.
- `check_layout.py webkit` and `check_layout.py chrome` in the console
  directory both exited 0. Each checks 19 viewport sizes × 4 views = 76
  combinations including 320 px and 1920 px widths, plus menu, 24 jacks,
  VLAN entry, save, removal and restore. Firefox twice stalled before the
  first layout check and was interrupted (130). Firefox layouts NOT_RUN.
- The library uses 3 router and 4 switch port profiles in components.json.
  A first Python integration test supplied just a router and switch, rejected
  by the native validator for insufficient endpoints. Added a host and an
  addressed router interface, retaining the validator. From the console
  directory `python3 -B -m unittest discover -q` ran 79 tests, `node --test
  *.test.cjs` ran 47, and `cargo test --locked --manifest-path
  ../netlab/Cargo.toml` ran 20. All exited 0. These results cover simulated
  chassis, CLI and GUI behavior. Physical switching, other operating systems,
  soak, mutation of these UI changes and comprehensive IOS parity NOT_RUN.

### NETLAB-ROUTER-FEED · follow-up after 446bfbd

The clean checkout gate for 446bfbd reported merge eligible (5,483 executed
in the full suite). A longer hostname in the routed editor then exposed a
clipped From selector. Its one-quarter share of the row was too small.
Stacked both fields in a narrow dock and shared space evenly elsewhere.
Added a fit filter calling the actual GPU installation validator.
`check_layout.py chrome` and `check_layout.py webkit` each exited 0 for
19 viewport sizes × 5 panels = 95 combinations. A browser drag placed
an R4 with four jacks. After selecting S24 port 24, setting access VLAN 10,
adding its gateway and enabling routing, the CLI showed all four commands
and the selected jack was still 24.

The `Program.test_chassis_forward_across_vlans_or_two_routers_and_recover`
designs were run through `Network.ping` from a laptop to a GPU server.
The S24 path delivered in 9 virtual ms, timed out at 2,000 virtual ms with
the laptop cable down, then delivered in 9 virtual ms. The S24–R2–R4–S8
path measured 21, 2,000 and 21 virtual ms with the inter-router cable cut
for the middle run. Loading the exported six-device project through Netlab
and clicking Run once also gave 21 virtual ms. These are simulated times.

### NETLAB-CLIENTS · 2026-12-28 · Workstation visibility

Claude Code reviewed the evidence rules with no tools or live addresses.
The controller alternative used the GenieACS device projection and TR-181
Hosts table. No such service was configured. Removed the uncommitted
prototype when the owner clarified that other devices must not be accessed.
No controller requests ran. A user-requested browser visit to the installed
gateway encountered an untrusted certificate and later showed an XPON ONU
login. No credentials entered by Codex. Neither that label nor the offline
IEEE organization identifies the exact product or supplies its client list.

On this Mac, network_view.network_snapshot(local_report=True) and the row
counts from _mac_cache on arp -an and ndp -an gave zero IPv4 rows and
16 IPv6 rows. Of those, 15 were local and one was unresolved, leaving
16 − 15 − 1 = 0 usable neighbor addresses. read_local_site() still had
one station and one router, zero links. A separate snapshot counted 42
sockets (32 TCP + 10 UDP) with 22 distinct remote addresses. These samples
are time dependent. No subnet survey, login or client export was performed.

Reused local_inventory._bindings for the publisher and workstation_view.
With no published file read, network_snapshot(local_report=False) showed
one DHCP-supported router in 179 ms. Enabling the local report added a
comparable binding in 239 ms. Repeating on the final code gave 180 and
301 ms. Each duration is the difference of two time.monotonic() readings
multiplied by 1000 and rounded. Single samples, no latency guarantee.

Claude Code's second review recommended same-address gateway replacement,
an interrupted refresh, expiry and eviction tests. The regression tests
cover binding conflicts and changes, partial and reordered observations,
gaps, the 300-second boundary and 65 labels against a capacity of 64.
Test data also exercise Windows, Linux and macOS prefix parsing, including
bad masks and ambiguous address ownership. No raw hardware IDs recorded.

The loopback Live network UI showed the DHCP gateway and no other local
peer addresses. Two refresh timestamps read 20:51:29 and 20:51:32 local
time, three seconds apart. The optional managed report was missing, so
the console logged one collection warning. After restarting on final code,
the page at 20:53:50 showed two rows in the independent workstation report
and unknown router client total. For 320, 390, 768, 1024 and 1440 CSS px
viewports, scrollWidth minus clientWidth was zero for the document and
local map at all five widths. The local map measured 290, 360, 663, 908
and 1165 CSS px respectively.

From development/infra/local/console, python3 -B -m unittest discover -q
(85 tests), node --test *.test.cjs (50 tests), cargo test --quiet --locked
--manifest-path ../netlab/Cargo.toml (20 tests) and Ruff check and format
--check on the four changed Python files exited 0. NOT_RUN on a physical
second client, a real gateway change, native Linux or Windows. The view
cannot determine which devices belong to the owner or enforce on them.

### NETLAB-WIFI-SCOPE · 2026-12-28 · What one Wi-Fi station can know

**Question.** Can one Mac account for every client of its existing Wi-Fi
network with no router access, no client installations and no traffic to
other devices? Claude Code independently reviewed the question with tools
disabled. It received the constraints only. Its answer is a design review.
The following results come from the Mac.

**VERIFIED on this Mac at 2efd247.** Using /usr/bin/swift with CoreWLAN,
enumerate CWWiFiClient.shared().interfaces() and check powerOn() and
interfaceMode(). One radio was powered on in station mode. Compare that
interface name in memory to the observed router_identity interface in
network_view.network_snapshot(local_report=True). It matched. The same
interface and gateway address had a workstation peer with role router and
source lease. This establishes the Mac's path to a gateway. A gateway and a
Wi-Fi access point can be separate devices.

From the project root, python3 -B development/infra/local/console --json
network exited 0 with and without --local-report. The first read did not
load the published inventory. Both found one lease-supported gateway.

Set PYTHONPATH to development/infra/local/console. Call network_snapshot
with local_report=True at monotonic offsets 3 × i seconds, i from 0 to 20.
The 20 intervals span 60 seconds. Including the last read, elapsed time
was 60.2 s. Round 1000 × (end − start) for each read in monotonic seconds.
The median of 21 reads was 224 ms and the maximum was 431 ms. Each had
zero issues, workstation observed, local_site reported, one gateway and
zero other workstation peers. Each cache had 16 rows, 15 local and one
unresolved, leaving zero usable rows. Counts only were retained. Repeated
reads of the same tables are correlated and cannot estimate client coverage.

**Conclusion.** A quiet phone can be associated without changing any of
these inputs. A visible neighbor may be wired. Two networks with different
Wi-Fi memberships can therefore yield identical workstation evidence.
Completeness is unidentifiable from those inputs. A longer window does
not resolve this. Whether this particular network isolates clients, the
ground-truth association count and the identity of other clients are NOT_RUN.

**Alternatives.** Keep automatic local observations. Bonjour describes
advertised services only. For actual Wi-Fi membership, a read-only feed
from the operator covering each access point could preserve a single
Annulon installation without sharing router passwords. No such feed is
configured. Require freshness, active status, coverage and AP identity
before reporting a total. The current switch collector has no wireless
reader (docs/DISCOVERY.md, line 167). No probes, device login, packet
capture, wireless reconfiguration or client installations were performed.

References include [Apple's station and access point modes](https://developer.apple.com/documentation/corewlan/cwinterfacemode),
[Bonjour services](https://developer.apple.com/bonjour/index.html),
[Cisco's documented isolation behavior](https://documentation.meraki.com/Wireless/Operate_and_Maintain/How_Tos/Firewall_and_Traffic_Shaping/Wireless_Client_Isolation)
and the [Broadband Forum associated-device table](https://usp-data-models.broadband-forum.org/tr-181-2-14-0-usp.html).
