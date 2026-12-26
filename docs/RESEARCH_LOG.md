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

The watch begins roughly two to three seconds after the restriction is
applied (one probe pair takes that long when the workload's probe has
to time out), so the first open sample at 7.7 s is past the 8-second
deadline measured from application, and the kernel reported 7 s
remaining at the moment of application. The resolution of this run is
about one second; it shows the restriction ended at the deadline to
within that, not more finely.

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
