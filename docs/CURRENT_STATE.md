# CURRENT STATE

> **Product name: Annulon** (ADR-034). Shared package `annulon`;
> the SDN integration remains `sdnguard`.
>
> **Scope changed 2026-09-20 (ADR-027).** The product is a local-first security
> agent for an ordinary Linux cloud server. SDN topology integrity is one
> optional protection pack. Everything below that predates this line describes
> the SDN pack, whose evidence remains valid within that scope.

Updated at the close of P1. Status vocabulary: VERIFIED / SUPPORTED_BY_STATIC_ANALYSIS /
REPORTED / HYPOTHESIS / NOT_RUN / BLOCKED.

## Verified progress

| Milestone | Status | Evidence |
|---|---|---|
| P0 context firewall | VERIFIED | `pytest tests/tools` — 82 passed |
| P1 project memory | VERIFIED | `pytest tests/memory` — 59 passed |
| P2 legacy comprehension + migration spec | VERIFIED (docs) | LEGACY_CAPABILITY_MAP, LEGACY_SECURITY_MODEL, PYTHON_MIGRATION_MATRIX, ARCHITECTURE |
| P3-DOMAIN-01 value identities | VERIFIED | 163 domain tests; 306 total |
| P3-DOMAIN-02 host types | VERIFIED | 238 domain tests; 381 total |
| P3-DOMAIN-03 security events | VERIFIED | 290 domain tests; 433 total |
| P3-DOMAIN-05 clock abstraction | VERIFIED | 309 domain tests; 452 total |
| P3-DOMAIN-04 property tests | VERIFIED | 6 invariant families; 481 total |
| P4-TOPO-01 port state | VERIFIED | 508 total |
| P4-TOPO-02 switch/link lifecycle | VERIFIED | 532 total |
| P4-HOST-01 host table | VERIFIED | 560 total |
| P4-MOVE-01/02 movement state machine | VERIFIED | 609 total |
| P4-PROBE-01/02 probe manager | VERIFIED | 640 total |
| P4-DETECT-01/02 detectors | VERIFIED | 665 total |
| P4-POLICY-01 / EVIDENCE-01 | VERIFIED | 38 policy tests; 730 total |
| **P4 complete** | VERIFIED | full chain, no OpenFlow dependency |
| P5-OF-01 framework selection | VERIFIED (ADR) | OS-Ken candidate; conformance NOT_RUN |
| P5-OF-02/03/07 adapter + controller | VERIFIED | 26 adapter tests; 766 total |
| P5-OF-04/05/06 packet normalisation | VERIFIED | 37 parser tests; 803 total |
| P5-OF-06/08/09, real adapter | UNBLOCKED | lab substrate now exists |
| **P6-LAB-01 Linux/OVS lab** | **VERIFIED ON REAL HARDWARE** | Ubuntu 24.04.4, kernel 7.0.0-1012-aws, OVS 3.3.9, dpid 0000aabbccddeeff |
| P6-CLOUD-SEC-00 credentials | VERIFIED | scoped role, temporary sessions, 19 checks / 0 unexpected |
| **P6-OF-01 / LAB-02 / LAB-03** | **VERIFIED ON REAL OVS** | real OpenFlow 1.3 session, real PacketIn -> HostObservation, ground truth matched |
| Stage 2+ | NOT_RUN | — |

## Repository layout (ADR-020)

The legacy Floodlight/TopoGuard tree has been removed from `main` (ADR-045)
and preserved at the tag `archive/java-topoguard-research`. It was a
long-lived branch until ADR-059 made `main` the only branch. The repository
is now Python only:

```
development/src/annulon      the platform
development/src/sdnguard     SDN integration, one optional pack
development/infra            lab and experiments
tools/ docs/ memory/         governance
```

The recovered-knowledge documents are kept deliberately: the reasoning about
what the research intended, and which behaviours were rejected, is the part
worth having.

## What exists

- `development/src/sdnguard/` — the system (domain, topology, hosts, probes,
  detection, policy, observability, adapter, controller)
- `development/infra/` — the AWS/Linux/OVS lab
- `tools/context_policy.{yaml,py}`, `redact.py`, `repo_query.py`,
  `safe_exec.py`, `safe_test.py`, `safe_diff.py`
- `memory/policy.json`, `tools/memory_store.py`, `tools/memory.py`,
  `tools/agent_session.py`
- Eight durable documents in `docs/`, `AGENTS.md`, `CLAUDE.md` (import only)

## What does NOT exist yet

`src/sdnguard/domain/identity.py` — `DatapathId`, `PortNumber`,
`PortIdentity` as frozen value types, standard library only.

No controller, no OVS lab, no detector, no policy engine, no feature pipeline,
no model artifact, no AWS lab. The Java Floodlight tree is untouched and is
reference material only (ADR-004).

## Blockers

- **B-1** RESOLVED (2026-09-20). An AWS EC2 lab now provides a real OVS
  kernel datapath: `openvswitch` module loaded, datapath types `[netdev,
  system]`, four namespaces on explicit veth pairs, traffic proven to cross
  the datapath with **zero packets** on the EC2 management interface.
- **B-5** MITIGATED. Normal operation runs on temporary STS credentials from
  `sdnguard-lab-role` (ADR-023), verified by 19 allow/deny/control checks with
  0 unexpected results. Root keys are still active. See below.

## ROOT_KEY_REPLACEMENT_READY — OWNER_ACTION_REQUIRED

The replacement credential path is live and proven. Deactivating the root keys
is deliberately **not** automated, because a mistake there locks the account.

Exact manual steps for the owner:

1. Sign in to the AWS console **as root**.
2. Account menu -> **Security credentials**.
3. Under **Access keys**, find the key currently configured on this
   workstation's `default` CLI profile.
4. Choose **Deactivate** first, not Delete.
5. Confirm the project still works: `development/infra/lab/verify_credentials.sh`
   should still report 0 unexpected, since it uses the `sdnguard` profile.
6. Once satisfied, return and **Delete** the deactivated key.
7. Optional but recommended: enable MFA on the root user and stop using it
   for anything except account-level administration.

Afterwards, KF-19 can be closed and P11-AWS-02 becomes completable. Until
then P11-AWS-02 must be reported as incomplete.
- **B-2** The legacy Java build expects JDK 11; the host has JDK 17 and
  `build.xml` pins `source/target=1.6`. Marked
  `LEGACY_JAVA_RUNTIME_NOT_REQUIRED_FOR_CURRENT_MIGRATION`. Not a blocker; no
  JDK will be installed unless a specific unanswered behavioural question
  requires executing Java. Status: OPEN, not on the critical path.

## Governance

The merge gate is executable (`tools/merge_gate.py`, ADR-031). `python
tools/merge_gate.py run --task <ID>` produces a commit-bound result; `merge`
refuses anything that is not PASS, with no override. KF-23 is covered by a
test that performs a real merge attempt in a throwaway repository.

## V2 status

| Track | State |
|---|---|
| SDN pack (P0–P6) | physically evidenced; see the table above |
| V2 shared core | **V2 SHARED SEMANTICS FOUNDATION** — completion semantics, common event envelope, entity refs, capability manifest |
| Cloud host agent | **real process -> event -> evidence -> finding, on real Linux** with a passing negative control; no containment |
| AI security | NOT_RUN |

No host, cloud, identity or AI protection capability exists: there is no
sensor, no agent, no host detection and no containment. Completed SDN task IDs
are **not** evidence for any of them. What V2-CORE-01 delivers is contracts
and their tests, not protection.

## Current task

P2-MIGRATION-01 complete. The objective changed by owner direction: the Java
POC is archaeology, not a system to repair. Audit findings are retained in
KNOWN_FAILURES.md and converted into Python design requirements and tests via
PYTHON_MIGRATION_MATRIX.md.

## Exact next action

> Kept current deliberately. AGENTS.md §1 points every new session at this
> file, so a stale entry here does not just age — it misdirects. This section
> said "V2-SAFE-02 on branch `feat/v2-safe-02-privileged-broker`" until
> 2026-10-15, long after that work shipped and after ADR-059 abolished
> working branches.

**Updated 2026-10-15.** Nothing is in flight. Work happens on `main`
directly (ADR-059); commit, then run
`python tools/merge_gate.py run --task <TASK-ID>`.

The Ubuntu/x86_64 release blockers are closed on the development side. What
remains is owner-level or deliberately deferred, and none of it is a code
change this session can make:

| item | kind | where |
|---|---|---|
| publish the `archive/java-topoguard-research` tag | owner — 403 on push | this file, below |
| rotate the three committed lab CA keys (KF-35) | owner — published history | KF-35 |
| replace the root AWS access keys (KF-19) | owner — account credentials | KF-19 |
| `NETWORK_TELEMETRY_EBPF` | NOT_RUN, advantage measured and narrow | capabilities.json |
| `SDN_FABRIC_CONTAINMENT` | NOT_RUN | capabilities.json |
| Fleet / cloud / AI | NOT_IMPLEMENTED, explicitly not started | capabilities.json |

The two NOT_RUN capabilities are the only remaining development work, and
both are scoped additions rather than release blockers — the shipped profile
does not claim either.


## Owner action — committed lab CA private keys (KF-35)

Three Containerlab CA private keys are in the public history of `main`. They
are gone from the current tree and are low-impact (ephemeral lab TLS, no
access to any real system), but they are real private keys in a public
repository. Removing them requires rewriting published history, which is an
owner decision.

Option A — accept and move on. Defensible: the keys are worthless outside a
lab that no longer exists, and the tree is already clean. No action.

Option B — purge from history:

```bash
# Requires git-filter-repo. Rewrites every commit; all clones must be re-cloned.
git filter-repo --invert-paths --path-glob '*/.tls/ca/ca.key' --path-glob '*/.tls/ca/ca.pem'
git push --force origin main 'refs/tags/archive/java-topoguard-research'
```

Coordinate before running it: a force-push to a public repository breaks
every existing clone and fork. `git filter-repo` rewrites tags along with
commits, so the archive tag must be force-pushed in the same pass or it will
keep pointing at an unrewritten commit and reintroduce the blobs.

## Owner action — the archive tag is unpublished (REMOTE_PUSH_BLOCKED)

**Updated 2026-10-15.** `main` is now published: `origin/main` and local
`main` are both at `5f3de01`, so the Annulon work and the removal of the Java
tree are on the public repository. The earlier note here — that `main` was 25
commits ahead and the published repository still showed only the Java tree —
is superseded.

Writes from this machine are still refused. `git push origin tag
archive/java-topoguard-research` returns HTTP 403: the authenticated GitHub
account is `mbkirusa`, the repository is `BharadwajMahanthi/SDN-ML`, and that
account has no write access. Attempted once and recorded; not retried, and no
remote history altered.

Consequence, stated narrowly: the tag `archive/java-topoguard-research` exists
only on this machine. The **commit** it names is already on `origin` —
`git merge-base --is-ancestor` confirms it is reachable from `origin/main` —
so what is missing publicly is the name, not the history. Nothing is
disclosed by publishing it that is not already published, and nothing is lost
while it is unpublished beyond the label.

Resolution is owner-level, either:

- authenticate as the repository owner — `gh auth login` as
  `BharadwajMahanthi`, or add that account with `gh auth switch`; or
- grant `mbkirusa` write access to the repository.

Then:

```bash
git push origin tag archive/java-topoguard-research
```


## V2-SAFE-02 — the privileged broker (complete, 2026-09-21)

A separate broker process now owns every privileged action. The core can ask;
it cannot decide and it cannot act.

**Verified by execution:**

- Caller identity comes from the kernel, over a real Unix socket:
  `SO_PEERCRED` on Linux, `LOCAL_PEERCRED`/`LOCAL_PEERPID` on Darwin. A uid
  absent from the broker's own map is `UNKNOWN_CALLER`, which no policy
  grants. Root is not special-cased into the core.
- The broker refuses to start where peer credentials are unavailable, rather
  than trusting the payload.
- Experiments A–F all pass: unauthorized caller, authorized request, unknown
  action type, protected target and destination, oversized TTL, and broker
  unavailable yielding `ENFORCEMENT_UNAVAILABLE` — which is a distinct
  outcome from `DENIED`, with no fallback path in which the core acts itself.
- Intent is journalled and fsynced *before* the OS is touched; a test fails
  the backend mid-apply and asserts the journal already knew.
- Restart, expiry and reconciliation: the replay cache is rebuilt from the
  journal, orphaned state is removed, and records whose state is gone are
  closed so they stop counting against the active-action ceiling.
- Fuzzing found four defects that produced an **ALLOW**, all now fixed and
  regression-tested (KF-36). 3,000 seeded randomised cases plus exhaustive
  per-field hostile values reach the backend zero times, with a positive
  control proving a valid request still succeeds.
- **Cross-platform, same code:** 363 response tests pass on macOS natively
  and on a real Linux kernel (6.12.76-linuxkit, aarch64) via
  `development/infra/local/lab.sh`.

**Not yet verified:** nothing is physically enforced. The only backends are
`UnavailableEnforcer`, which refuses, and `RecordingEnforcer`, which is a
test double reachable from no production entry point. Real `nftables`
containment is V2-SAFE-03. Until then, no containment claim is supported by
anything but unit evidence.

Measured: 0.138 ms per denial-path request including the fsync.


## V2-SAFE-03 — first physical containment (complete, 2026-09-21)

**FIRST ANNULON PHYSICAL CONTAINMENT**, on a real Linux kernel.

    HOST:               macOS (arm64)
    ENFORCEMENT KERNEL: Docker Desktop Linux VM, Linux 6.12.76-linuxkit
    MECHANISM:          Linux nftables, meta skuid

Verdict from `annulon.response.verification`, not from the harness:
`COMPLETE / TRUSTWORTHY / CONTAINED`, zero unmeasured fields.

Target: dedicated synthetic uid 1500. Traffic before OPEN, during
TimeoutError, after OPEN; unrelated uid 1600 OPEN throughout; negative control
OPEN; foreign tables unchanged; expiry driven by the broker's own sweeper.

**Adversarial results that changed the product:**

- KF-38: an IPv4-scoped rule leaves IPv6 open. The capability is now named
  *IPv4 egress restriction*, and every result carries a `Coverage` value.
- KF-37: `nft` text output is forgeable by the comment it describes;
  ownership is read from JSON only.
- KF-39: the bypass harness measured root's socket rather than the target
  uid's and nearly reported a false "established connections survive"
  finding. Corrected: established connections are blocked.

**Measured mechanism semantics** (published by `inspect_state()`): new
connections blocked, established blocked, fork blocked, exec blocked, uid
escape not possible without privilege, shared uid also contained, IPv6 not
restricted under a v4 rule.

**NOT_RUN:** mutation testing, concurrency, full crash matrix, load, soak,
packaging, and any containment claim on Ubuntu/EC2.


## V2-SAFE-04 — the authorization boundary, attacked (complete, 2026-09-21)

The core is treated as hostile: every request in `test_compromised_core.py`
is syntactically valid and each one tries to obtain slightly more authority
than policy grants.

**Mutation testing became a gate (ADR-051).** `tools/mutate.py` flips
comparisons, swaps `and`/`or`, removes `not` and deletes guard bodies one at
a time, then asks whether the suite notices. It found that the suite was
green while every authorization boundary could be moved by one character
(KF-42). Results after closing the gaps:

| module | killed | survived |
|---|---|---|
| `contract.py` | 91 | 0 |
| `nftables.py` | 72 | 0 |
| `policy.py` | 47 | 1 (verified equivalent) |
| `broker.py` | 52 | 0 |
| `verification.py` | 34 | 0 |

**Defects found and fixed:**

- KF-40 — a target uid had several spellings. Arabic-Indic, Devanagari and
  fullwidth digits all satisfy `isdigit()` and convert via `int()`, so
  `١٥٠٠` resolved to uid 1500 and was authorized;
  `01500` was a second spelling of the same uid. Now canonical ASCII only.
- KF-41 — the mutation tool corrupted a concurrent test run by rewriting
  source in place. Now holds an exclusive lock and restores on signal.
- KF-42 — every limit tested inside and outside its range, never at it.

**`verify_all.py` gained `security_invariants`**, which asserts every
invariant in `docs/invariants.json` maps to test files that exist. It failed
on its first run: three invariants pointed at paths that had never existed.

**Physical evidence** (`docs/evidence/v2-safe-04-unauthorized.json`): eight
unauthorized requests through the live socket to a broker wired to the real
nftables backend. All denied; the *whole* `nft` ruleset byte-identical before
and after each one; traffic unchanged; no rule created by any denial. The
positive control in the same run was applied and contained, so "everything
was denied" cannot be explained by a broken broker.

**NOT_RUN:** load, soak, packaging, supply chain, reboot semantics, and
anything on Ubuntu or x86_64.


## V2-SAFE-05 — crash, restart and reconciliation (complete, 2026-09-21)

The broker is killed at every meaningful point in an action's life, and the
only question asked after each restart is whether the durable record agrees
with what the host actually holds.

**Physical evidence** (`docs/evidence/v2-safe-05-recovery.json`) — all
against a real kernel, with a rule genuinely installed and the broker
genuinely discarded:

| case | result |
|---|---|
| containment survived broker death | yes, traffic still blocked |
| deadline survived the restart | new broker expired it, rule removed, traffic restored |
| rule present with no journal entry | removed as an orphan |
| journal active with rule missing | record closed |
| foreign rule inside Annulon's own table | **left untouched**, classified UNKNOWN |
| table removal while a foreign rule is present | refused |

The foreign-rule case is the one worth the effort. A rule shaped like ours
but carrying an unknown format version was installed directly with `nft`;
reconciliation left it in place, reported it as unknown, and refused to
remove the table it sits in.

**Unit crash matrix**: crash before authorization, during apply, after apply
before journal, during TTL, during release; journal write failure; truncated
journal tail; clock rollback and forward jump. Plus four concurrency races —
duplicate request, expiry versus release, the active ceiling under a race,
and reconciliation running against live requests.

**Reboot semantics (ADR-052)**: containment deliberately does *not* survive a
reboot, and the records for it are closed on restart so the active-action
ceiling does not fill with entries for rules that no longer exist. The
resulting exposure window between boot and re-detection is recorded rather
than hidden.

**NOT_RUN:** load, soak, packaging, supply chain, and anything on Ubuntu or
x86_64.


## Status correction — SAFE implementation vs SAFE assurance

    V2-SAFE-01..05   IMPLEMENTATION COMPLETE
    SAFETY ASSURANCE PARTIAL

Carried as explicit assurance obligations, not reopened branches:

| id | obligation | state |
|---|---|---|
| SAFE-AWS-REF-01 | Ubuntu / x86_64 independent validation | **CLOSED 2026-09-24** |
| SAFE-IPV6-01 | IPv6 containment | OPEN (KF-38) |
| SAFE-PACKAGE-01 | clean package / install validation | OPEN |
| SAFE-LOAD-01 | load and stress | OPEN |
| SAFE-SOAK-01 | long-running lifecycle | OPEN |
| SAFE-FULLCHAIN-01 | DETECT → DECIDE → CONTAIN → VERIFY → RECOVER | **CLOSED 2026-09-24** |

## V2-HOST-04A — network sensor evaluation (complete, 2026-09-21)

Four mechanisms measured on one kernel against one independent ground truth.
Selected: a **private tracefs instance** with three tracepoints (ADR-053).
Evidence: `docs/evidence/v2-host-04a-sensor-evaluation.json`.

Headline measurements:

- `/proc/net/tcp` polling **rejected on evidence**: 1 ESTABLISHED sighting
  against 44,389 TIME_WAIT sightings for 500 connections. Its 93.8 % capture
  rate counts connections that had already closed.
- Tracepoints captured **500 of 500** attempts, and `ESTABLISHED` transitions
  matched the server's accept count exactly.
- **Every successful connection returned `-115` (EINPROGRESS)**, so the
  connect return value cannot be used to decide success.
- eBPF alone reads `start_boottime` in-kernel (match to 0.26 ms), which would
  solve PID reuse and the exit race at source. Named `NETWORK_TELEMETRY_EBPF`,
  NOT_RUN.
- The sensor sees host PIDs: the workload was PID 20 in its container and
  84658 to the sensor.


## V2-HOST-04B — the network observation contract (complete, 2026-09-21)

Strictly typed from the start, because KF-36 showed coercion is how a wrong
type becomes a valid value.

- `NetworkOperation` declares only what the selected sensor can truthfully
  distinguish: attempt, result, established, closed. `SEND` and `ACCEPT` are
  deliberately absent until a mechanism is measured that reports them.
- `ConnectionOutcome.PENDING` exists because `EINPROGRESS` is neither success
  nor failure, and is the *common* case for any socket with a timeout.
- `AttributionConfidence` makes a PID-only attribution visible as such.
  `instance_key` combines tgid with a start time, so PID reuse produces two
  different identities.
- `SocketSemantic` forbids the unqualified word "owner": the process that
  creates a socket, connects it and writes to it can all differ.
- `flow_key` includes the network namespace, because one address pair can
  exist in several namespaces at once.
- IPv6 is first-class here, unlike containment where it is a stated gap.

**KF-43, found before shipping**: `re.compile(r"^...$")` admits a trailing
newline in Python, so a "printable ASCII only" guard accepted `"worker\n"`.
Fourteen patterns repo-wide had the same shape, including `identity.py`'s
control-byte check, the privileged action contract, and the redactor's
identifier heuristic — where the failure direction was *under*-redaction. All
converted to `\A...\Z`, with `tests/tools/test_validation_anchors.py`
enforcing it repository-wide and proving the hazard is real before forbidding
it.


## V2-HOST-04C — the network collector (complete, 2026-09-21)

Process-attributed IP connection observation against a real kernel.
Evidence: `docs/evidence/v2-host-04c-network-sensor.json`, all twelve checks
COMPLETE.

| measurement | result |
|---|---|
| short-lived burst captured | **500 / 500**, workload already exited |
| ground truth agreement | server accepted 500 |
| destinations resolved | 500 |
| **process attribution accuracy** | **1.0** (500 of 500 correct PID) |
| kernel + queue loss | 0 |
| softirq events naming a process | **0** |
| same-uid processes distinguishable | yes |
| false-silence control | 50 connections occurred, 0 observed, health degraded |

**The design inverted during this task (KF-45).** `sys_enter_connect` looks
like the natural source and is not: tracefs renders its argument as a
pointer, so it cannot supply a destination, port or address family, and it
fires for AF_UNIX — which made the interpreter's own startup look like four
network connections. The primary event is now the `TCP_CLOSE -> TCP_SYN_SENT`
transition, which is IP-only by construction, carries full addressing, and
was measured correct in 35 of 35 task-context events.

**KF-44**: the reader deadlocked on shutdown because `close()` from another
thread waits on the lock a blocked buffered `read()` holds. Rewritten on a
non-blocking descriptor with `select`.

**A v4-mapped address on a dual-stack socket is reported as IPv4**, because
the packet on the wire is IPv4. Recording it as IPv6 would let an IPv4 policy
miss it — the KF-38 mistake one layer up.

**NOT_RUN / not covered**: UDP, pre-existing connections (post-start activity
only), PID-reuse under physical forcing, container namespace attribution,
AWS/Ubuntu, and in-kernel process-instance identity (`NETWORK_TELEMETRY_EBPF`).


## V2-HOST-04D — network sensor liveness (complete, 2026-09-21)

**Security property established**: Annulon can actively demonstrate that the
selected network observation path is *currently* able to observe a kernel
network event, and refuses to treat silence as meaningful when it cannot.

**Tested environment**: Docker Desktop Linux VM, kernel `6.12.76-linuxkit`,
aarch64, host PID namespace, `NETWORK_TELEMETRY_TRACEFS`. Evidence:
`docs/evidence/v2-host-04d-network-liveness.json`, all twelve checks COMPLETE.

| case | result |
|---|---|
| positive control | connection opened **and** observed, latency 0.0013 s, `HEALTHY` |
| primary tracepoint disabled | reader thread **alive**, fd open, probe `FAILED`, absence untrusted |
| false silence | 30 connections made, 30 accepted, **0 observed**, `attests_completeness` false |
| recovery | later clean probe `HEALTHY`, earlier failure still on record |
| cancellation | 0.002 s |
| shutdown with probe history | 0.204 s, no KF-44 recurrence |

**What the disabled-tracepoint case shows** is the whole point of the branch:
a liveness check based on `thread.is_alive()` would have reported healthy
while the sensor was completely blind and real traffic was flowing.

**Design points** (ADR-054): the receipt is taken *after* the bounded queue
and the normaliser, so a saturated userspace path cannot be reported healthy
because parsing still works; the fresh ephemeral port is the nonce and the
match also requires our own pid, loopback, the selected `TCP_SYN_SENT`
semantic, transport, family and window; `consider()` reads and returns
without consuming, so self-checking cannot destroy evidence; and internal
traffic is recognised from the ports this monitor actually bound, never from
a field on the event.

**Health semantics reuse the existing model.** `network_collection_health`
returns `SensorHealth`, so detectors keep asking `trustworthy_absence`
(ADR-039). A failed probe removes the right to treat silence as meaningful
and never becomes evidence that something happened.

**Claims NOT supported by 04D**: external connectivity, DNS, or reachability
of any remote host — the probe is loopback and proves only that a kernel
network event reaches an Annulon observation. Forced kernel ring-buffer
overrun was not induced physically in this run; the degraded-on-loss path is
covered by unit tests over `LossCounters`, not by a physical overrun.

**Mutation coverage**: `liveness.py` 81 killed of 83, 2 survivors both
proven equivalent (`<` vs `<=` on monotonic floats; a history trim whose
final length is identical either way — demonstrated, not asserted). The first
pass left 22 survivors, every one in a predicate this branch relies on.

**Still NOT_RUN**: `NETWORK_TELEMETRY_EBPF`, UDP, pre-existing connections,
physically forced PID reuse, container namespace attribution, IPv6 liveness
on a v6-capable network, physically forced ring-buffer overrun, and
everything on Ubuntu / x86_64.


## The V2-HOST-04E / 04F boundary (owner-set, strict)

**04E establishes that the network evidence itself is hard to fool within its
declared capability. It does not close SAFE-FULLCHAIN-01.**

04F is where a trusted network event participates in the ordinary-host
vertical slice on the reference profile:

    real prohibited network attempt
      -> healthy real network sensor
      -> correct process/workload attribution
      -> detector independently produces a finding
      -> policy proposes a bounded response
      -> broker independently authorizes
      -> real nftables backend
      -> real traffic effect verified independently
      -> benign service remains available
      -> expiry / restart / recovery

Two conditions bind 04F, and neither is satisfiable by 04E:

- **SAFE-AWS-REF-01 requires the intended reference profile**, Ubuntu on
  x86_64. Reproducing the linuxkit/aarch64 result again is not independent
  validation of a different kernel build, architecture or host type.
- **SAFE-FULLCHAIN-01 requires the detector's finding and the verifier's
  traffic result to be independently produced.** A harness that requests
  containment directly proves only the response half of the chain — the half
  V2-SAFE-03 already proved. The detector has to reach the finding on its own
  from sensor evidence, and the traffic verifier has to measure the effect
  without consulting Annulon.

**Documentation debt for 04F, not 04E**: `docs/ACCEPTANCE_CRITERIA.md` still
states that host criteria are undefined and that no host release evidence
exists. That was stale before 04D and is more so now. 04F should carry a
scoped host/reference-profile acceptance update so the project has one
authoritative statement of what the AWS reference run actually closes.
Redesigning all acceptance targets is out of scope for both branches.


## V2-HOST-04E — adversarial verification of network telemetry (complete, 2026-09-22)

**Security property tested**: for `NETWORK_TELEMETRY_TRACEFS` on the tested
environment, Annulon does not convert ambiguous, stale, reordered,
cross-process, cross-namespace, degraded, malformed or adversarial telemetry
into a stronger statement than the evidence supports.

**Physical environment**: Docker Desktop Linux VM, kernel
`6.12.76-linuxkit`, aarch64, host PID namespace. Evidence:
`docs/evidence/v2-host-04e-adversarial.json`, fifteen checks COMPLETE.

| scenario | measured |
|---|---|
| 6 concurrent processes, one uid, one destination | 150 connections, 150 accepted, **150 observed, 6 distinct pids, 0 unlaunched pids attributed** |
| connect result semantics | 152 `pending`, 3 `established`, 0 pending misread as established; no result invented a destination |
| softirq attribution | 304 completions, **0 named a process** |
| 20 short-lived processes | all exited before scoring; 40/40 observed; **all attribution weak, none claimed instance binding** |
| bounded burst, 800 connections | 800 observed, queue drained to 0, loss counted and consistent with health |
| false silence | 40 made, 40 accepted, **0 observed**, thread alive, `trustworthy_absence` false |
| recovery | `HEALTHY` again, failed interval still recorded |

**Defects found and fixed:**

- **Flow identity was structurally inert.** `flow_key` used
  `network_namespace or 0` while the normaliser hardcodes `None`, so every
  observation shared namespace `0` and `None == 0`. The contract advertised
  namespace-aware flow identity that production never had. Unknown now
  renders `ns:unknown` and never equals a known namespace, and
  `flow_key_is_namespace_qualified` tells a consumer whether equality means
  anything. The tracefs tier cannot determine an observed socket's namespace,
  and stamping the sensor's own would be fabrication.
- **KF-46** — `dport=\u0661\u0665\u0660\u0660` parsed as port 1500.
  KF-40's family reappearing in a parser written after the rule was
  generalised. Now canonical ASCII decimal only.
- **KF-47** — a connect attempt was recognised from `newstate` alone, so a
  line with no `oldstate` produced a confident attempt. Both halves of the
  declared `TCP_CLOSE -> TCP_SYN_SENT` transition are now required.
- **KF-48** — an anomalous *positive* connect return was coerced to zero and
  classified `ESTABLISHED`. `connect()` never returns a positive value, so
  the coercion turned an unexplained reading into the strongest possible
  claim. Found by mutation testing, not by a hand-written case. It now maps
  to `OTHER_ERROR`.

**Claims supported**: within `NETWORK_TELEMETRY_TRACEFS` on this environment,
process-attributed IP connection observation separates same-uid processes
under concurrency, survives process exit without upgrading attribution,
refuses interrupt-context process context, keeps attempt / syscall result /
established state as distinct facts, and makes loss and blindness visible.

**Claims explicitly NOT supported**: `NETWORK_TELEMETRY_EBPF`; UDP;
physically forced PID reuse; container namespace attribution; pre-existing
connection discovery; IPv6 external behaviour; Ubuntu / x86_64; production
load limits; reconnaissance or exfiltration detection; network containment;
and **SAFE-FULLCHAIN-01, which 04E does not close**.

**Not induced**: kernel ring-buffer overrun. The 800-connection burst
produced zero loss, so the degraded-on-loss path remains covered by unit
tests over `LossCounters` rather than by a physical overrun.

### Mutation results, with every survivor accounted for

`contract.py` **0 survivors of 96**, from 17. `normalize.py` from 12
survivors down to the set below. Each remaining one is demonstrated
equivalent by execution, not labelled:

| site | why it is equivalent |
|---|---|
| `local.family is IPV6 and remote.family is IPV6` | `_endpoint()` is called with the *same* `family` for both ends, so they can never differ; `and` and `or` select identically |
| `if not address` | an empty address reaches `ip_address("")`, which raises `ValueError` and is caught by the same `except` that the guard's early return feeds |
| `parsed.version != family.version` | without it, `Endpoint` raises `NetworkContractError` for the mismatch and is caught by the same handler |
| `if mapped is None` in `_unmap` | without it, `Endpoint(str(None), ...)` raises `NetworkContractError` and is caught identically |

Two survivors were **real gaps** and are now covered: `_read_boot_time` had
no test at all (trace timestamps are seconds since boot and unanchorable
without it), and the partial v4-mapping case — a dual-stack socket with a
v4-mapped local address talking to a genuine IPv6 peer — would have been
half-unmapped into a mixed-family record the contract then rejects, silently
losing a real observation.

One survivor was **redundant code** rather than a missing test: after the
KF-48 fix the positive-return branch returned exactly what the fall-through
returns. It was removed. Redundant code in a security path is a place for a
future edit to diverge unnoticed.


## V2-HOST-04F (part 1) — the full chain, on the development platform

**COMPLETE on `docker-desktop-linux-vm`, kernel `6.12.76-linuxkit`, aarch64.**
Evidence: `docs/evidence/v2-host-04f-fullchain-docker.json`.

    DETECT   6 supported findings, attribution=correlated, reached independently
    DECIDE   policy proposed -> broker APPLIED under its own policy
    CONTAIN  nftables rule OWNED, uid 1500, scoped to one address and port
    VERIFY   forbidden:  OPEN -> TimeoutError -> OPEN
    BENIGN   permitted:  OPEN -> OPEN -> OPEN
             bystander:  OPEN throughout
    RECOVER  expired by the broker, rule removed, traffic restored

The detector reached its finding from sensor evidence alone; the harness
never told it a violation occurred. The traffic verifier is a separate
process that never consults Annulon.

**Stage controls, each proving its stage is load-bearing:**

| control | result |
|---|---|
| detector permits the traffic | same traffic, no finding, nothing contained |
| broker absent | `ENFORCEMENT_UNAVAILABLE`, no false claim of blocking, traffic still open |
| sensor disabled | 6 connections made, 1 observed, no SUPPORTED finding, absence untrusted |

**Defects found and fixed: KF-49, KF-50, KF-51** (see KNOWN_FAILURES).
KF-51 is the important one — enforcement was coarser than detection and took
out the workload's legitimate service. `destination_port` now flows through
contract, proposal and backend.

**This does NOT close SAFE-FULLCHAIN-01 or SAFE-AWS-REF-01.** Both require
the same experiment on the intended reference profile, Ubuntu on x86_64.
Reproducing an aarch64 linuxkit result is not independent validation of a
different kernel build, architecture or host type.

**Blocking the reference run**: the available AWS identity is **root**
(KF-19). Running the reference lab on root credentials would violate the
least-privilege requirement and repeat a finding the project already
recorded, so scoped credentials are a prerequisite rather than a convenience.


## V2-HOST-04G — the reference full chain on Ubuntu x86_64 (complete, 2026-09-24)

**SAFE-AWS-REF-01 and SAFE-FULLCHAIN-01 are closed.**

**Profile**: `REF-HOST/ubuntu-ec2-x86_64` — Ubuntu 24.04.4 LTS, kernel
`7.0.0-1012-aws`, x86_64, EC2 `t3a.large`, pinned AMI, no inbound ports, SSM
only. Evidence:
`docs/evidence/v2-host-04g-fullchain-ubuntu-x86_64.json`.

Unlike the development platform, this kernel has `CONFIG_CONNECTOR=y` and
`CONFIG_PROC_EVENTS=y`, so the proc connector, nftables and `SO_PEERCRED` are
all available — the capability probe reports all three.

    DETECT   6 supported findings, attribution=correlated, reached independently
    DECIDE   policy proposed -> broker APPLIED under its own policy
    CONTAIN  nftables rule OWNED, uid 1500, scoped to one address and port
    VERIFY   forbidden:  OPEN -> TimeoutError -> OPEN
    BENIGN   permitted:  OPEN -> OPEN -> OPEN
             bystander:  OPEN throughout
    RECOVER  expired by the broker, rule removed, traffic restored
    VERDICT  CONTAINED, claim supported

All three stage controls passed on this platform: detector-permits-it,
broker-absent, sensor-disabled.

**Attribution under a real kernel**: 34 resolved, 30 process-gone, 0
start-time mismatches. Roughly half of short-lived connections still cannot
be bound to a workload even with eager resolution, which is the measured cost
of not having in-kernel process identity and remains the argument for
`NETWORK_TELEMETRY_EBPF`.

**Credential posture**: the lab ran entirely on 1-hour STS credentials from
`sdnguard-lab-role`, verified 19 expected / 0 unexpected / 0 inconclusive
including ten denials. Root was used for exactly one IAM call — minting the
entry-user key, because AWS refuses to let a root account assume a role — and
that key was deleted afterwards. KF-19 remains open.

**Cost and cleanup**: one `t3a.large` for under an hour. `destroy.sh`
reported CLEANUP VERIFIED with zero billable resources remaining; only the
IAM baseline stack persists, which has no running cost.

**Defects found**: KF-52 (an evidence artifact misnamed its own platform),
KF-53 (the deploy transfer had stopped shipping new experiments).


## V2-INT-01 — one evidence boundary, and claims that must be earned (complete, 2026-09-24)

**SDN findings now join the host findings on one boundary.**
`sdnguard/v2/findings.py` maps a detector's `SecurityFinding` onto the shared
model. SDN identity survives as an `SDN_ATTACHMENT` entity whose namespace
carries the network scope, so a correlator can join on an attachment without
knowing what a datapath id is. Severity maps across; **confidence does not**
— a `HIGH` fabricated link whose verdict is `INCONCLUSIVE` stays weak.

**No SDN finding offers containment.** Fabric enforcement is `NOT_RUN`, and
advertising a response nothing can carry out would invite a policy layer to
propose it.

**Four boundaries moved from "holds by absence" to "holds by test"**
(`test_pack_trust_boundaries.py`): observing packs cannot reach the response
machinery beyond the typed contract and the asking client; the proposal layer
cannot construct a decision; the broker holds no execution primitive; and
exactly two named modules may spawn a process — the enforcement backend and
the process sensor's own nonce marker, each listed with its reason.

**`docs/capabilities.json` is now the single statement of what is claimed.**

| status | capabilities |
|---|---|
| SUPPORTED (6) | host process telemetry, network telemetry, sensor liveness, egress detection, IPv4 containment, SDN topology detection |
| NOT_RUN (3) | `NETWORK_TELEMETRY_EBPF`, IPv6 containment, SDN fabric containment |
| NOT_IMPLEMENTED (3) | fleet, cloud control-plane telemetry, AI tool authorization |

`tools/verify_all.py` gained `capability_claims`, which refuses a `SUPPORTED`
claim with no evidence, no profile, an unknown profile or an evidence file
that does not exist, and refuses a `NOT_RUN` entry that claims a profile.
Demonstrated to fail on a planted bogus claim and pass once removed.

**A governance gap found and closed during this branch (KF-54).** A commit
reached `main` without passing the merge gate, because the gate runs on a
branch and nothing checked what arrived on `main` by other means. The rule
lived in `AGENTS.md` and was enforced by habit. `tools/verify_all.py` gained
`main_history`, which fails on any first-parent non-merge commit since the
discipline began that is not an explicitly pinned allowance. The offending
commit was left in place and pinned with its reason: rewriting history to
hide a governance failure would be worse than the failure.

**Remaining before the assurance case**: packaging from a built artifact in a
clean environment (`SAFE-PACKAGE-01`), load (`SAFE-LOAD-01`) and soak
(`SAFE-SOAK-01`).


## V2-PKG-01 — packaging, load and soak (complete, 2026-09-24)

### SAFE-PACKAGE-01 — closed

The product now builds as a wheel with real entry points (`annulon-broker`,
`annulon-agent`) and works from the artifact people install rather than from
a checkout. Evidence: `docs/evidence/v2-pkg-01-clean-install.json`.

The functional half is the one that matters: the wheel was installed into an
empty directory on Linux with **no repository present**, and the installed
package observed **5 of 5** connection attempts with `attests_completeness`
true. On macOS, where tracefs does not exist, the same package reports
`sensor_available: false` with the reason — honest rather than broken.

`tools/` is deliberately **not** packaged. The merge gate and context
firewall operate on a repository, not a deployed host.

**NOT_RUN**: installation onto `REF-HOST` from the wheel (the reference run
used the SSM source transfer), upgrade/rollback/uninstall, and signed or
provenance-attested artifacts.

### SAFE-LOAD-01 — closed, and the result is the interesting part

4,000 connections at ~1,276/s against a deliberately small queue (200 events)
and buffer (512 KB), with no draining during the burst — the experiment is
built to reach the limit, not to measure capacity.

| measurement | value |
|---|---|
| connections made | 4,000 |
| attempts observed | **25** |
| coverage | **0.63 %** |
| events dropped by the bounded queue | 47,965 |
| `attests_completeness` | **False** |
| `trustworthy_absence` | **False** |

The system loses almost everything under saturation **and says so**. That is
the property under test. A sensor that lost 99.4 % while still attesting
completeness would be the disaster this whole project is built to avoid; one
that loses events and reports the loss is usable, because a detector reading
it will not treat silence as safety.

**No throughput number here is a target.** None is approved, and the
acceptance criteria say performance budgets remain `V2-PERF`.

### SAFE-SOAK-01 — closed for a short soak only

402 cycles over 100 seconds: **0 file-descriptor growth**, liveness history
bounded at its limit, queue drained every cycle. RSS grew 4.4 MB overall and
**2 MB across the second half**, which is recorded rather than explained
away — it may be allocator behaviour, and a 100-second run cannot distinguish
that from a slow leak. **Hours-long soak remains NOT_RUN.**


## V2-ASSURE-01 — the scoped assurance case (complete, 2026-09-24)

`docs/ASSURANCE_CASE.md` states two claims and what defeats them.

**A1 — Bounded privilege.** A compromised core can ask for exactly one thing:
a time-bounded egress restriction on an already-permitted uid, scoped to a
destination and port, at a capped rate. Thirteen malicious request variants
were physically attempted against the real broker and backend; all were
denied, and for the eight physical unauthorized requests the **entire `nft`
ruleset was byte-identical before and after**. A positive control in the same
run was applied and contained, so "everything was denied" cannot be explained
by a broken broker.

**A2 — Truthful observation.** Annulon separates severity from confidence,
absence from ignorance, applied from verified, and attempted from
established, each by a type rather than a convention. Eleven adversarial
scenarios were physically attempted; the headline results are 150/150 correct
attribution with zero unlaunched pids named, 304 interrupt-context events
naming zero processes, and 0.63 % coverage under saturation **with the loss
counted and completeness withdrawn**.

Both sections end with explicit limitations, and the case carries a section
on **what would falsify each claim** — mapped to tests that fail when the
property is removed, with mutation results showing the tests notice.

`tools/verify_all.py` gained `assurance_case`, which fails if a cited
artifact is absent or unparseable, or if the scope statement, the "Not
claimed" section or the falsification section is removed. The case cannot
quietly become a marketing document.

**Explicitly not claimed**: universal security; detection of untested attack
classes; protection against a compromised kernel or an attacker already
running as root; fleet, cloud and AI capabilities (`NOT_IMPLEMENTED`); SDN
fabric containment, IPv6 containment and in-kernel process identity
(`NOT_RUN`); any performance target; that defenders always win.


## V2-REL-01 — attribution tier and IPv6 containment (complete, 2026-09-24)

Two of the five release blockers for the Ubuntu/x86_64 profile.

### The short-lived-process attribution gap

Measured against the same 40 deliberately short-lived processes, resolved one
second after each exited:

| method | attributed |
|---|---|
| late `/proc` read (previous behaviour) | **0 / 40** |
| live process table (ADR-057) | **40 / 40** |

Identity is now captured when the process connector reports a start, while
the process still exists, and kept briefly. The chain runs end to end with
it and the workload's connections are all attributed.

**PID reuse is handled by generation.** The table keeps a short history per
pid with the window each generation was alive for; a lookup takes the event's
timestamp, and an event from a reuse gap resolves to nobody. A credential
change closes the current generation and opens a new one, because a process
that drops privilege has two identities and overwriting the uid would
retroactively re-attribute its earlier connections.

**Residual window**: a process that connects before its start notification is
processed is still unattributable. That is what `NETWORK_TELEMETRY_EBPF`
would close, and it stays NOT_RUN rather than becoming a plan nobody has
measured.

### SAFE-IPV6-01 — closed

IPv6 egress containment physically verified on REF-DEV against a ULA address
on a dummy interface: target `OPEN -> TimeoutError -> OPEN`, bystander
unaffected throughout, rule provably owned, removed on release. Evidence:
`docs/evidence/v2-rel-ipv6-containment.json`.

**KF-55, found while closing it**: the protected-destination list was
IPv4-only. The moment IPv6 enforcement worked, `::1`, the AWS IPv6 metadata
endpoint, link-local and v4-mapped loopback all became containable — a
workload could have been cut off from its own management path. The list now
covers both families, and a v4-mapped address is unmapped so it inherits the
v4 protection.

**Remaining release blockers**: signed install/update/rollback, clean
installation on REF-HOST, and long soak with resource limits.


## V2-REL-02 — signed install, update and rollback (complete, 2026-09-24)

The third release blocker. An attacker who owns the update channel does not
need to defeat the broker, the detector or the sensor — they get to write
them — and until now that channel had no integrity control at all.

Ed25519 detached manifests (ADR-058). The installer verifies the signature
before the hash and the hash before unpacking. Evidence:
`docs/evidence/v2-rel-02-signed-install.json`.

| attempted substitution | outcome |
|---|---|
| artifact swapped after signing | refused, size mismatch |
| manifest edited after signing | refused, signature does not verify |
| signed by an untrusted key | refused |
| manifest carrying an unknown field | refused |
| **a genuine but older signed release** | **refused as a downgrade** |
| rollback to a version this release did not name | refused |

The fifth row is the one signatures alone do not stop: every byte of an old
release verifies. Version state is what closes it, and rollback is permitted
only to the single version the current release explicitly names.

Genuine install, genuine update and the permitted rollback all succeeded, and
the installed package imports and runs.

`cryptography` is an **extra, not a runtime dependency**. The agent and
broker verify nothing; only the installer does, and it runs before they
exist. A new guard, `test_the_running_agent_needs_nothing_but_python`,
asserts that everything outside the install path imports only the standard
library — so the allowance cannot erode into a runtime dependency.

Three existing guards fired on this work and each was answered with a narrow,
reasoned allowance rather than a widening: the framework-free check, the
privileged-action import check, and the named-executor list.

**Remaining release blockers**: clean installation on REF-HOST, and long soak
with resource limits.


## V2-REL-03 — the release validated on the reference profile (complete, 2026-09-24)

The last two release blockers, run where the claim has to hold: Ubuntu
24.04.4 LTS, kernel `7.0.0-1012-aws`, x86_64. Evidence:
`docs/evidence/v2-rel-03-refhost-validation.json`.

### Clean signed installation on REF-HOST

The wheel was built and signed **locally** — the signing key never left this
machine — shipped as base64 over SSM with a digest check, and verified on the
host before anything was unpacked.

| step | outcome |
|---|---|
| artifacts shipped and digest-verified | yes |
| install attempted with an untrusted key file | **refused**, `signed by an untrusted key` |
| genuine install | succeeded, `signature, hash and version accepted` |
| installed agent self-check | `sensor_available: true` on the real kernel |

The untrusted-key attempt is the one that matters: the same genuine artifact
and manifest, verified against a key file that does not contain the signer.

### Long soak on REF-HOST

**2,607 cycles over 15 minutes**, from the installed package:

| measurement | value |
|---|---|
| file-descriptor growth | **0** |
| RSS first / last | 23,052 KB / 25,092 KB |
| RSS growth, whole run | 2,040 KB |
| **RSS growth, second half** | **640 KB** |
| liveness history bounded | yes |
| queue drained each cycle | yes |

Growth flattening across the run is consistent with allocator warm-up rather
than a leak. It does not *prove* the absence of a slow leak, and multi-hour
runs remain NOT_RUN.

Load on the reference kernel reproduced the development result: 2,000
connections, 20 observed, 23,810 events dropped by the bounded queue, and
`attests_completeness` false. The system degrades truthfully on both
profiles.

**Cost and cleanup**: one `t3a.large` for under an hour, `CLEANUP VERIFIED`,
zero billable resources remaining. The lab ran on 1-hour STS credentials; the
bootstrap entry-user key was deleted afterwards.

## Release-grade status for the Ubuntu/x86_64 profile

**Corrected 2026-12-05 (KF-83).** Three rows of this table said "closed"
on the strength of REF-DEV runs or of an artifact that records no platform.
The table is headed with a profile, so a row that does not name its profile
reads as a claim about that one. ADR-055 forbids exactly this promotion.

| blocker | state | on which profile |
|---|---|---|
| short-lived attribution gap | **NOT closed** — the 0/40 → 40/40 measurement came from `fullchain_experiment.py`, which builds its own `ProcessTable`; the shipped `annulon-agent` wires none, so `LIVE_PROCESS_ATTRIBUTION` is `NOT_RUN` (KF-65) | measured on REF-DEV only |
| IPv4 bounded containment | **closed** | REF-DEV and REF-HOST |
| IPv6 bounded containment | **not closed on REF-HOST** — `IPV6_EGRESS_CONTAINMENT` is `SUPPORTED` on REF-DEV alone; KF-55 is fixed in code and evidenced on REF-DEV | REF-DEV only |
| signed install / update / rollback | **partially closed** — six substitutions refused, but recorded in an artifact with no platform; one of the six (untrusted signing key) was physically attempted on REF-HOST | REF-HOST for one of six; the rest unattributable |
| clean REF-HOST installation | **closed** | REF-HOST |
| long soak and resource limits | **closed for 15 minutes**; multi-hour NOT_RUN | REF-DEV and REF-HOST |

So the honest summary of this profile is: containment of IPv4 egress,
clean installation, truthful degradation under load and signed-install
refusal of an untrusted key are evidenced **on REF-HOST**. IPv6
containment, the attribution gap and five of the six substitution refusals
are **not**.

**Accepted for release, with the limitation stated rather than removed:**
`NETWORK_TELEMETRY_EBPF` remains NOT_RUN. Its advantage over the process
table is now narrow and measured — the window between a process connecting
and its start notification being processed — rather than the near-half of
short-lived connections it was before.

Fleet, cloud and AI remain NOT_IMPLEMENTED and are not started.


## Repository model — single branch (2026-09-26)

`main` is the only branch and the complete product. Work happens on it
directly; there are no working branches (ADR-059).

The gate moved with the model. It used to run before a merge and now runs
against a commit on `main`, with `verify_all`'s `main_tip_gated` failing when
the tip has no passing gate record naming it. **That is a weaker guarantee
than the branch model gave** — it proves the tip was verified, not every
commit on the way there — and it is recorded as a trade rather than an
improvement.

`legacy/java-topoguard-research` is gone as a branch and preserved as the tag
`archive/java-topoguard-research`. The commit it names is reachable from
`main`'s own history, so the branch carried no unique history; deleting it
lost nothing, which was verified with `git merge-base --is-ancestor` before
it was removed.


## Adversarial audit of the whole repository (2026-10-16)

Seven readers were fanned across the governance tooling, the privileged
broker, the network evidence pipeline, detection and attribution, the supply
chain, the honesty of the project's own claims, and input validation
repo-wide, each instructed to make a security property fail rather than to
confirm it. They produced **66 candidate findings**.

**The verification step did not finish.** Each finding was to be judged by
three independent readers told to refute it; the run exhausted its budget
after 47 of 205 agents, so only the governance and supply-chain dimensions
completed that pass. Everything unverified is recorded in
`docs/AUDIT_BACKLOG.md` as one reader's unreviewed claim — weaker evidence
than anything else in `docs/`, and explicitly not a claim about the product.
Three `critical` candidates were reproduced by hand and are below; the rest
await triage.

### Eight defects closed, each reproduced before being fixed

| KF | what was wrong | how it was shown |
|---|---|---|
| 56 | `current_state_updated` diffed `merge-base main HEAD`..HEAD — empty on main for every commit, so the check could not pass | it rejected ADR-059's own commit, which updated the file |
| 57 | `verify_all` read the gate record's own `merge_eligible` flag instead of re-deriving it | a record with `full_suite: FAIL` and `merge_eligible: true` was accepted as `OK` |
| 58 | the rollback restriction did not apply when no target was recorded, so any signed older release was accepted | real Ed25519 signatures; the recorded-target case refused, as control |
| 59 | `str.isdigit()` is true for characters `int()` rejects, and for non-ASCII digits it accepts | `_compare("1.²", "1.9")` raised `ValueError`; `1.٩` compared equal to `1.9` |
| 60 | absent or damaged install state disabled downgrade protection entirely | six variants of a missing/corrupt state file accepted a signed downgrade; intact state refused it |
| 61 | `main_tip_gated` returned WARN, which does not affect the exit status, so the check could not fail — and CI skipped all 55 release tests | clean venv with only pytest: `55 skipped`, build green |
| 62 | the JSON depth limit ran after `json.loads` had already recursed, so `RecursionError` escaped and could stop the broker | depth 20000 is 40000 bytes, inside the 65536-byte cap |
| 63 | the tracefs sensor attested completeness while reporting unparsed lines it excluded from the boolean | asserted in both directions, with headers kept uncounted |

Three of these — 56, 61 and the half of 63 that would have been introduced by
a naive fix — are the same defect shape in different places: **a predicate
that cannot reach one of its two outcomes.** A check that cannot fail proves
nothing; a check that cannot pass produces pressure to waive it rather than
to fix it. Both are recorded as the KF-56 family.

### What this did not establish

- The audit's own verification pass is **incomplete**. 59 candidates are
  unverified, including three `critical` ones about attribution confidence,
  process-table generation overlap and detector degradation semantics.
- No new physical evidence was produced on REF-HOST. Every fix above is
  demonstrated on macOS Tier 1 plus targeted executed reproductions; the
  release profile's evidence artifacts are unchanged and none of these fixes
  has been re-validated there.
- **CI cannot verify that main's tip was gated**, and nothing here changes
  that. The gate record is gitignored on purpose so it cannot be committed
  or hand-edited into history, so no clone has one. ADR-059's enforcement is
  local-only. That is now stated in the workflow and in the check rather
  than implied to work everywhere.

### Backlog triage, continued (2026-10-16)

The three `critical` candidates were reproduced by hand. All three were
real, and the third was worse than reported.

| KF | what was wrong | how it was shown |
|---|---|---|
| 64 | the protected-destination check was skipped for an **unscoped** request, and `require_destination_scope` defaults to False — so blocking one protected address was denied while blocking everything was allowed | the default policy denied `169.254.169.254/32`, `127.0.0.1/32` and `fd00:ec2::254/128`, and allowed the unscoped request that subsumes all three |
| 64 | `BrokerPolicy.load`'s fallback hard-copied two IPv4 destinations, dropping the three IPv6 ones — reintroducing KF-55 through the loader | a policy file omitting the key loaded 2 of 5 entries; `covers_destination("fd00:ec2::254/128")` was `False` |
| 65 | the shipped agent labelled attribution `CORRELATED` although its pid-reuse guard never runs | `annulon-agent` wires no process table and `normalize.py` never captures `start_ticks`, so `recorded` is always `None` |

**`LIVE_PROCESS_ATTRIBUTION` is now `NOT_RUN`, down from `SUPPORTED`.** The
40-of-40 measurement is real but belongs to
`development/infra/local/fullchain_experiment.py`, which builds a
`ProcessTable` and feeds it with direct `note_start()` calls. The shipped
entry point wires neither that table nor the netlink connector in
`collectors/proc_connector.py`. All three components have their own
evidence; the chain has never run as a chain outside the harness. The agent
now states an `attribution_tier` every turn rather than leaving the tier to
be inferred, and findings on that path are `INCONCLUSIVE`, not `SUPPORTED`.

Fixing KF-64 required changing five test files whose default request was
unscoped. They were testing crash, concurrency, IPC and fuzz behaviour, not
scoping, and had used "no destination" as a convenient payload; they now
name a TEST-NET-3 address. Two tests did assert the old behaviour directly —
`test_scope_can_be_required_by_policy` and the fuzz table's
`_acceptable("destination_cidr", …)`, which returned `True` for `None` and
`""`. Both were corrected, and the reason is recorded in each, because
changing an assertion to match new behaviour is the move that most needs
explaining later.

### The exact next task

**Wire connector → table → resolver in `annulon-agent`, and evidence it on
REF-HOST.** All three components exist and are separately evidenced; what
is missing is the wiring and one run that exercises them together. It was
deliberately not done here: netlink cannot execute on the macOS Tier 1
machine this session ran on, and writing the wiring where it cannot be run
and then restoring the capability claim would be KF-65 again with the sign
flipped.

## The AWS state checks, rewritten (2026-12-04)

`python tools/verify_all.py --cloud` now reports five checks where it
reported three. The three it reported were wrong in three different ways,
recorded as KF-66, KF-67 and KF-68. All three had the same observable
symptom — `OK` on a question the check had not asked — and all three were
found while answering a question about AWS credit, not by a test.
`check_cloud` had no tests; it now has 19.

Live output as of this commit, against account 885160773735:

| Check | Status | Meaning |
|---|---|---|
| `aws_regions` | OK | 18 enabled regions in scope |
| `aws_instances` | **FAIL** | `EXTERNAL_ACTION_REQUIRED` — profile `sdnguard` is not authorized to describe instances in 17 of 18 regions |
| `aws_volumes` | **FAIL** | same authorization gap |
| `aws_credential_type` | OK | profile `sdnguard` is a temporary session |
| `aws_default_credentials` | **FAIL** | the default credential chain resolves to account-root long-lived keys (KF-19) |

**Two of these are owner actions, and neither is new — only newly
visible.** The `sdnguard` IAM role needs read-only describe permission in
every enabled region, or the verifier cannot make an account-wide
statement about spend. The root access keys need rotating and deleting.

**What this did not establish.** The account *is* currently clean — 0
instances and 0 volumes across all regions, checked 2026-12-04 — but that
evidence came from the root default credentials, not from the profile the
verifier uses. The verifier itself can presently attest only to
`ap-south-1`, and it now says so instead of generalising from it. Credit
remaining is $8.92 of $280; $248.21 of the $271.07 consumed was EC2
compute from instances left running, which is precisely the condition
these checks exist to catch and could not see.

### Exact next action

Triage the remaining 47 unverified candidates in `docs/AUDIT_BACKLOG.md`,
starting with the `high` rows that concern the context firewall and the
redactor: rows 26, 27 (`tools/verify_all.py`), the redactor under- and
over-redaction rows, and the case-insensitivity bypass in
`tools/context_policy.py`. Each is reproduced by execution with a
negative control before any fix, per ADR-049.

## Audit triage, first two passes (2026-12-04 / 2026-12-05)

Eight rows of `docs/AUDIT_BACKLOG.md` reproduced and closed as KF-69…KF-77
(KF-72 and KF-75 were found during the work rather than listed). With the
three criticals closed earlier, **reproduction stands at 11 of 11** — no
candidate triaged so far has been a false alarm.

| Row | Defect | Severity in practice |
|---|---|---|
| 22 | Path screening was case-sensitive on a case-insensitive filesystem | **Boundary bypass.** `SECRETS/ca.key`, `lab.PEM`, `ID_RSA`, `.SSH/id`, `PATENT/a.md` all allowed; on macOS each opens the refused file |
| 23 | One non-object blocker permanently bricked the memory journal | **Governance denial.** Every later checkpoint refused, while `validate()` reported no issues |
| 27 | The committed-secrets check discarded its only credential rule | **Blind spot.** A planted `API_SECRET = "…"` returned OK |
| 50 | A literal secret containing a dot was treated as a code reference | **Under-redaction.** The canonical AWS example with dots passed through whole |
| 51 | Prose using a colon after `auth`/`token`/`secret` was a HIGH finding | **Over-redaction**, and the cause of row 27 |
| 8 | pid-reuse windows overlapped and the tie went to the newer process | **Misattribution**, including to a process that did not yet exist |
| 9 | A detected reuse boundary fell through to `/proc` anyway | **Misattribution**, undoing the check three lines after making it |
| 16 | The control-byte injection test injected no control bytes | **Test defect only** — the property itself holds |

Two of these were each other's cause: the redactor over-fired on prose, so
the committed-secrets check suppressed the entire finding class rather
than tuning the rule. That is now recorded as a defect family — **a filter
that removes a whole finding class to control noise is the removal of the
rule, not its tuning.**

Three capabilities are unchanged by this work. `LIVE_PROCESS_ATTRIBUTION`
remains `NOT_RUN`: rows 8 and 9 improve the chain it depends on, but the
chain is still not wired into `annulon-agent` and still has no REF-HOST
evidence, so promoting it would be KF-65 in the other direction.

**What this did not establish.** 39 rows remain unreproduced and are still
one reader's unreviewed claim. No new REF-HOST evidence was produced, and
the rows alleging REF-DEV-to-REF-HOST promotion (20, 21) are among the
untriaged. Test counts went 2663 → 2793, which measures work done and
nothing about security.

### A local verify_all run says nothing about files you just wrote

`check_secrets` enumerates `git ls-files`. An **untracked** file is
therefore invisible to it, and while a new file is untracked the
allowance-staleness check will report its `EXPECTED_SECRET_SHAPES` entry
as unnecessary — convincingly, because nothing matches. Committing the
file makes the same check fail on it.

This was found the hard way: the merge gate failed on the commit it had
just been asked to gate, for a file the pre-commit suite had passed
minutes earlier. The layering worked exactly as designed — the gate runs
against a commit, which is the whole point of ADR-059 — but the lesson
generalises past this one check. **Any check that reads `git ls-files` is
reporting on the previous state of the tree, not the one being
introduced.** Not fixed: scanning the working tree instead would scan
build output, `__pycache__` and scratch files, and the post-commit gate
already closes it.

### Exact next action

Continue the triage with the remaining `high` rows: 4, 7, 10, 11, 15, 17,
18, 19, 20, 21, 26. Rows 17–21 and 26 are claim-inflation and
profile-mismatch allegations checkable by reading the cited artifacts
against `capabilities.json`, which needs no kernel and no AWS; rows 7, 10
and 11 are delivery-path correctness in network normalisation and egress
assessment. Reproduce each by execution with a negative control before any
fix, per ADR-049.

## The claim-inflation cluster, closed (2026-12-05)

Audit rows 17, 18, 19, 20, 21 and 26, closed as KF-78…KF-83. Reproduction
across the whole triage now stands at **17 of 17**.

These six were one defect wearing five faces: **nothing bound a profile
claim to an artifact that recorded that platform.** Every document was
therefore free to say REF-HOST about a REF-DEV run, and three did.

The most consequential is KF-80. A1's section "What was physically
attempted, and defeated" was headed "On `REF-HOST` … and `REF-DEV`", and
no row said otherwise — but all eight physical denials are recorded in
`v2-safe-04-unauthorized.json`, which records `Linux 6.12.76-linuxkit` /
`aarch64`, and the REF-HOST artifact cited beside it holds an
**authorized** request being applied, with no denial case at all. A1 is
the privileged-response boundary, the one property AGENTS.md calls
load-bearing, so the document claimed thirteen malicious actions defeated
on the reference profile where **zero were attempted**.

### What changed in the claims

`SUPPORTED` capabilities went **10 → 8**, with no change to the software:

- `HOST_PROCESS_TELEMETRY` and `SDN_TOPOLOGY_DETECTION` → **`REPORTED`**
  (ADR-060), a new status for a measurement that was made and written down
  but has no artifact in this repository. Not `NOT_RUN` — it was run — and
  not `SUPPORTED`, because nothing here substantiates it.
- `SIGNED_INSTALL_UPDATE_ROLLBACK` → REF-HOST only. The six substitution
  attacks are recorded in an artifact with no platform field at all.
- `NETWORK_TELEMETRY_TRACEFS`, `NETWORK_SENSOR_LIVENESS` and
  `EGRESS_POLICY_DETECTION` → **citations added, claims unchanged.** Their
  evidence existed and was simply uncited.

That last line is the method, not a footnote: three of six corrections
were missing citations rather than false claims. A blanket downgrade would
have been as inaccurate as the inflation, and would have repeated KF-65 in
the other direction.

`tools/verify_all.py` gained `check_capability_profiles`, which derives
each artifact's recorded platform from the artifact itself — the artifacts
use five different shapes for it — and fails when a claimed profile is
recorded by none of the cited ones. 14 checks now, 0 failed. 2823 tests.

### What this did not establish

Nothing about whether the underlying measurements were right; only that a
profile claim is now bound to an artifact recording that platform. The two
`REPORTED` capabilities stay unsubstantiated here, and restoring them
needs a real run, not a status edit.

**The highest-value outstanding evidence in the project is now one REF-HOST
run of the unauthorized-request suite.** A1 rests on eight denials that
have only ever executed on REF-DEV. $8.92 of AWS credit remains and a
focused run costs well under $1 — the historical burn was idle instances,
not experiments.

## The last of the audit's `high` rows (2026-12-05)

Rows 4, 7, 10, 11 and 15. All five real — the audit's reproduction score is
**22 of 22** — plus four more found while fixing them. Recorded as
KF-84…KF-92; the pass is written up in `docs/AUDIT_BACKLOG.md`.

**No `high` rows remain open.** 31 of 66 backlog rows are closed; the 35
still open are 23 `medium` and 12 `low`.

### Two that change what the product can be said to do

**A process could hide its own connections by renaming itself (KF-86).**
`comm` is contract-documented as "useful for humans, never an identity",
and a process sets its own with `prctl(PR_SET_NAME)` — arbitrary bytes.
`ProcessRef` refuses non-printable ASCII, and the normaliser caught that
refusal by discarding the **whole observation**: destination, port and pid
along with the name. Measured against one connection to
`203.0.113.9:443` — `comm="curl"` produced an observation,
`comm="evil\x01proc"` produced none. The drop was counted only in
`NormalizationStats`, which `Agent.turn()` did not report, and
`trustworthy_absence` stayed `true`. Both halves are fixed: the name is
repaired and counted in `comm_sanitised`, and the turn report now carries
`normalization`.

**The downgrade refusal did not refuse (KF-85).** `_compare` sorted every
non-numeric version segment above every number, so the project's own signed
`1.0.0-rc1` replayed over an installed `1.0.0` was not seen as a downgrade
— no forgery, and `--allow-rollback` not needed. It inverted both ways: the
real `1.0.0` over `1.0.0-rc1` *was* refused. Reachable from any version the
grammar accepts.

### What this says about a green suite

The suite was green at 2823 tests and these nine defects were all present.
Three came from mutation testing *after* the fixes:

| module | before | after |
|---|---|---|
| `supply/manifest.py` | 56 killed, 12 survived | 69 killed, 1 survived |
| `detect/egress_policy.py` | 28 killed, 11 survived | 38 killed, 1 survived |
| `network/normalize.py` | 47 killed, 5 survived | 48 killed, 4 survived |

The five remaining survivors are equivalent mutants, each named with its
reason in KF-89 and KF-92 — four shielded by the `Endpoint` contract
rejecting exactly what the guard rejects, which is defence in depth rather
than dead code. None is averaged into a score.

Two defects came from writing a test *per guard* rather than per function:
KF-90 (`schema_version: true` parsed as version 1, because `True == 1` in
Python) surfaced as a failing parametrised case. And KF-91 exposed a test
that passed for the wrong reason — the guard it was written for was
unreachable from the observation it used, which only the surviving mutation
revealed.

**A fix is new code and inherits none of the assurance of what it
replaced.** KF-92 is a guard the KF-86 fix added and the KF-86 tests did
not cover. Every second-half defect in this pass was in, or exposed by,
code written earlier in the same pass.

### What this did not establish

Nothing was run on REF-HOST. These are host-agent and release-path
correctness fixes verified on Tier 1 macOS by unit, property and mutation
classes; the containment and kernel-coupled classes are untouched and the
REF-HOST evidence position is unchanged. `3110 passed, 10 skipped`;
`verify_all` 14 checks, 0 failed.

### Exact next action

The 23 `medium` backlog rows are the next free work — rows 24, 25, 27 and
43 first, being gate and installer correctness. Reproduce each by execution
with a negative control before any fix, per ADR-049, and mutation-test
every module that changes.

**The highest-value outstanding work in the project is still not in that
file: one REF-HOST run of the unauthorized-request denial suite.** A1 rests
on eight denials that have only ever executed on REF-DEV. That needs the
owner-level AWS items — the root key rotation (KF-19) above all.

## The `sdnguard` role's region pin (2026-12-05)

`check_cloud` reported `UnauthorizedOperation` for 17 of 18 regions. Cause
found: not a missing action but a **region condition**. Measured with the
role itself — every `ec2:Describe*` succeeds in `ap-south-1` and every one
fails elsewhere, including `DescribeRegions`. The grant is
`development/infra/aws/iam-baseline.yaml`, `Sid: Ec2ReadOnlyInLabRegion`,
conditioned on `aws:RequestedRegion == LabRegion`.

**Why that matters beyond a failing check.** The $248 of EC2 spend that
consumed this account's credit was idle instances. A cleanliness check that
can only see the lab region cannot answer "is this account clean" — the
regions it cannot read are exactly where a forgotten instance survives.

**The change**: a new `Ec2ReadOnlyAllRegions` statement granting
`DescribeRegions`, `DescribeInstances` and `DescribeVolumes` with no region
condition — the three calls `check_cloud` actually makes. Everything else
EC2-readable stays pinned. Deliberately *not* an all-region `ec2:Describe*`:
this template's stated rule is that permissions follow the operations
performed, and a blanket grant would expose snapshots, AMIs and network
state in every region for no current caller.

**NOT APPLIED. `REPORTED` only.** The template is committed and AWS
`validate-template` accepts it, but the stack update needs IAM write, and
the `sdnguard` role correctly refuses to escalate itself
(`cloudformation:UpdateStack` denied). Applying it requires root, which is
owner-level. Until the owner runs the update, `check_cloud` keeps failing
17 of 18 regions and that FAIL is accurate.

## The reference platform moved, and the process tier is wired (2026-12-05)

**AWS is gone.** The credits funding the account are exhausted, so `REF-HOST`
— Ubuntu x86_64 on EC2 — is unreachable. `REF-HOST` is **frozen, not
redefined** (ADR-061): its two evidence artifacts remain valid about the
platform they ran on, and nine `SUPPORTED` capabilities continue to cite
them. A measurement taken is not retracted by the funding ending. What is
gone is the ability to take new ones, and with it any new x86_64 claim.

**`REF-VM` replaces it for new host evidence.** Ubuntu 24.04 aarch64 with
its own kernel, its own init and real root, on Apple Virtualization via
Lima, image pinned by digest in `development/infra/lab/refvm.lima.yaml`.
Verified: image digest
`50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e` matched
on download; kernel `6.8.0-147-generic aarch64`; `CONFIG_CONNECTOR=y` and
`CONFIG_PROC_EVENTS=y`, so the netlink process connector is supported;
`nft` usable as root. The source tree is mounted read-only so a run cannot
rewrite the code it measures.

qemu x86_64 was rejected rather than overlooked. It would have kept the
architecture label and the ALLOW/DENY semantics at 10–30× slowdown, and the
claim this platform exists to measure is "detected and contained within N
seconds". A profile that keeps the word x86_64 while making the number
meaningless invites exactly the promotion ADR-055 forbids.

**`INSTANCE_BOUND` is not the attribution target, and that was a
correction.** The contract defines it as a start time captured at or near
the moment of the event, which only in-kernel capture achieves — that is
`NETWORK_TELEMETRY_EBPF`, an honest `NOT_RUN`. No production path emits it,
and a test now asserts that none does. The process-table tier's ceiling is
`CORRELATED`, which is already `sufficient_for_workload_attribution` and is
what turns a finding from `INCONCLUSIVE` into `SUPPORTED` so containment can
be proposed at all. The end-to-end claim never needed `INSTANCE_BOUND`.

**The shipped agent now wires the process tier (closes KF-65).**
`cli/agent.py` constructs the netlink connector and a `ProcessTable`,
drains process events into the table before resolving network observations,
and reports the table's health rather than the late `/proc` resolver's.
`attribution_tier` was a constant string asserting no table was wired; it
now reports what was actually achieved, distinguishing *disabled by
configuration* from *unavailable on this host*, with the preflight reason
included. On macOS it reports `unavailable: AF_NETLINK unavailable on this
platform; attribution cannot exceed PID_ONLY` — degraded, and saying so.

**Five defects, all reproduced before being fixed** (KF-94…KF-98). Two were
latent only because the EC2 host existed: a reference-profile marker that a
distribution name could satisfy — measured, an Ubuntu container on linuxkit
attributed to `REF-DEV` *and* `REF-HOST` at once, the promotion the check
exists to prevent — and an evidence label whose architecture came from the
calling userland, which emulation rewrites. Three were in the shipped
agent's entry point, found by mutation testing rather than by reading: the
predicates deciding whether containment is proposed at all were untested,
including the `not self.propose` that makes `propose_containment: false`
mean what it says.

**Status of the end-to-end claim: `NOT_RUN`.** The wiring is
`SUPPORTED_BY_STATIC_ANALYSIS` — 3161 tests pass, 18 of 21 mutations in
`cli/agent.py` are killed with the three survivors named individually — and
nothing here has yet been demonstrated against a real kernel. The next
measurement is whether binding `CN_IDX_PROC` requires `CAP_NET_ADMIN` on
the `REF-VM` kernel, because the answer decides whether the unprivileged
core can feed the table directly or needs a privileged emit-only feeder
beside the broker boundary.

### The chain runs end to end on a real kernel (2026-12-05, V2-REL-01)

`LIVE_PROCESS_ATTRIBUTION` moves from `NOT_RUN` to `SUPPORTED` on `REF-VM`,
and DETECT → DECIDE → CONTAIN → VERIFY → RECOVER completed through
`annulon.cli.agent` and `annulon.cli.broker` — the shipped entry points, not
the experiment harness. Evidence:
`docs/evidence/v2-rel-01-refvm-agent-chain.json`, reproducible with
`development/infra/lab/refvm_chain_verify.sh`.

Measured, with the prober never consulting Annulon:

    stage       workload uid 501   bystander uid 0   nft drop rules
    baseline    OPEN               OPEN              0
    contained   BLOCKED            OPEN              3
    recovered   OPEN               -                 0

The baseline matters as much as the containment: the destination was a real
listener on the host's own address, so it was reachable and `BLOCKED` is a
result rather than the only possible outcome. An earlier attempt aimed at
`203.0.113.9` — TEST-NET-3, unroutable — where a failed connect proves
nothing and the experiment could not have failed. The bystander column is
the negative control: containment is scoped to the workload.

Four supported findings, all authorized and applied by the broker, journal
states `applying → applied → released`, `liveness: HEALTHY`,
`trustworthy_absence: true`, `generation_ambiguous: 0`.

**Five defects stood between the code and this result, and all five were
invisible to the test suite** (KF-99…KF-103, KF-106). The table could not be
fed by the only sensor that feeds it, because `ingest` read `kind` while the
connector emits `event_type`. An exec was recorded as a second process, so
every ordinary process became ambiguous and the pid-reuse guard refused all
attribution — the symptom being the guard appearing to work. The agent never
fired a liveness probe, so `trustworthy_absence` was false for the life of
the process and no finding could ever be `SUPPORTED`. `true` was accepted as
pid 1. And the agent reported a fed table while the table was empty.

Each was found by running the thing, not by reading it. The suite was green
at 3110 tests throughout.

**What is still not true.** Attribution is `CORRELATED`, never
`INSTANCE_BOUND`: no production path emits the latter and a test asserts
none does, because the start time is captured at process start rather than
at the connect. It is also partial — 54 starts ingested, 25 resolutions from
the table, 6 from late `/proc`, 16 unresolved, with 37 of 54 starts
unenrichable because the process exited before `/proc` could be read. A
workload that connects and exits within milliseconds is still
unattributable; the same workload holding the connection for two seconds is
detected and contained. Closing that window needs an in-kernel capture,
which is `NETWORK_TELEMETRY_EBPF` and remains `NOT_RUN`.

This is aarch64. `REF-HOST` is frozen, so none of it carries an x86_64
claim, and the eight unauthorized-request denials in the assurance case
remain `REF-DEV`-only.

## V2-TEL-01 — the in-kernel flow tier becomes a capability, and macOS gets an adapter

**The capability was renamed, and its status was not changed by the
rename.** `NETWORK_TELEMETRY_EBPF` is now
`NETWORK_TELEMETRY_INKERNEL` (ADR-062). eBPF is a Linux mechanism; the
requirement is *bind a process identity to an outbound connection using a
record the kernel emitted at the connect, with no subsequent read of
mutable userland state*. Earlier sections of this document use the old
name; they are a log of what was true when written and are left as
written. Per-platform adapter status lives in
`annulon.collectors.inkernel.ADAPTERS`.

    darwin   NOT_RUN           BSM kernel audit via /dev/auditpipe
    linux    NOT_IMPLEMENTED   eBPF or kprobe equivalent
    win32    NOT_IMPLEMENTED   ETW kernel network provider

**REF-MAC is registered as a profile.** Native macOS on Apple silicon,
no VM. Until this task the repository declared macOS a Tier 1 platform
and had exactly one platform-aware source file (`response/ipc.py`, the
Darwin peer-credential path); collectors were netlink and `/proc`, and
containment was nftables. REF-MAC carries no Linux claim.

**What was built.** A three-layer macOS adapter, privilege-free where it
matters:

| layer | module | privilege | assurance |
|---|---|---|---|
| wire format | `collectors/bsm/records.py` | none | 32 golden fixtures from Apple's libbsm; adversarial + fuzz; mutation 74/77 |
| device | `collectors/bsm/auditpipe.py` | read-only fd | fault injection; mutation 29/31 |
| sensor | `collectors/bsm/sensor.py` | none | mutation 63/63 |
| contract | `collectors/inkernel.py` | — | shared conformance suite, all adapters |

Every mutation survivor is named individually with its reason; none is
averaged into a score.

**Why BSM and not something else** (ADR-062 holds the full
ALTERNATIVE_ANALYSIS). EndpointSecurity has no TCP connect event and
needs an Apple-granted entitlement. NetworkExtension needs the same
entitlement and sits in the enforcement path. DTrace is silently partial
under SIP, which is the worst failure mode available — a blind spot that
reads as quiet. BSM needs no entitlement, and its wire format can be
tested offline against bytes the platform's own library produced.

**The structural advantage, stated precisely.** One pipe carries
`AUE_FORK`, `AUE_EXECVE`, `AUE_POSIX_SPAWN`, `AUE_EXIT` and the `setuid`
family alongside `AUE_CONNECT`. On Linux the ordering of "this process
started" against "this process connected" is an assumption across two
sensors with independent queues; here it is a property of one
kernel-ordered stream. The attribution window does not close because the
sensor got faster — it closes because the ordering stops being a race.

**The privilege split is the load-bearing part.** `/dev/auditpipe` is
`crw------- root:wheel`, unlike the Linux connector, which V2-REL-01
measured working unprivileged. That difference must not promote the core
to root, so: the broker opens the device and passes a **read-only
descriptor**; the core reads the stream and cannot reconfigure, disable or
redirect auditing. Enabling kernel auditing is a separate, documented,
reversible host provisioning step that the core never performs.

### Status: NOT_RUN, and that is the honest word

No audit record has been read from the real device. Reading it needs root
and the audit subsystem enabled, and on Darwin 27 there is no
`com.apple.auditd` launchd job — the binaries ship, the service does not.
The conformance suite passing is a static, injected result. It is
`SUPPORTED_BY_STATIC_ANALYSIS` for the parsing and normalisation layers
and `NOT_RUN` for the capability, and a test
(`test_the_registry_does_not_overclaim`) fails if any adapter is set to
`VERIFIED` without that being changed deliberately.

**What the live run must settle:**

1. whether `AUE_CONNECT` records actually arrive on the pipe;
2. the reconstructed auditpipe ioctl request numbers — the `_IOC`
   *encoding* is verified against four real Darwin constants from the
   standard library, but `bsm/audit_ioctl.h` is absent from the public
   SDK, so the audit-specific request numbers are a hypothesis;
3. whether the kernel's drop counter is readable, which decides whether
   this tier can ever attest completeness;
4. KF-107, the IPv6 destination port byte order;
5. whether a process that connects and exits within microseconds is
   attributed — the actual point of the tier.

### Defects found and closed

| KF | defect |
|---|---|
| KF-107 | libbsm omits an IPv6 port byte-order conversion it applies elsewhere; open, needs a kernel record to arbitrate |
| KF-108 | the parser's loop-termination guard could never fire |
| KF-109 | a hostile argument count could consume the record trailer |
| KF-110 | a bounded drain would have discarded valid records as corruption under load |

### macOS is not finished

The in-kernel tier is one of four things REF-MAC needs. Still absent:

* **containment** — `response/nftables.py` is Linux-only. The macOS
  equivalent is `pf` with an anchor we own, and it does not exist.
* **the broker's descriptor handover** — `SCM_RIGHTS` passing of the
  audit descriptor is designed in ADR-062 and not yet implemented; the
  sensor accepts a descriptor, and nothing passes it one.
* **the process table fed from BSM** — the sensor emits the right event
  vocabulary, but no agent wiring consumes it on Darwin.
* **the live run**, above.

### A governance-tool fix fell out of this work

`check_secrets` failed on the new parser with `assigned_secret`, because
"token" is in the credential keyword list and is also BSM's name for
every structural element of its wire format. Two of the four findings
were a genuine defect: `_is_reference_chain` exempts code that *refers*
to a secret, but required each dotted segment to pass `_IDENTIFIERISH`,
which rejects a method name carrying a digit without a separator. So
`reader.read()` was exempt and `reader.u8()` was not, for no reason
relating to secrets.

Fixed where a call or subscript suffix is present, since that is what
proves the value is code — a literal credential cannot contain a
parenthesis. The narrowing is confined to that case: widening
`_IDENTIFIERISH` would also loosen the entropy rule, and relaxing the
bare dotted case would exempt an all-lowercase dotted value assigned to a
credential-named variable, which has no parenthesis to prove it is code.
Tests assert both directions, including the KF-70 dotted-AWS-key
regression.

(The specimen strings live in the test suite, not here. Writing one into
this document made `check_secrets` fail on the very commit describing the
fix — the rule working correctly on a credential-shaped literal in a
tracked file.)

The annotation over-fire — a bare type annotation on a
credential-named parameter — is **open**, recorded in KF-111, and
currently escapes detection only by accident of length. The
Annulon source was reworded rather than the rule widened; renaming the
format's own terms to appease the scanner was rejected, because it would
make the source lie about what it parses.

### The live run is one authorized command

**Superseded 2026-12-26.** Runs 1 to 6 used
`development/infra/lab/refmac_audit_probe.py`. That probe has been
deleted (ADR-063, ADR-065) and its six artifacts kept in
`docs/evidence`. The experiment that can now move the darwin adapter
off `NOT_RUN` is the verifier that drives the product's own broker:

    sudo python3 <repo>/development/infra/lab/refmac_broker_verify.py

It needs root, so an agent session cannot run it -- only the machine
owner can, by authenticating to sudo themselves. The paragraphs below
describe the deleted probe and are kept as the record of how it came to
be shaped as it was.

The first version of this probe used `auditd` and does not work: AMFI
launch constraints kill that binary when anything but launchd starts it,
and macOS 27 ships no launchd job for it (KF-112). `auditd` only manages
trail files, so the probe now calls `auditon(2)` directly and touches
strictly less of the machine: no file under `/etc`, no daemon, and no
audit trail on disk at all, because without `auditd` no trail vnode is
configured and records go only to open pipes. The audit condition,
preselection mask and policy are captured at start and restored in a
`finally` block. `AUDIT_AHLT` -- halt the system when a record cannot be
written -- is never set, and an assertion refuses any policy containing
it.

The relative form only works from the repository root. Two defects were
found the first time it was run from a home directory: the evidence path
defaulted to a CWD-relative location, so the artifact would have landed
in a `docs/evidence/` tree under the caller's home where
`verify_all`'s assurance-case check would never have found it; and the
root-refusal message printed the relative command, which is read
precisely when the command has just failed from somewhere else. Both now
resolve against the script's own location.

Re-checked on Darwin 27.2.0 after an OS update: the device node, `auditd`,
`audit(8)`, `AUE_CONNECT` as event 32, and `libbsm` are all still
present. Apple's deprecation has not yet removed the mechanism, but that
re-check is worth repeating after every OS update rather than assumed.

It answers the five things the offline suite structurally cannot:

1. do `AUE_CONNECT` records arrive on `/dev/auditpipe` at all;
2. are the reconstructed auditpipe ioctl request numbers correct;
3. is the kernel's drop counter readable — the single answer that decides
   whether this tier can ever attest completeness, or whether absence
   from it proves nothing permanently;
4. KF-107, what byte order the *kernel* uses for an IPv6 port;
5. whether a process that connects and exits within microseconds is
   attributed, which is the entire point of the tier.

It carries a positive control — the destination is a real listener, so
the experiment can fail; V2-REL-01 initially aimed at an unroutable
TEST-NET-3 address and measured nothing — and it runs 20 connect-and-exit
workloads against 1 long-lived one, so a result of "20 of 20 attributed"
is distinguishable from "the easy case worked".

**What it changes on the machine, and how it is put back.** It creates
`/etc/security/audit_control` (absent by default; only a `.example`
ships), starts `auditd` directly, enables kernel auditing, and writes
audit trails to a probe-specific directory under `/var/audit` rather than
the system default. Cleanup runs from a trap, so it also runs on failure
or interrupt: auditing terminated, `auditd` stopped, the control file
removed or restored from backup, the trail directory deleted. Nothing
persists across a reboot even if cleanup is skipped entirely, because no
launchd job is installed.

Until it runs, `NETWORK_TELEMETRY_INKERNEL` is `NOT_RUN` on every
platform and nothing here may be cited as evidence.

### REF-MAC run 1: a negative result that located three defects

The first live run on Darwin 27.2.0 arm64 read **zero records**, and was
worth doing. Artifact:
`docs/evidence/v2-tel-01-refmac-probe-run1-no-trail.json`, marked
`NOT_RUN` because auditing was never enabled, so nothing downstream of it
is a negative result about the adapter.

What it settled:

* **Root may control audit with no entitlement gate.** `auditon` is
  readable and writable as root. The fear that
  `com.apple.private.protected-audit-control` gated the syscall is not
  borne out for `auditon`; it remains open for `auditctl`.
* **`A_SETCOND` succeeds and does not enable auditing** (KF-113). It
  clears the *suspended* flag; `A_GETCOND` reports on `audit_enabled`,
  which is set by attaching a trail vnode via `auditctl(2)`. The probe
  now calls that, and separately asserts the condition actually moved —
  a call that returns success and changes nothing reads as progress.
* **Five of ten reconstructed ioctl numbers were wrong by one**
  (KF-114). Requests 1, 2, 5, 7 and 9 answered; everything from 15 up
  returned ENOTTY. OpenBSM numbers `GET_PRESELECT_MODE` at 14, not 15,
  which shifts every command above it. All are renumbered, and the source
  now distinguishes the five *confirmed by measurement* from the rest,
  *corrected but not re-measured*.

The design is what made this legible rather than mysterious. Because an
unanswered ioctl is recorded as **unknown** and never as `0`, the run
reported "the drop counter is unreadable, so absence is not evidence"
instead of "zero drops, sensor healthy". Had `kernel_stats` defaulted a
failed ioctl to zero, this run would have shown a healthy sensor
attesting completeness it had never measured, and the off-by-one would
have been invisible. That is the honest-degradation rule paying for
itself.

One further defect: the probe wrote its artifact as root, leaving a file
in the repository its owner could not edit. It now chowns the artifact
back to the invoking user.

### REF-MAC run 2: the drop counter was never reachable

Artifact: `docs/evidence/v2-tel-01-refmac-probe-run2-enoent.json`, marked
`NOT_RUN`. Status of `NETWORK_TELEMETRY_INKERNEL` is unchanged at
`NOT_RUN`; nothing in this round supports a capability claim.

Run 2 added the `auditctl(2)` call that run 1 showed was the real
enabling act (KF-113). It refused with `ENOENT`: the kernel opens the
trail path with `FWRITE | O_APPEND` and no `O_CREAT`, so the file must
exist first (KF-115). The condition stayed `AUC_NOAUDIT`, no records
flowed, and `0 of 20` short-lived attributions means the question was
never asked.

Three further defects, two of them in the reporting rather than the
mechanism:

- **KF-116.** On that `ENOENT` the probe printed a limitation proposing
  that an Apple-private entitlement may gate the enable path and that
  ADR-062's ALTERNATIVE_ANALYSIS must be reopened. `ENOENT` is not
  evidence about permission. The limitation is now gated on `EPERM` or
  `EACCES`, and the entitlement question is `NOT_RUN` until a permission
  refusal is actually observed.
- **KF-117.** The statistics ioctls are commands **100–103**, not 18–21.
  Run 1's off-by-one fix shifted them into a range the kernel does not
  implement, so `GET_DROPS` was refused with `ENOTTY` for a second
  round. Compounding it, `auditpipe_ioctl_numbers_correct` was computed
  as `bool(answered)` and so reported `true` while four of ten requests
  were failing.
- **KF-118.** The root cause of both: `security/audit/audit_ioctl.h`
  ships in the public SDK. `bsm/audit_ioctl.h` does not, and that one
  negative result was recorded as "absent from the public macOS SDK",
  which made reconstruction from memory the method for two rounds when
  quotation was available throughout.

All fourteen request numbers are now quoted from the header and checked
against the compiled constants by
`TestTheRequestNumbersMatchApplesHeader`, with a test asserting
specifically that the statistics commands fall in 100–103. The probe's
kernel sweep is kept but reframed: it no longer discovers the numbers, it
checks the header against the running kernel over commands 1–26 and
98–107, using read-type requests only so it cannot reconfigure the pipe.

`AuditPipe` now records `ioctl_errors` beside `ioctl_support`, which
separates `ENOTTY` — no such command, our number is wrong — from any
other errno, which means the command exists and our use of it is wrong.
Collapsing those two into "unsupported" is what let a wrong constant look
like a closed door.

Cleanup order was also wrong and is fixed: the probe now suspends record
generation before touching the trail, truncates the trail to zero before
unlinking so the disk cost is bounded whether or not the vnode is still
held, and records that `auditctl(NULL)`'s `EINVAL` is the documented
refusal of a null path rather than a failed detach.

**What this round did not establish.** Whether records arrive at all,
whether the drop counter is readable, whether short-lived processes are
attributable, and KF-107's IPv6 port byte order. All four remain
`NOT_RUN`.

### REF-MAC run 3: auditing on, ioctls verified, zero records — and a false attestation

Artifact: `docs/evidence/v2-tel-01-refmac-probe-run3-no-inserts.json`.
`NETWORK_TELEMETRY_INKERNEL` stays `NOT_RUN`.

**Established by this run (VERIFIED on REF-MAC, Darwin 27.2.0 arm64).**

- `auditctl(2)` is permitted to root with no entitlement once the trail
  file exists; the condition moved to `AUC_AUDITING`.
- All ten auditpipe requests the adapter uses are answered, including
  the four statistics counters. The kernel sweep agrees with the header:
  read-type commands 1, 2, 4, 5, 6, 8, 14, 17 and 100–103 exist at
  exactly the widths the header declares, and nothing else in the swept
  ranges does.
- State was restored: condition, kernel mask, policy, trail removed.

**Not established.** Whether any record arrives. The kernel reported
`inserts: 0` for the pipe. Attribution of short-lived processes, the
drop counter's behaviour under load, and KF-107 are all still `NOT_RUN`.

**The defect this run exposed (KF-119).** With every counter readable
and zero, the sensor reported `attests_completeness: true` and
`trustworthy_absence: true` on a stream that had carried nothing.
`health()` guarded against losing events and not against never having
been able to see any; the conformance double hardcoded `inserts=1` and
so could not reach the state the real kernel produced first. The sensor
now requires demonstrated liveness before attesting, and the harness can
model a dead stream. Mutation: `sensor.py` 64 of 64 killed;
`auditpipe.py` 32 of 34, the two survivors being the same two already
named (queue-limit raise unreachable without the device; `wait`'s
closed-guard equivalent).

**Why zero records (KF-120, HYPOTHESIS).** Per-process preselection is
ruled out by measurement: the probe's audit session mask is
`0xffffffff/0xffffffff`. The leading hypothesis is that the kernel's
event-to-class table, which `auditd` loads with `A_SETCLASS`, is empty
because `auditd` cannot run (KF-112), so every event is class 0 and
matches no mask. Run 4 reads the table before touching it, loads only the
eleven events the adapter consumes from the system's own
`/etc/security/audit_event`, re-reads each, restores them, and compares
trail growth with pipe inserts so a remaining fault can be placed on one
side of the pipe or the other.

ADR-062 carries an addendum correcting its claim that `audit_ioctl.h` is
absent from the SDK and recording `auditd`'s two load-bearing duties.

### REF-MAC run 4: records flow; nothing attributed yet

Artifact: `docs/evidence/v2-tel-01-refmac-probe-run4-class-table.json`.
`NETWORK_TELEMETRY_INKERNEL` stays `NOT_RUN`.

**VERIFIED on REF-MAC.** The kernel's event-to-class table was empty for
all 11 events the adapter consumes; `A_SETCLASS` is permitted to root,
reads back, and was restored; after loading it the pipe's insert count
went from 0 to 14 and the trail grew to 3986 bytes (KF-120 confirmed).
Loading the table is therefore part of provisioning this adapter on a
host where `auditd` cannot run.

**Not established.** One record decoded and three were refused, for
reasons the run did not record. No connect record was seen and 0 of 20
workloads were attributed. As root the probe's audit mask reads `0/0`,
so the workloads may simply never have been selected; that is untested.

**Corrections.** The claim that per-process preselection was ruled out is
withdrawn (KF-121). A sensor that refused three records of four attested
completeness (KF-122, fixed; `sensor.py` mutation 66 of 66 killed).

**Run 5** sets the probe's own mask for `pc,nt` on its pid only, reports
the mask as seen by itself, its parent and a child, tallies every record
by event, counts how many workload pids appear in any record, and records
the reason and header for each refused record.

### Roadmap: ADR-063

Deception, file activity with ransomware containment, and host-level
inbound flood detection are registered `NOT_IMPLEMENTED`. No code exists
for any of them. ADR-063 also records the owner's verification rule:
probes and verification scripts are written fresh each round; the
regression and known-failure suites are kept and tested by mutation.

### First suite rotation (ADR-063): the in-kernel contract suite

The owner's rule is that suites are rotated, including regression
suites: rewritten stronger, old one deleted. Procedure in ADR-063.

`test_inkernel_conformance.py` was deleted and replaced by
`test_inkernel_contract.py`, written from the requirement and the
fixtures' metadata.

| Measured alone, `tools/mutate.py` | old suite | new suite |
|---|---|---|
| `bsm/sensor.py` | 40 of 66 killed | 55 of 66 killed |
| `bsm/auditpipe.py` | 11 of 38 killed | 13 of 38 killed before the bound test was added |
| `inkernel.py` | 3 of 3 | 3 of 3 |

Every `sensor.py` mutant the new suite misses, the old one missed too.
Combined with the unrotated suites: `sensor.py` 66 of 66;
`auditpipe.py` 36 of 38, the two survivors being the two already named.
One regression was caught by the procedure and repaired before commit:
the first draft dropped the bound on kept decode-failure detail.

What changed in kind: the kernel is a model whose counters follow
submitted records; the sensor is built through its public constructor on
a borrowed descriptor; attestation is checked over all 256 states
against an independent oracle; streams are generated from seeds and cut
at arbitrary byte boundaries; the registry is compared with
`docs/capabilities.json`; the adapter's source is parsed for
audit-configuration calls.

What it found: KF-123 (health raised on a half-readable pipe, fixed) and
KF-124 (errno numbering, HYPOTHESIS). Two of its own first-draft
assertions were wrong — an assumed pid and an assumed outcome — and were
corrected from the fixture generator's metadata, not from the sensor's
output.

Not rotated yet: every other suite in the repository. Rotation is one
suite at a time under the procedure; no schedule is claimed here.

**Run 5** additionally connects to a closed port and records the raw
return status, to settle KF-124.

### REF-MAC run 5: the stream is selected; one unknown token cost the rest

Artifact: `docs/evidence/v2-tel-01-refmac-probe-run5-data-token.json`.
`NETWORK_TELEMETRY_INKERNEL` stays `NOT_RUN`.

**VERIFIED on REF-MAC.** `A_SETPMASK` on the probe's own pid is inherited
by children and leaves the parent unchanged; with it the kernel inserted
141 records. All state was restored.

**Not established.** No connect record was decoded and 0 of 21 workload
pids were seen. KF-107 and KF-124 remain `NOT_RUN`.

**Cause (KF-125).** The third record carried `AUT_DATA` (0x21), unknown
to the parser, and the reader discarded the ~138 records behind it.
Fixed in two parts: the token is decoded against libbsm fixtures, and
under ADR-064 a refused record whose trailer confirms its header is
stepped over. Neither has been shown on the device.

**Tooling defect (KF-126).** `tools/mutate.py` reported a perfect score
for a selection that ran no tests. It now refuses unless the selection
passes on unmutated source, and has tests of its own.

**Corrected figure.** `records.py` was last recorded as 74 of 77 with
every survivor named. Re-measured honestly it had five further
survivors in code added since. Current: 89 of 92, three named
equivalents; `auditpipe.py` 36 of 38, two named; `sensor.py` 66 of 66.

**Probe rotation deferred, with the reason.** ADR-063 rotates probes
too. The probe changes kernel audit state as root and restores it, and a
rewrite cannot be shown to restore state correctly without the owner
running it. It is kept until its measurements are complete and rotated
then.

**Gate failure on `2f16360`, repaired in the next commit.** The merge
gate failed after that commit: the preserved run 5 artifact's note used
BSM's word for a record element next to a hex value, and the committed
secrets rule read it as an assignment (KF-111's shape, third
occurrence). `verify_all` had passed beforehand because that check scans
tracked files only, so a new file is first scanned after it is
committed. The note was reworded; the rule was not widened. The
pre-commit blind spot is unfixed and recorded here: new files should be
staged and scanned before the commit, not after.

### REF-MAC run 6: short-lived processes attributed on the device

Artifact: `docs/evidence/v2-tel-01-refmac-probe-run6-attributed.json`.

**Measured.** The kernel inserted 147 records; the adapter read 147,
refused none, and the kernel reported no drops or truncations. 23
connect observations: 20 short-lived workloads, one long-lived, one to a
closed port, one over IPv6. **20 of 20 short-lived workloads and the
long-lived one were attributed**, each from a single kernel record with
no userland lookup. The Linux tracefs tier measured 37 of 54 process
starts unenrichable on the same question (V2-REL-01). Runs 3 to 5 are
the negative controls: the same workloads, 0 attributed, for three
different measured reasons.

**Two defects the same run exposed, both fixed, neither re-measured.**

- KF-124, confirmed. The kernel numbers connect errors in BSM form: 146
  for refused, 150 for in progress. Every outcome in run 6 read
  `other_error`. The table is re-keyed and each row is checked against
  the measurement, Apple's header and libbsm.
- KF-107, resolved. The IPv6 port arrives byte-reversed from the kernel
  as it does from libbsm. The parser now reverses that one port.

In both cases the test that existed agreed with the code and with
nothing external, and was deleted and replaced.

**Why `NETWORK_TELEMETRY_INKERNEL` is still `NOT_RUN`.** The run that
shows attribution also shows two wrong fields, and the corrected adapter
has not read the device. Promotion waits for a run with the corrected
adapter, under a verifier written fresh for it (ADR-063). Limits of what
run 6 covers: one host, loopback destinations, n = 20, the sensor
running as root inside the probe.

**What the tier cannot say, now measured.** A non-blocking connect is
recorded as in progress; the record is the syscall's return and the
connection's eventual fate is not in it. Connect records carry no socket
type, so transport is reported unknown.

Mutation after these changes: `sensor.py` 66 of 66; `records.py` 89 of
92; `auditpipe.py` 36 of 38; survivors are the five already named.

**Next construction step.** The probe now holds knowledge the product
needs and does not have: loading the event-to-class table, setting the
audit mask, attaching a trail, and restoring all of it. That belongs in
the privileged broker with the descriptor handover of ADR-062. Building
it there also makes the verifier small enough to rewrite safely.

### ADR-065: the broker provisions auditing and hands the core a descriptor — built, not run on the device

**What exists now.** The product can do what the lab probe did in run 6.
`response/audit_provisioning.py` snapshots the host's audit
configuration, refuses three kinds of host before changing anything,
applies the measured sequence with every step read back, undoes it on
failure, restores from a state file after a kill, re-selects processes
on an interval and rotates the trail. `response/audit_darwin.py` holds
the three system calls and nothing else. The broker hands an authorized
core one read-only descriptor over `SCM_RIGHTS`; the core accepts
exactly one or refuses. The old probe is deleted; its six artifacts
remain. `infra/lab/refmac_broker_verify.py` is the fresh verifier: it
starts the product's broker as a separate process, plays the core as
the invoking user, runs 300 short-lived processes, and judges the
result with its own read-only view of the kernel.

**Status of `NETWORK_TELEMETRY_INKERNEL` on darwin: still `NOT_RUN`.**
Nothing below is a device result. The verifier needs root:

    sudo python3 <repo>/development/infra/lab/refmac_broker_verify.py

**Assurance classes for this change.**

| Class | State |
|---|---|
| unit | run, pass |
| property (seeded, 200 generated hosts; identity of provision then restore) | run, pass |
| fault injection (kernel refusal at every call index) | run, pass |
| crash/recovery (kill at every call index, successor restores) | run, pass |
| mutation | run; survivors below |
| negative control on a real kernel (Darwin, unprivileged: every audit call refused, provisioning leaves nothing) | run, pass |
| real-kernel descriptor transport (Darwin 27.2 and Linux 6.8, unprivileged) | run, `VERIFIED` on both |
| integration with a real broker process (CLI, SIGTERM, unprivileged) | run, pass |
| **physical E2E as root on the device** | **`NOT_RUN`** |
| concurrency, load, soak | `NOT_RUN` |
| fuzz of the new message type | covered only by the existing broker fuzz; no new campaign |

**Mutation, final.** Survivors are named, not averaged.

| Module | Killed | Survived | Hung |
|---|---|---|---|
| `response/audit_provisioning.py` | 208 | 0 | 0 |
| `response/client.py` | 23 | 0 | 0 |
| `response/broker.py` | 87 | 0 | 1 |
| `response/ipc.py` | 36 | 3 | 0 |
| `cli/_config.py` | 23 | 0 | 0 |

The three `ipc.py` survivors, each named with why no test on this host
reaches it: the effective-gid read when a peer has no groups (needs a
process with an empty group list); the Linux branch of the
control-buffer choice (not executed on Darwin — it is what the Linux
run of `descriptor_transport_check.py` exercises, where the buffer
offered was measured as 0 bytes); and treating a non-rights control
message as rights (no other control message could be produced on a
Unix socket on this kernel).

The first measurement of the provisioning module was 159 killed and 65
survived with every test passing (KF-129). The hung broker mutant
inverts the sweeper's loop condition; it was detected only by a test
run exceeding its limit, the responsible test was not identified, and
a direct test of the sweeper's liveness has been added since.

**Defects found while building this**, all recorded: KF-127 (attached
descriptors stayed open in the privileged process on Darwin; does not
exist on Linux; measured on both), KF-128 (boolean accepted as schema
version), KF-129, KF-130 (the mutation tool crashed on a hung mutant),
KF-131 (signal-handler deadlock, never committed).

**Hypotheses the device run must settle** (ADR-065): that another
process's audit mask can be set; whether the trail is necessary; what a
read-only pipe descriptor permits by ioctl.

### External review of 2026-12-26

A seven-finding review, and its seven-page update
(`Annulon-evidence-review.pdf`, the owner's file, not in the
repository), were checked against the code. All seven findings are
accurate.

| # | Finding | State | Record |
|---|---|---|---|
| 01 | Linux VM demonstration runs core and broker as root | **open**; the evidence record now says privilege separation was not exercised | KF-132 |
| 02 | 37 of 54 Linux process starts unenriched | **open** on Linux; macOS awaits its device run; Windows has no baseline | V2-REL-01 |
| 03 | 25 of 4,000 attempts seen under forced overload | **open**; loss was disclosed, capacity is uncharacterised | SAFE-LOAD-01 |
| 04 | service unit named an executable the package does not install | fixed; regression test added; unit **not started on a host** | KF-133 |
| 05 | string `"false"` enabled proposals | fixed and tested, all four flags and every number | KF-135 |
| 06 | missing probe output read as blocked; socket errors share a label | fixed; re-run in REF-VM with verdict `VERIFIED` for the chain, and the prober's four answers exercised as controls there; the failing verdict branches are untested | KF-134 |
| 07 | expiry depends on the broker | fixed for Linux nftables; verified in REF-VM with the old mechanism as the negative control; one profile only | KF-136, ADR-066 |

The review's correction on KF-127 was right and was settled by
measurement: single-request exhaustion is refuted on both platforms.

**Scope.** Linux distributions, Windows and macOS are each deployment
targets and are reported separately; `README.md` now says so and says
what each lacks. Windows has no implementation of sensing, caller
identity or enforcement. macOS has no enforcement backend.

**Next, in order.** (1) The owner runs the macOS verifier as root.
(2) Start the installed service units on a clean VM (the chain script
itself was re-run in REF-VM on 2026-12-26). (3) Repeat the ADR-066 outage run on every other Linux profile for
which time-bounded containment is claimed. (4) A Linux
telemetry stream behind `TelemetrySource`, so the VM run can use an
unprivileged core (KF-132).

### V2-EXP-01: a restriction's deadline is held by the kernel (ADR-066)

**Measured in REF-VM** (Ubuntu, kernel 6.8.0-147, arm64, nft 1.0.9),
`docs/evidence/v2-exp-01-refvm-expiry-outage.json`, verdict `VERIFIED`:

| | new backend | previous mechanism (control) |
|---|---|---|
| restriction applied, then every Annulon process gone | workload `TIMEOUT`, bystander `OPEN` | workload `TIMEOUT`, bystander `OPEN` |
| past the 8-second deadline, nothing running | workload `OPEN` | workload still `TIMEOUT` |
| what the kernel left | an inert rule and an empty set, removed by the product in a fresh process | the rule, still dropping |

The chain through the shipped CLIs was re-run on the new backend:
`VERIFIED`. Offline: the backend's suite went from 30 to 101 tests;
mutation 119 killed, 2 survived (both equivalent, named in KF-136).

**Scope of the claim.** Linux nftables, that kernel, that architecture.
Not re-run on x86_64. No enforcement backend exists on macOS or
Windows.

**Also recorded today:** KF-137 — the SDN host-hijack check reaches
only the test double; the real OS-Ken adapter never delivers a probe
reply. Reported by the Codex session, confirmed by search.

### macOS device run 1 (2026-12-26) — 20 answers verified, 1 withdrawn

The owner ran `refmac_broker_verify.py` as root. The artifact is
`docs/evidence/v2-tel-01-refmac-broker-verify-run1.json`. Twenty
answers are `VERIFIED` on one device in one run, including 300 of 300
short-lived processes attributed (95% upper bound on the miss rate
0.994% under idle conditions) and exact restoration after a stop and
after a kill. One printed `VERIFIED` was false — the unknown-uid prober
crashed and the crash was scored as a refusal (KF-138). The verifier is
corrected and has a regression test; the corrected role has not run as
root.

`NETWORK_TELEMETRY_INKERNEL` (darwin) stays `NOT_RUN` until the
corrected verifier runs clean:

    sudo python3 <repo>/development/infra/lab/refmac_broker_verify.py

### macOS device run 2 (2026-12-26) — in-kernel telemetry promoted on REF-MAC

The corrected verifier ran clean as root: 22 of 22 answers, each traced
to a measurement in `docs/evidence/v2-tel-01-refmac-broker-verify.json`.
The unknown uid was refused by the broker (`unauthorized_caller`) from
inside the socket group and by the filesystem (`EACCES`) from outside
it. 300 of 300 short-lived processes attributed, as in run 1.

`NETWORK_TELEMETRY_INKERNEL` is now `SUPPORTED` for `REF-MAC` only
(adapter `darwin`: `VERIFIED`). Linux and Windows: `NOT_IMPLEMENTED`.

**Scope.** One Mac, idle, two 15-second runs. `NOT_RUN`: load, a fork
racing the sweep, trail rotation on the device, other macOS versions.
Open items from the run: the broker has no setting for the socket
directory's group; the read-only descriptor accepts the pipe's
preselection ioctl (unassessed).

**Next.** KF-132 (unprivileged Linux core), KF-137 (wire the real SDN
adapter's probe replies).

### MININET-PORTABLE (2026-12-26) — native userspace network lab

[Annulon Netlab](../development/infra/local/netlab/README.md) runs a
separate smoltcp stack per host in one process. **VERIFIED** on macOS
arm64 for scripted traffic, link interruption and recovery, and PCAP
capture. Windows x64, Intel macOS and Linux x64 builds completed locally.
Native execution on those targets is **NOT_RUN**. The CI matrix runs
the Rust checks separately from the Python gate.

This lab has no connection to host interfaces, OpenFlow or the broker.
Its results establish no device telemetry or SDN enforcement capability.
Next for this lab is the native Windows test suite and four-host demo.

### KF-132 closed on one Linux profile (2026-12-27) — the core runs unprivileged

ADR-067: on Linux the broker owns the tracefs instance and passes the
core one read-only descriptor, relays the ring buffer's loss counters
on request, and gives one group (`socket_group`) reach to its socket.

Evidence: `docs/evidence/kf-132-refvm-separated-chain.json`, `VERIFIED`,
14 answers, REF-VM. Agent at uid 59001 with every capability set zero;
the full chain completed through the broker; bystander reachable during
containment and after recovery; a killed broker's buffered events not
handed to the next core. Preserved beside it: the first run (refuted,
KF-140), a control without `socket_group` (inconclusive, KF-139), the
buffer-clearing defect put back (refuted, KF-141), and a superseded
passing run that lacked the post-recovery bystander reading.

Also: KF-142 (the core unit invited a `CAP_NET_ADMIN` grant) removed and
guarded by a test; `refvm_chain_verify.sh`, which ran both as root,
deleted; example configurations and a deployment README added under
`infra/broker/`.

The gate's first run on that commit failed on the committed-secrets
scan (a test variable named `secret`); fixed in the following commit.

**Correction recorded today:** the ADR-066 expiry run does not
establish grant-to-release timing (Codex's review); see the research log.

**Not run.** The units under systemd. x86_64. A kernel that refuses the
unprivileged process connector. Load on the counters request. A second
core holding a second descriptor.

**Next.** Run a compromised core against this deployment on the VM
(owner's "be our own first bait"): as the core's uid, try to restrict a
bystander or a protected service, replay and forge requests, flood,
abuse the descriptor, plant a symlink in the socket directory, kill the
broker mid-restriction. Then KF-137.

### Red team on Docker (2026-12-27) — one broker defect found and fixed

A compromised core (the core's own uid) attacked the real broker in a
privileged container on Docker Desktop's linuxkit kernel: 41 attacks
through and around the protocol, each checked by root independently.
**KF-143**: a replayed request id overwrote the journal record of a live
restriction, so the broker lost count of it and the active-restriction
limit could be exceeded (5 kernel rules against a limit of 4). Fixed at
the journal and the broker; 9 regression tests; repeat run 41/41
`VERIFIED`; old code as negative control `REFUTED`.

The KF-132 verifier on the same kernel found **KF-144** (a tracefs mount
anyone can list; now reported by the broker) and **KF-145** (in a nested
PID namespace the sensor would attribute host pids locally; the first
fix did not work, the second refuses by namespace inode). Run like a
host (host PID namespace, tracefs `mode=700`): 13 `VERIFIED`, 2
`NOT_RUN` because this kernel has no process connector, so the agent
correctly contained nothing.

Evidence: `docs/evidence/rt-01-*.json`, `kf-145-*.json`,
`kf-132-docker-host-pidns.json` — ten runs, failures included.

**Next.** The same red team on REF-VM (Ubuntu, with a process connector,
so containment is exercised end to end), then KF-137.

### Netlab (Codex, 2026-12-27) — userspace lab only

`a71491b` adds tagged VLANs, connected routing and forwarding replay to
the userspace network lab; `3e14366` added per-device editing and packet
inspection. Codex's notes are in the research log; I reproduced its test
counts (Rust 20, console Python 19, JS 5) and its arithmetic. These are
results about simulated stacks on a virtual clock, not about any kernel
or switch, and nothing in `capabilities.json` rests on them. Physical
capture on the Mac is `BLOCKED` (the OS denied BPF on en0) and was not
worked around.

### Netlab interface · NETLAB-UX · 2026-12-27

The console opens Routed VLANs. Use **Ping** and pick two hosts or
configure an experiment under **Traffic**. Selecting a node opens its
console. Selecting a link exposes its settings and capture point.
The dock switches between the editor, recorded decisions, packets and
native output. Play/pause steps through recorded userspace decisions.
The research log records the browser layout checks and the trunk
disconnect/restore control (12/12, 2/12, 12/12 replies). Native palette
drag and separate OS/browser combinations are NOT_RUN. The Mac physical
capture limitation is unchanged. Next for Netlab is stable port identity,
saved versus running configuration and multi-router return-path tests.

The first UX gate on c94de0d was inconclusive during pytest startup.
An isolated Python environment ran the 19 focused console tests. The
applicable gate record is for the subsequent clean commit on main.

### Red team on REF-VM (2026-12-27) — containment exercised under attack

The compromised-core red team on Ubuntu: 41/41 `VERIFIED` with the
KF-143 fix; the pre-fix broker as negative control `REFUTED` on the
active limit and the kernel/broker count. The KF-132 verifier after the
KF-145 change: 14/14 `VERIFIED`, containment end to end with the core at
an unprivileged uid. One verifier defect of mine (it asked a question
that does not apply, so no run could pass) found by this run and fixed.

**Next.** KF-137: wire the real OS-Ken adapter's packet-in to
`observe_probe_reply`, hold both adapters to one conformance suite, and
run a legitimate and a spoofed host move on OVS.

### NETLAB-ROUTERS · 2026-12-27 · ADR-068

The default is now **Two routers**. Link two devices, select both
numbered endpoints and confirm **Connect ports**. Open a device for its
terminal. Use **Save config** or `write memory` for that device, and
**Save topology** to persist the project on disk. See
[the console walkthrough](../development/infra/local/console/README.md#test-a-routed-path)
and [the CLI example](../development/infra/local/netlab/README.md#two-router-example).

VERIFIED in the native userspace lab on this Mac. ICMP, UDP and TCP
traversed two routers. Link captures show two IPv4 TTL decrements.
The return-route control failed as expected and restoring startup
recovered delivery. The three-router test exercises longest-prefix
selection and a default-route loop. The research log has the measurements.
The model is a tree with static IPv4 routes and host-originated tests.
Dynamic routing, router-local ping and redundant topologies remain outside
this scope. Next is local ICMP echo on configured router addresses, with
positive and negative captures on both sides of a transit link.

### NETLAB-ROUTERS · Router echo and three-hop lab · 2026-12-27

This extends ADR-068 and supersedes the host-only ping limit above.
Select **Three routers** for the routed path or **Blank** to connect
just two routers. Configure the selected ports, then ping a lab host
or the exact IP of an attached router interface. The GUI distinguishes
a quiet tap from failed traffic. The CLI defaults to strict capture.
See [the walkthrough](../development/infra/local/console/README.md#three-routers)
and [the command examples](../development/infra/local/netlab/README.md#two-router-example).

VERIFIED on this Mac in the native userspace lab. Reopening the saved
seven-device topology gave replies in both directions. Removing the
middle router's reverse route caused a timeout. Reloading its startup
configuration restored delivery. TCP, UDP and pingall remain host tests.
Static IPv4 tree designs only. Next Netlab check is the same saved
topology on native Windows and Linux, including the return-route control.

### Host-hijack detection works on a real Open vSwitch (2026-12-27)

KF-137 closed, and three defects behind it found and fixed: an impostor's
second frame cancelled validation (KF-146), the probe asked for an
address the impostor chose (KF-147), and after a correct detection the
victim's own port was accused (KF-148). On REF-VM with OVS 3.3.9 and the
product's OS-Ken controller: 11/11 `VERIFIED` twice, the victim's own
capture confirming the probe and its reply; the pre-fix controller
through the same script `REFUTED`, its only finding naming the victim.
New capability `SDN_HOST_HIJACK_DETECTION`, `SUPPORTED` on REF-VM only.

**Not run.** Physical hardware, multiple switches, LLDP fabrication,
IPv6, enforcement on the switch.

### Programmable Netlab and response evidence · 2026-12-28

ADR-069 and ADR-070 supersede the tree-only limitation above. The blank
studio accepts bounded Python topology declarations, and the local
annulon_netlab.Network API can drive arbitrary Python programs on the
native Rust lab. See development/infra/local/console/README.md and
build_campus.py. Switch-only cycles are refused. Routed paths still need
static IPv4 configuration. A paired router-link setting enables WireGuard
in the virtual fabric, with ephemeral peers and packet taps.

VERIFIED on the arm64 Mac within the virtual lab only. After fixing two
neighbor-cache issues, 992/992 ordered replies on 32 hosts, a failing
link-down control and recovery. A separate in-app browser run returned
12/12 through two LANs, with 21 frames at the protected tap. Real
loopback HTTP replies feed the Web security workspace. It tracks a subset
of A02:2025. The missing CSP reporting directive is visible. Other OWASP
categories have references only. Live network reads system VPN counts.
Only the local CLI can request a profile change.

NOT_RUN on native Linux or Windows for these changes. Host VPN switching,
egress, DNS and kill-switch behavior are unverified. The observer returned
no physical sample on this Mac. The optional transport view discards
raw bytes. No claim of full network coverage or production containment.
Next reproduce the saved campus and inspect one permitted adapter on
each native target, keeping lab, host and broker evidence separate.

### SDN probe evidence and Netlab review · 2026-12-28

KF-149 through KF-153 cover complete ARP evidence, monotonic expiry,
connection-scoped inventory, loss of a movement endpoint and controller
startup with the declared framework. A port must allow both probe and
reply. A withdrawn endpoint invalidates pending evidence. The lab launcher
accepts --loopback and includes adapter counters in health.json. Expiry
runs on the same OS-Ken application queue as network events.

VERIFIED on this arm64 Mac for OS-Ken 5.0.0 in process with a test send
queue, plus a separate loopback process with no switch for startup,
shutdown and journal failure. The optional dependency cases are skipped
when OS-Ken is absent. NOT_RUN on a switch with this revision. The prior
OVS result above belongs to the earlier implementation. Next repeat
legitimate movement, late reply and reconnect checks on a controlled
OVS installation. Keep containment disabled for this evidence check.

[Netlab comparison](NETLAB_BLUEPRINT_REVIEW.md) records measured
two-host and two-router cases against the supplied eight-phase plan.
The original replay remains available after Run once.

## Netlab sessions and application traffic · 28 December 2026

VERIFIED on macOS arm64 inside the native userspace lab. Step through,
Network.session and the Rust --session protocol stop at forwarding
decisions. A link cut during a pause prevented delivery. Reconnection
allowed another exchange in the same process. Live delay and rate controls,
MAC and router neighbor inspection, DNS A records, HTTP GET and bounded
PCAP snapshots use the same datapath. See ADR-071, KF-154 through KF-156,
NETLAB-SESSION in RESEARCH_LOG and the console README.

Scope is one traffic command at a time. The browser can inspect device
state during a run. Edit saved settings in Design. No host networking or
broker authority is added. Windows and Linux execution for this revision
are NOT_RUN. Next lab task is DHCP lease acquisition, expiry and recovery
under a server outage. Existing controller work is independent.

### Direction (2026-12-28): Netlab becomes the network's model — ADR-072, proposed

Owner: Netlab will connect to real networks, identify every device,
map the network, monitor it and stop attacks. Recorded as ADR-072 before
any implementation: scoped discovery → one observed model → Netlab as the
twin that rehearses each response → detection → response only through the
broker, with device credentials held by the broker. Nothing of it exists
yet; Netlab today touches no real network. Three owner decisions are open
in the ADR (autonomy tiers, first device families, deployment form).
ADR-072 amendment 1: the same product also secures a single server, for
example one serving LLMs — Annulon's original host scope, with five
LLM-specific threats listed and all `NOT_RUN`.

### 2026-12-28 · Device planning and site reports (NETLAB-PT-REVIEW)

ADR-073 adds Physical, Config, CLI, Desktop and Attributes where
applicable, 64 GPU profiles, seven lab chassis, custom PCIe boards,
per-card placement checks and the editable Five floors + GPU design.
New interactive router ports require activation. The studio and Python
share the component table. Old projects keep their link settings.

VERIFIED on this Mac for local simulator interactions only. Packet
Tracer 9.2.0 and Netlab both routed across two switches and two routers.
The initial Packet Tracer failures are recorded in RESEARCH_LOG along
with the Netlab cut and recovery. No inference or physical enforcement
was exercised. Native Windows and Linux checks for these changes are NOT_RUN.

Handoff to DISCOVERY-01. The console accepts the v1 local file via
`site FILE` and `serve --enable-network --site-report FILE`. Its read-only
projection displays roles, gaps and optional readiness, with site labels
masked by default in the UI. The other task's exporter was checked offline
using its two-switch fixture. Live collection, identity assurance, alerts
and enforcement each need their own evidence. Next verify an authorized
collector's atomically refreshed file through the console on a real site.

## 2026-12-28 · DISCOVERY-01 → NETLAB-LIVE

REPORTED in [DISCOVERY-01](DISCOVERY.md) at bda2e36. The scoped collector
and model implement the first two layers discussed in ADR-072. The task
reports three REF-VM runs with 14 of 14 checks each and fixes KF-157 and
KF-158. Its findings stay in the model. The v1 file contains inventory
and port reports only. Physical managed equipment remains NOT_RUN.

VERIFIED on macOS for passive local observation and archived file
refresh. The Netlab Live network view reads default gateways alongside
sockets and neighbor bindings. It draws reciprocal links from the v1
report, supports port navigation and compares consecutive observations
within the open view. The CLI and GUI accept the same explicit path.
No live managed export was found. The dashboard waits for the first
readable file and keeps the workstation map separate.

Handoff for Claude / DISCOVERY-01. The current operator launch points
at `~/.annulon/site.json` outside the checkout. Please confirm an
existing authorized publisher path or coordinate this path before a
physical test. Do not send credentials or use saved REF-VM data as
live evidence. Next verify a current and an expired site report, compare
reported ports to independent inventory and record any coverage gaps.

VERIFIED separately in the simulator. Device EXEC modes, port descriptions,
startup restore and repeatable one-off tests exercised a three-router
outage and manual recovery. See [operator guide](../development/infra/local/console/README.md).

### 2026-12-28 · Reply to the NETLAB-LIVE handoff (DISCOVERY-02)

Path confirmed: the publisher writes `~/.annulon/site.json` through
`python -m annulon.discovery.crawl --config FILE --site-report ~/.annulon/site.json`.
**No live report exists, and none will until the owner names a managed switch and
creates a read-only SNMPv3 user on it.** The missing piece is a device, not code.

Checking the path on this Mac found two defects, both fixed: the system SNMP tool
silently replaced SHA-256 with MD5 (KF-159), and a failed scan erased the last
report (KF-160).

VERIFIED: a report from REF-VM read at 43 s as reported and at 300 s as stale, with
6 of 6 cables equal to the collector's in both. Two further REF-VM runs of this
revision, 14/14. This was lab data, checked offline and not placed in the live
path. NETWORK_DISCOVERY stays `SUPPORTED` on REF-VM only. Physical switches remain
NOT_RUN.

Next: a real managed switch, or comparison of successive scans. The v1 report still
has no field for findings, so the console cannot show attack warnings.

## 2026-12-28 · DISCOVERY-03 · repeated scans with change detection

`python -m annulon.discovery.watch --config FILE --state DIR --site-report
~/.annulon/site.json --interval 60` repeats the scan, keeps an inventory across
restarts, and writes what appeared, moved, disconnected or returned to
`DIR/changes.jsonl`. VERIFIED on REF-VM only, six runs in three parts, with idle and
undisturbed networks as controls ([DISCOVERY](DISCOVERY.md), KF-161). Physical switches
remain NOT_RUN.

KF-162: `tools/mutate.py` could reuse a previous mutant's compiled code. Fixed.
Mutation results for fast tests outside discovery need to be run again.

## 2026-12-28 · DISCOVERY-04 · changes in the Netlab console

The watcher now publishes a version 2 site report, and the console's Live network page
shows open warnings and the last 50 changes with it ([DISCOVERY](DISCOVERY.md), ADR-073
amendment). Consoles started earlier must be restarted. NETLAB: `request_queue_size` in
`local_server.py` was raised because page loads could lose scripts (KF-163).

## 2026-12-28 · NETLAB-ROUTER-FEED · local router and device workbench

VERIFIED on this Mac with `network --local-report`. The active workstation
publisher reported this Mac and a gateway. The OS network signature and
an offline IEEE prefix lookup identified a registrant. No other usable cached
neighbor was visible at measurement time. No connected-client source was
available. This makes no assertion about the total device count.

The Netlab sidebar, device library, content-sized GPU cards, port limits,
VLAN interface editor and startup restore were exercised in the local
console. See [console instructions](../development/infra/local/console/README.md)
and the research log. Device configurations are simulation inputs. Physical
router management and full vendor firmware emulation remain NOT_RUN.

The follow-up checks also cover the traffic form, filtering the GPU list by
available power and physical fit, and two virtual paths through the new
chassis. Both lost connectivity on a deliberate cable cut and recovered on
reconnection. See `test_chassis_forward_across_vlans_or_two_routers_and_recover`.

### Automatic local view · NETLAB-CLIENTS · 2026-12-28

VERIFIED on the development Mac. The Live network view and network CLI
use local OS state without a managed feed. The sample showed a workstation,
one DHCP-supported gateway and no other evidenced peer addresses. The total
number of router clients is unknown. The optional workstation report and
site collector keep their own freshness and scope.

The view records bounded, masked recent labels on a gateway's interface
while its binding remains comparable. Changes prompt review only.
Windows and Linux prefix handling was tested with fixtures. Native runs
on those platforms, a physical gateway change and coverage of quiet or
isolated equipment are NOT_RUN. See the console README and research log.

**NETLAB-WIFI-SCOPE · 2026-12-28.** VERIFIED on the Mac using Core WLAN.
Its active Wi-Fi interface was a station and matched the confirmed gateway
interface. Across 21 OS samples over 60.2 seconds there was one gateway
and no other local peer evidence. The Wi-Fi client total remains unknown.
Membership would require evidence from the access point or its operator.
No router credentials or per-device software were used. See the research
log for the observations, counterexample and limits of that conclusion.
