# DECISIONS

Architecture decision records. Supersede rather than delete.

## ADR-001 — JSONL-per-bucket rolling journal, not SQLite

- **Status**: accepted (owner directive, 2026-09-20)
- **Problem**: the rolling journal needs whole-week deletion, a strict byte
  cap, crash recovery, inspectability and cross-agent portability.
- **Alternatives**: SQLite (real transactions and locking, but bucket
  rotation becomes `DELETE` + `VACUUM` and a hard byte cap is harder to hold).
- **Decision**: one JSONL file per seven-effective-day bucket; whole-bucket
  rotation is a `rename` then `unlink`.
- **Evidence**: `tests/memory/` — 59 passed, including the four crash points
  and the exact byte-cap boundary.
- **Cost**: no query engine; the index must be rebuilt rather than joined.

## ADR-002 — the journal is authoritative, the index is an accelerator

- **Status**: accepted
- **Decision**: `index.json` is fully reconstructible; the JSONL append is the
  commit point, and `state.json` is healed from the journal by `reconcile()`.
- **Evidence**: `test_missing_index_loses_nothing`,
  `test_crash_after_append_before_state_update_is_healed`.

## ADR-003 — retention window is 85–91 effective days, not a guaranteed 91

- **Status**: accepted
- **Decision**: a bucket ending on effective day E is eligible at
  `effective_day >= E + 85`. Weekly deletion immediately after 91 days means
  retained detail varies from 85 to 91 days. Guaranteeing at least 91 days
  with whole-week deletion would require holding up to 97.
- **Evidence**: `test_retained_window_is_85_to_91_days_not_a_guaranteed_91`.

## ADR-004 — the Java POC is reference material, not a system to repair

- **Status**: accepted (owner direction, 2026-09-20; supersedes the earlier
  "P2 = reproduce every audit finding" plan)
- **Problem**: the previous plan made repairing a known-broken student POC a
  prerequisite for building the product.
- **Decision**: Java is archaeology. Audit findings become
  `KNOWN_FAILURE → PYTHON DESIGN REQUIREMENT → REGRESSION TEST` rows in
  `PYTHON_MIGRATION_MATRIX.md`. No Java is repaired, and no JDK is installed,
  unless a specific unanswered behavioural question requires execution.
- **Evidence**: `LEGACY_CAPABILITY_MAP.md`, `LEGACY_SECURITY_MODEL.md`.
- **Cost**: legacy behaviour is established by static reading only, so some
  intent stays `LEGACY_AMBIGUOUS` and is resolved by design choice rather than
  by observation. Those choices are recorded as such.

## ADR-005 — security logic must not touch framework packet objects

- **Status**: accepted
- **Problem**: the legacy module threaded `OFPacketIn`, `IDevice` and
  `IOFSwitch` through its security logic, so nothing could be tested without a
  running controller — a major reason the POC was never validated.
- **Decision**: a normalisation boundary. Below it, only typed domain events
  (`HostObservation`, `MovementEvent`, `ProbeResult`). The OpenFlow adapter is
  thin and swappable, and framework selection is deferred.
- **Benefit**: the entire movement state machine and detection path are
  unit-testable on macOS with no OVS, which unblocks work while B-1 stands.
- **Cost**: one extra mapping layer; adapter fidelity needs its own tests.

## ADR-006 — ARP, not ICMP, is the default liveness probe

- **Status**: accepted
- **Problem**: the legacy prober used ICMP from a hardcoded `10.0.1.100`, an
  address on no topology in this repository, so a reply could never correlate.
  An ARP implementation existed but was abandoned with no recorded rationale.
- **Decision**: ARP by default — link-local, no routable controller address
  required, cannot be answered off-subnet. ICMP remains available as an option.
  Every probe carries a single-use nonce and a mandatory deadline.
- **Evidence**: `LEGACY_SECURITY_MODEL.md` §5–7.
- **Risk**: ARP-based liveness is spoofable by an on-segment attacker, so a
  probe reply is evidence, never proof. Recorded in the threat model when written.

## ADR-016 — OS-Ken is the candidate OpenFlow framework, pending a conformance spike

- **Status**: accepted as *candidate*; final selection remains NOT_RUN until
  P5-OF-02's fake adapter is matched against a real OS-Ken adapter.
- **Problem**: the security core needs a way onto the wire. The legacy
  tutorial answer was Ryu, and the roadmap explicitly forbids choosing
  because an old tutorial did.
- **Evidence** (`RESEARCH_LEDGER.md` R-001..R-005, verified 2026-09-20 from
  the PyPI JSON API, not from memory):
  - Ryu 4.34 last released **2020-05-27** and declares no `requires_python`.
  - OS-Ken 4.2.2 released **2026-08-20**, `requires_python >=3.10`,
    classifiers through 3.13, Apache-2.0.
  - Faucet is an application built on this layer, not an alternative to it.
- **Decision**: build against OS-Ken, but only behind the adapter contract.
- **What is NOT established**: protocol conformance, OpenFlow version
  coverage, throughput, and behaviour under switch reconnect are all
  `NOT_RUN`. Classifiers are self-declared. Nothing here justifies calling
  the choice validated.
- **Cost of being wrong**: bounded by ADR-005 and ADR-017 -- the framework is
  confined to the adapter, so replacing it does not touch the security core.

## ADR-017 — eventlet must not escape the adapter

- **Status**: accepted
- **Problem**: OS-Ken depends on `eventlet>=0.27.0` (R-003), a green-thread
  library that monkey-patches the standard library's I/O. That is a
  concurrency model, not an implementation detail: code written for it
  behaves differently from plain-threaded or asyncio code, and mixing the two
  produces deadlocks that only appear under load.
- **Decision**: `eventlet` may be imported **only** inside the OpenFlow
  adapter package. The security core stays synchronous and non-blocking,
  communicating with the adapter through a bounded queue. The existing
  framework-independence test already enforces the import boundary
  mechanically.
- **Consequence**: the core can be driven by a fake adapter, by a test, by a
  replay harness, or by a different framework later, with no change.
- **Risk**: eventlet's long-term direction has been debated in the OpenStack
  ecosystem. Version 0.41.2 (2026-08-14) is current, so this is a
  watch-item, not a blocker. Re-check before P11.

## ADR-020 — the new system lives entirely under `development/`

- **Status**: accepted (owner direction, 2026-09-20)
- **Problem**: `src/sdnguard/` sat beside `src/models.py`, `src/eda.py` and the
  other legacy ML modules. Deleting the legacy tree would have meant picking
  files out of a shared directory, which is exactly the situation that makes
  people keep dead code rather than risk removing it.
- **Decision**:

  ```
  development/src/sdnguard   the system being built
  development/tests          its tests
  development/infra          the lab that exercises it

  tools/, tests/tools, tests/memory, docs/, memory/   project governance
  everything else at the repository root              legacy
  ```

- **Consequence**: the legacy tree can be deleted, or moved to its own branch,
  in one operation with no risk to the product. `pyproject.toml` carries the
  only wiring (`pythonpath`, `testpaths`), so nothing else needs to know.
- **Not moved**: the context firewall, the memory system and the durable docs
  stay at the root. They are project governance that outlives the legacy code
  and would have to be moved back if they went into `development/`.
- **Evidence**: 805 tests green immediately after the move, with no source
  edits -- only `git mv` and two lines of `pyproject.toml`.

## ADR-021 — SSM Run Command as the only lab access path

- **Status**: accepted
- **Problem**: the lab needs administrative access, and the obvious answer is
  SSH. SSH means an inbound rule, a key pair to store and rotate, and a
  standing decision about which CIDR may reach port 22.
- **Decision**: the security group has **no ingress rules at all** and the
  stack contains **no key pair**. Access is `aws ssm send-command` through an
  instance role carrying only `AmazonSSMManagedInstanceCore`.
- **Consequence**: nothing is reachable from the internet, there is no key to
  leak, and every command is recorded in CloudTrail. The template asserts the
  absence of ingress and key pairs in a self-check rather than trusting review.
- **Cost**: no interactive shell without the session-manager plugin. In
  practice this pushed the lab toward scripted, reproducible steps, which is
  what the evidence requirements wanted anyway.

## ADR-022 — AWS CLI stays out of the generic safe_exec path

- **Status**: accepted
- **Problem**: `aws` is in `denied_commands` in `tools/context_policy.yaml`
  from P0. The owner has now authorised AWS work, so the obvious move is to
  allow it.
- **Decision**: keep `aws` denied in `safe_exec`. AWS access happens only
  through the reviewed scripts in `development/infra/lab/`, which are read
  before they run and whose output is deliberately unbounded so that cleanup
  verification cannot be truncated.
- **Why**: a generic allow would let any agent -- including Codex, or a future
  session -- spend money through a convenience path. Confining it to named
  scripts keeps the spend surface small and reviewable.
- **Honest limitation**: this is a guardrail on `safe_exec`, not on the agent.
  Direct shell access can still call `aws`, as it did here. The firewall
  constrains its own tools; it has never claimed to constrain everything.

## ADR-023 — assumable role with temporary credentials replaces root keys

- **Status**: accepted. Root keys remain **active** pending an owner action
  that must not be automated.
- **Problem** (KF-19): the project was operating on root account long-term
  access keys. Root keys cannot be scoped, cannot be constrained by a
  permission boundary, and cannot be contained after a leak without closing
  the account.
- **Options considered**, in the owner's stated order of preference:
  1. *IAM Identity Center* — `sso-admin list-instances` returns **0**. Enabling
     it means enabling AWS Organizations, an account-structure change with
     consequences well beyond this project. Not appropriate to do autonomously.
  2. *Assumable role with temporary STS credentials* — **chosen**.
  3/4. Not needed.
- **Decision**:

  ```
  sdnguard-operator (IAM user)   sole permission: sts:AssumeRole on one role
        |  long-term key, near-worthless alone
        v
  sdnguard-lab-role              least privilege, 1-hour sessions
  ```

  The CLI profile `sdnguard` carries `role_arn` + `source_profile`, so every
  command runs on temporary credentials. All lab scripts default to it.
- **Least privilege derived from use, not convenience**: permissions were
  enumerated from the operations P6 actually performs. CloudFormation is scoped
  to the lab stack names; `iam:PassRole` is limited to the lab instance role
  and to `ec2.amazonaws.com`; there is no user, policy or key management at
  all, so the credential cannot widen itself; every regional statement carries
  an `aws:RequestedRegion` condition pinning it to `ap-south-1`.
- **Evidence**: `development/infra/lab/verify_credentials.sh` — 19 expected
  outcomes, 0 unexpected. Ten denials including `iam:CreateUser`,
  `iam:AttachUserPolicy`, `iam:CreateAccessKey`, `iam:PutRolePolicy` against
  its own role, and every cross-region attempt.
- **Residual risk**: the operator's long-term key still exists on the
  workstation. It is a large improvement on a root key, not an elimination of
  long-term credentials. Identity Center remains the better end state.

## ADR-024 — a denial probe must be proven to reach authorization

- **Status**: accepted
- **Problem** (KF-20): the first credential test reported
  `ec2:RunInstances in us-east-1` as "NOT DENIED - PRIVILEGE TOO BROAD". It
  was neither. EC2 validates the AMI identifier *before* evaluating IAM, so
  the request failed with `InvalidAMIID.Malformed` and never reached
  authorization. The probe tested nothing.
- **Why this matters beyond one test**: the failure mode is symmetric. A probe
  that never reaches authorization can just as easily be read as a *pass*,
  which would mean asserting a least-privilege property that was never tested.
  That is the same species of error as the legacy project's tautological
  detection.
- **Decision**: every denial probe has three possible outcomes -- denied,
  allowed, or **inconclusive** (rejected before authorization) -- and
  inconclusive never counts as a pass. Region-scoped probes use `--dry-run`
  with a **positive control** in the permitted region, so the probe is
  demonstrated to reach IAM before its denial elsewhere is believed.
- **Evidence**: `ec2:CreateSecurityGroup --dry-run` returns `DryRunOperation`
  in `ap-south-1` and `UnauthorizedOperation` in `us-east-1`.

## ADR-025 — no artificial dead ends

- **Status**: accepted (owner direction, 2026-09-20). Permanent project rule,
  recorded in `AGENTS.md` and `PROJECT_CONTRACT.md`.
- **Problem**: this project is built from an incomplete research POC. The
  default failure mode for such work is to treat the absence of a library,
  an OS feature or a published solution as a terminal condition, and either
  stop or retreat to the legacy implementation.
- **Decision**: the objective is defined by required capabilities and security
  properties, never by whichever libraries happen to exist. On failure:
  understand the actual requirement, check for a safe existing solution,
  evaluate alternatives, adapt a component, or implement the missing piece
  ourselves behind a clean interface, then test and measure it.
- **Explicitly rejected fallbacks**: repairing Floodlight, reintroducing
  legacy behaviour for compatibility, substituting fake tests for physical
  evidence, and redesigning the architecture because an adapter changed.
- **Guard against the opposite error**: "implement it ourselves" is bounded.
  Cryptography, TLS, OS networking and complete protocol stacks are not
  rewritten without a narrow documented necessity. Prefer a small auditable
  custom component over a large unnecessary reinvention.
- **Consequence for P6**: if OS-Ken lacks something, the response is to patch
  or wrap it behind `adapter/`, or implement the minimum protocol subset --
  not to abandon real OpenFlow testing.

## ADR-027 — Padmavyuh v2: general cloud workload security, SDN as one pack

- **Status**: accepted (owner direction + `PADMAVYUH_ARCHITECTURE_V2.md`, 2026-09-20)
- **Previous scope**: SDN/OpenFlow security. **New scope**: a local-first
  security agent for an ordinary Linux cloud server, with SDN topology
  integrity as one optional protection pack.
- **Preserved**: the entire Python domain model, state machines, probe engine,
  policy engine, evidence store, lab harness, separated ground truth, and the
  P6 physical chain evidence. Nothing is deleted or renamed by this decision.
- **Superseded**: the assumption that SDN is the whole product. `PortIdentity`
  is not a host identity, and the port-down precondition has no host analogue;
  V2 §3 forbids inheriting either into general host protection.
- **Migration impact**: additive. A shared `padmavyuh` package appears only
  when a second consumer exists; extraction before that is speculation.
  Completed P-task IDs and their evidence are retained and are **not**
  retroactively relabelled as covering host or AI capability.
- **Authority**: V2 ranks above `PROJECT_CONTRACT.md` and unsuperseded ADRs;
  an owner instruction still ranks above V2.

## ADR-028 — process separation, not import separation, for eventlet

- **SUPERSEDES**: ADR-017 (eventlet confined to the adapter package)
- **REASON**: ADR-017 enforced the boundary with an AST import guard. V2 §3 is
  correct that *import restrictions alone do not establish a process-wide
  concurrency boundary*. `eventlet.monkey_patch()` rewrites the standard
  library for the entire process, so the guard proves nothing about runtime
  behaviour if the host agent and the SDN adapter ever share a process. The
  guard was necessary and is retained; it was never sufficient.
- **MIGRATION IMPACT**: the SDN adapter runs as its own supervised process and
  communicates with the core over a typed boundary. The host agent must never
  import or inherit eventlet. The existing AST guard stays as a cheap early
  signal, now explicitly labelled as necessary-but-not-sufficient. No code
  moves on this branch; the constraint binds V2-CORE-01 onward.

## ADR-029 — forced termination must be recorded, not silently succeed

- **SUPERSEDES**: the KF-22 remedy as implemented
- **REASON**: KF-22 was fixed with `os._exit(0)`, which bypasses cleanup
  handlers and stdio flushing. V2 §3 is right that this makes a killed run
  indistinguishable from a completed one -- the same failure family as KF-22
  itself, where an empty run could be read as "nothing detected".
- **MIGRATION IMPACT**: every experiment writes a **completion manifest**
  recording whether it ended normally, by deadline, by signal or by force;
  the event writer performs a durable drain before exit; and port/process
  cleanup is verified independently rather than assumed. An experiment without
  a manifest is `EVIDENCE_INCOMPLETE`, never a negative result.
- **Status**: accepted; implementation is the first item of the next branch.

## ADR-030 — severity and confidence are separate axes

- **EXTENDS**: ADR-014 (severity is a label in one policy object)
- **REASON**: V2 §9. A low-confidence event may be catastrophic; a
  high-confidence one may be trivial. Collapsing them into one number hides
  exactly the distinction an operator needs, and invites the unearned
  precision this project already rejected once (the legacy hardcoded 0.93).
- **MIGRATION IMPACT**: the shared finding model carries severity, a
  confidence *basis* (which evidence, from which sensors), and explicit
  contradictory and missing evidence. Findings must also carry evidence
  lineage so that three detectors consuming one event are not counted as three
  independent confirmations (V2 §10).

## ADR-031 — the merge gate is executable, not documented

- **Status**: accepted
- **Problem** (KF-23): a branch merged with a required framework guard red.
  The rule existed in `AGENTS.md`; a documented rule did not stop it.
- **Decision**: `tools/merge_gate.py` is the canonical merge path. Only `PASS`
  (and `NOT_APPLICABLE` for checks whose spec permits it) is merge-eligible.
  `FAIL`, `NOT_RUN`, `INCONCLUSIVE` and `STALE` all refuse. **There is no
  override flag.**
- **Decisions come from exit status plus a JUnit artifact, never from text.**
  Parsing "816 passed" is precisely how an optimistic summary became a merge.
  A test module that prints `999 passed` and then fails is recorded as `FAIL`.
- **A skipped required check is not a pass.** pytest exits 0 when every test
  skips and 5 when nothing is collected; both become `INCONCLUSIVE`.
- **Evidence is bound to a commit.** A gate produced against an earlier HEAD
  is `STALE`.
- **Eligibility is re-derived at validation time** from the per-check
  statuses. A defect found by the gate's own tests: `validate()` originally
  trusted the stored `merge_eligible` boolean, so a buggy producer or a
  hand-edited artifact could assert its own eligibility. Producer and
  validator now share one evaluator.
- **The artifact is runtime state, never committable**, so a gate result
  cannot be carried between branches or edited into a commit.
- **Evidence**: 26 tests, the central one driving a real `--no-ff` merge in a
  throwaway repository — reproducing the exact KF-23 shape (everything green
  except `framework_guards`) and proving `main` is untouched.

## ADR-032 — `repo_query explicit-file` closes the untracked-document gap

- **Status**: accepted
- **Problem**: `tree` and `grep` index tracked files only, a deliberate P0
  choice so untracked scratch cannot become context by accident. The cost
  surfaced when `PADMAVYUH_ARCHITECTURE_V2.md` was added but unstaged and the
  gateway could not see it.
- **Decision**: one bounded operation that reads exactly one caller-named
  path, tracked or not. It never enumerates, globs or recurses — a glob is
  treated as a literal filename. Root containment, symlink-escape, blocked and
  opaque patterns, line limits and redaction all still apply.
- **Why this is not a new exfiltration path**: the caller must already know
  the exact path, and every existing control is unchanged. Broad indexing
  stays tracked-only, asserted by a test.

## ADR-034 — the product and shared package are named Annulon

- **Status**: accepted (owner direction, 2026-09-20)
- **Problem**: the working name was taken directly from the architecture
  document's metaphor. The owner asked for a distinct name not already in use.
- **Decision**: **Annulon**, from *annulus*, a ring. The product is concentric
  rings of independent verification, which carries the original concept
  without borrowing the word. The Python package is `annulon`.
- **Availability checked, not assumed** (2026-09-20): free on PyPI, free on
  npm, and zero matching repositories on GitHub. Two alternatives were
  rejected on collision -- `sentrion` has six GitHub projects including an
  unrelated "SentrionAI", and `limenar` has adjacent names in use.
- **Scope of the rename**: the package, its imports and the prose I authored.
  The owner's `PADMAVYUH_ARCHITECTURE_V2.md` keeps its filename, and earlier
  ADRs keep their original wording -- history is preserved, not rewritten.
- **Metaphor discipline unchanged**: layered defence remains a design
  metaphor. More rings do not automatically mean more security, and no single
  ring is advertised as perfect.

## ADR-035 — severity, confidence and model score are three different things

- **Status**: accepted. Implements ADR-030.
- **Decision**: an assessment carries *severity* (impact if true), *confidence*
  (evidential strength, ordinal), and a *confidence basis* (why). A statistical
  result carries `model_score_uncalibrated` plus a mandatory `model_id`, and
  nothing in the codebase converts it into a probability.
- **Why ordinal, not numeric**: `0.92` is meaningless without a defined
  meaning, a documented calibration procedure, an identified dataset and an
  evaluation. None of those exist, so a number here would be the legacy
  detector's hardcoded `0.93` with extra steps.
- **Enforced by test**: no `risk_score` field exists; no arithmetic relates
  severity to confidence; a confidence without a basis is refused; a model
  score without a model identity is refused.

## ADR-036 — missing evidence is a separate type from evidence

- **Status**: accepted
- **Problem**: absence has several causes -- the thing did not happen, the
  sensor was down, the queue overflowed, the capability is unsupported. If
  absence is modelled as evidence with a stance it will eventually be
  counted, and "we did not see it" becomes "it did not happen".
- **Decision**: `MissingEvidence` is its own type with no stance, and every
  `MissingReason` describes a *collection* gap. Collection faults are
  distinguished from configuration choices, and a fault degrades the
  assessment's collection health.
- **Concrete consequence**: an unanswered liveness probe is recorded as
  missing evidence, never as evidence the host departed. That is the legacy
  reasoning error, now impossible to express.

## ADR-037 — corroboration is checked by lineage, not by detector count

- **Status**: accepted
- **Problem**: three detectors reading one event are not three confirmations.
  Nothing prevents a product from claiming otherwise.
- **Decision**: evidence carries `origin_group` and `parent_evidence_ids`;
  `EvidenceGraph.root_event_ids` resolves what a piece of evidence ultimately
  rests on, and a summary flags `shared_root_events`. The deterministic
  explanation says so in words.
- **Honest limit**: `origin_group` means *distinct collection origin*. It is
  **not** a claim of statistical independence, and the docstring says so
  because the field name invites the stronger reading.
- **Deliberately absent**: weighted sums, Bayesian fusion, Dempster-Shafer.
  A sophisticated formula over poorly defined evidence is worse than an
  explicit rule. Fusion is evaluated against real experiments in V2-CORR-01.

## ADR-038 — netlink proc connector is the baseline host sensor

- **Status**: accepted, on measurement rather than popularity.
- **Method**: ground truth written only by the launcher, each candidate
  observing independently, compared afterwards. Ubuntu 24.04.4,
  kernel 7.0.0-1012-aws, t3a.large.

| Workload | proc connector | /proc poll 100 ms | /proc poll 10 ms |
|---|---|---|---|
| 500 x `/bin/true` | **500/500** | **0/500** | **0/500** |
| 100 x `sleep 250ms` | 100/100 | 100/100 | 100/100 |

- **Decision**: the netlink process connector (`CN_IDX_PROC`) is the baseline
  discovery sensor. It needs no compiler, no BPF toolchain, no third-party
  package and no BTF -- a raw socket and `struct` -- and it observed every
  process in both workloads.
- **`/proc` is demoted from discovery to enrichment.** It may be read for a
  PID the connector has already reported, to obtain argv and credentials. It
  is never the mechanism by which a process is discovered. The race where the
  process exits before `/proc` is read becomes a `PARTIAL_FIELDS` quality
  flag on an event we already have, rather than an event we never had.
- **eBPF is the upgrade path, not the baseline.** Measured directly with
  `bpftrace` on `sys_enter_execve`: 507 events captured including all 500
  target binaries, *with filenames*. It offers push semantics and argv
  together, which the connector cannot. It is deferred because it adds a
  toolchain and a kernel-version surface for a capability the baseline can
  approximate, and it sits behind the same `HostSensor` interface so adopting
  it later changes one package.
- **Rejected**: `/proc` polling as a discovery mechanism, at any interval.
  10 ms was no better than 100 ms, and the failure is structural rather than
  a tuning problem.
- **Not evaluated**: auditd (absent on the image, and its rule configuration
  is a deployment surface in its own right). Recorded as an option, not a
  dismissal.

## ADR-039 — a sensor must declare what it cannot see

- **Status**: accepted. Comes directly from the V2-HOST-01 measurement and is
  the more important half of it.
- **Observation**: both polling sensors missed 500 of 500 short-lived
  processes and reported `lossy: false`. They were not wrong -- a drop
  counter reports only the loss a sensor *noticed*, and polling never
  notices. A sensor that misses everything while reporting healthy is more
  dangerous than one that fails loudly, because downstream "no findings"
  reads as "nothing happened".
- **Decision**: `SensorHealth` carries `attests_completeness` and a
  `blind_spot` description, and exposes `trustworthy_absence`. A detector
  asks that question before treating silence as meaningful. Polling declares
  it cannot attest; the connector attests only until the kernel signals a
  drop, after which it stops.
- **Consequence for the evidence model**: this is what feeds
  `MissingReason.SENSOR_UNAVAILABLE` and the degraded collection health that
  forces an assessment to `INCONCLUSIVE` (ADR-036). The two halves now meet.

## ADR-040 — nothing stays verified: periodic whole-system re-verification

- **Status**: accepted (owner direction: "always check once in a while all")
- **Problem**: every invariant in this project was verified once, at the
  moment it was built. A guard can be narrowed, a policy edited, a package
  added outside a boundary, an AWS resource left running, an allowance left
  in place after it stopped being needed. None of these announce themselves,
  and the tests that would catch them are not the tests anyone is running
  while working on something else.
- **Decision**: `tools/verify_all.py` re-checks every standing invariant in
  one pass -- working tree, branch hygiene, memory integrity, the context
  firewall, framework boundaries, committed secrets, the full suite, and
  optionally live AWS state. Run it between tasks, not only when something
  feels wrong.
- **Two design rules, both learned immediately**: a check that always warns
  is a check everyone ignores, so the secret scan **fails** on anything
  outside an explicit list of known fixtures with stated reasons; and the
  list itself is checked for entries that no longer apply, so allowances
  cannot quietly accumulate.
- **Evidence it was worth building**: the first run found KF-32 in a shipped
  module, and raising the bar from WARN to FAIL immediately surfaced two more
  files nobody had accounted for.

## ADR-041 — the agent proves its sensor is alive rather than assuming it

- **Status**: accepted
- **Problem**: `running=True` because a socket is open asserts almost
  nothing. The descriptor survives the kernel ceasing delivery, a filter
  installed underneath, a dropped subscription, or a dead collector thread.
  In each case the agent reports healthy and sees nothing, and downstream
  "no findings" reads as "nothing happened". No counter can catch it,
  because there is nothing to count.
- **Decision**: the agent periodically execs a nonce-named marker of its own
  and confirms it observed it. A failed probe sets the sensor to FAILED and
  removes the claim that its silence is meaningful, which propagates into
  collection health and from there into assessments (ADR-036, ADR-039).
- **Details that matter**: the nonce means a stale event from an earlier
  probe cannot satisfy the current one; events drained while hunting for the
  marker are put back, so self-checking never destroys evidence; an
  un-probed monitor reports *not* healthy, because reporting healthy on no
  evidence is the habit being broken; and a host that genuinely cannot exec
  disables the check explicitly rather than silently failing it forever.

## ADR-042 — a component may request an action; it may not authorize one

- **Status**: accepted
- **Decision**: `ActionRequest` has **no field** in which a caller can assert
  that its request is permitted. The only type carrying an authorization
  outcome is `AuthorizationDecision`, produced by the broker from a request
  plus broker-owned policy, with no deserialiser that can yield an ALLOW.
- **Why absent rather than ignored**: a boolean on the request would
  eventually be trusted by something. Making the field non-existent is
  cheaper to defend than making every consumer remember to disregard it.
- **No execution primitive in the contract**: there is no `RunShell`,
  `ExecuteCommand` or equivalent, and no free-text command anywhere. A broker
  that accepts a command string is an RPC wrapper around root with extra steps.
- **An unknown field in a serialised request is refused, not ignored.** A
  caller that believes it sent something meaningful must not be silently
  misunderstood by a privileged component.
- **PID is not an available target kind.** A PID authorized now may be a
  different process by the time the action is applied. Only identities whose
  validity can be re-checked at apply time are permitted, and unimplemented
  kinds are not declared at all -- declaring one invites a policy that appears
  to cover something it cannot.

## ADR-043 — broker policy is independent of core honesty

- **Status**: accepted
- **Decision**: fifteen explicit checks, all of which run before the result is
  combined, starting from deny. It is easier to argue that fifteen stated
  checks are correct than that one flexible rule engine is safe.
- **All failures are reported, not the first.** Short-circuiting would make
  the audit record depend on check order, and an operator reading a denial
  wants every reason.
- **Permitted UIDs are an allowlist**, so a new service on the host is not
  containable until someone decides it should be.
- **An oversized TTL is denied, never silently shortened.** Quietly granting
  less than was asked for leaves the caller's record and the broker's
  disagreeing about what is in force.
- **Protected scopes are not requestable.** There is no exemption field.
  Protected destinations include the instance metadata endpoint and loopback,
  because cutting the management path leaves a host unrecoverable except by
  rebuild.
- **An unusable policy is fatal to permissiveness**: an unreadable or
  self-contradictory policy yields a broker that denies, never one that
  allows by default. A UID that is both permitted and protected is refused
  at load, because resolving that contradiction silently either way is a guess.

## ADR-044 — the privileged-action invariant is enforced by test

- **Status**: accepted. Project-level invariant.
- **Statement**: no component other than the authorized response broker may
  perform Annulon privileged response actions.
- **Enforcement**: `test_privileged_action_invariant.py` parses every
  production module and fails if one imports `subprocess`, `ctypes`, `pty` or
  `multiprocessing`, calls a process or privilege primitive, references a
  privileged tool by name, uses `shell=True`, or imports `pickle`. Exemptions
  are an explicit list of three modules, each with a stated reason.
- **Why mechanical**: a rule written only in a document erodes. KF-23 already
  demonstrated that for merge gates.

## ADR-045 — the legacy Java and research tree leaves `main`

- **Status**: accepted (owner direction, 2026-09-20)
- **Decision**: everything inherited from the Floodlight/TopoGuard research
  prototype is removed from `main` and preserved on the long-lived branch
  `legacy/java-topoguard-research`.
- **Removed**: `floodlight_with_topoguard/` (the vendored Java controller),
  `apache-ant-1.10.15/` (a build tool committed into the repository, 45 MB),
  `mininet_archive/`, `zeek/`, `labels/`, `plots/`, the `clab-*` directories
  and topology files, the legacy shell orchestration, the old ML modules
  (`src/*.py`, `main.py`), both notebooks, `dataset_sdn.csv`, the dissertation
  PDF, the legacy CI workflow and the trivial `assert 1 + 1 == 2` test.
- **Kept deliberately**: `docs/LEGACY_CAPABILITY_MAP.md` and
  `docs/LEGACY_SECURITY_MODEL.md`. The *recovered knowledge* is the valuable
  part of that work -- what the research intended, and which behaviours were
  rejected on evidence. Deleting those would discard the reasoning while
  keeping only the conclusions.
- **Branch retention exception**: `legacy/java-topoguard-research` is a
  long-lived archive and is exempt from the delete-on-merge rule. It is never
  merged, so the rule does not reach it.
- **Verification**: 1369 tests pass unchanged after removal, which is itself
  evidence that nothing in the product depended on the legacy tree.
- **Honest note**: git history retains the deleted files; the working tree no
  longer carries them. Removing them from history would require a rewrite,
  which is not warranted and was not requested.

## ADR-046 — the broker decides; only a backend acts

**Status**: accepted, implemented in V2-SAFE-02.

**Problem.** V2-SAFE-01 pre-declared `annulon/response/broker.py` exempt from
the privileged-action invariant, on the reasoning that the broker is the
single privileged path and therefore the module allowed to hold an execution
primitive.

**What changed.** Implementing the broker showed the exemption was not
needed. The broker imports no execution module, calls no execution primitive
and names no privileged tool. All of that lives behind the `Enforcer`
interface in a backend module.

**Decision.** The broker is held to the same invariant as every other module,
and a dedicated test asserts it is absent from `PRIVILEGED_EXEMPT` as well as
free of primitives. Only the enforcement backend is exempt.

**Why it matters.** The broker is the component that parses input from the
process most likely to be compromised. It is therefore the component that
should contain the least worth reaching. Separating "decide" from "act" also
means the authorization argument and the privileged mechanism can be reviewed
independently, which is not true when one module does both.

**Cost.** The backend boundary must carry typed values rather than rendered
commands, which is slightly more code than calling a tool directly. That cost
is the point.

## ADR-047 — caller identity comes from the kernel, and the broker refuses to run without it

**Status**: accepted, implemented in V2-SAFE-02.

**Problem.** The broker must know which process is asking. A request body
that names its sender is a claim, not evidence, and filesystem permissions on
a socket narrow who *can* connect without establishing who *did*.

**Decision.** A Unix domain socket with kernel-supplied peer credentials:
`SO_PEERCRED` on Linux, `LOCAL_PEERCRED`/`LOCAL_PEERPID` on Darwin. The uid is
mapped to a policy identity through broker-owned configuration. A uid that is
not in that map becomes `UNKNOWN_CALLER`, which no policy grants. Root is not
special-cased: a privileged local process is not automatically the core.

On a platform with no peer-credential mechanism the broker **refuses to
start**. Degrading to trusting the payload would be security theatre, and
TCP on loopback was rejected outright — it is reachable by every local
process and carries no identity.

**Consequence.** macOS is a genuine development platform for this component
rather than a degraded one: the same authentication property holds, verified
by tests that run against a real socket.

## ADR-048 — intent is journalled before the OS is touched

**Status**: accepted, implemented in V2-SAFE-02.

**Problem.** An unscheduled restart between authorizing an action and
applying it, or between applying it and recording it, leaves the host holding
state nobody knows about. A "temporary" restriction then becomes permanent.

**Decision.** The broker writes an `APPLYING` record, fsynced, *before*
calling the backend, and the outcome afterwards. Reconciliation at startup
works in both directions: state owned but not journalled is an orphan and is
removed; a record whose state is absent is closed so it stops counting
against the active-action ceiling. An `UNCERTAIN` backend outcome keeps the
action in a state that still counts as holding OS state, because forgetting a
rule that might exist is the unsafe direction.

**Cost.** Two synchronous writes per action, measured at 0.138 ms per
denial-path request including fsync. Acceptable for an operation that is rare
by design and rate-limited.

## ADR-049 — adversarial verification doctrine

**Status**: accepted, permanent, applies retroactively to every campaign.

**Problem.** The suite had grown to 1,513 tests, and that number was starting
to function as an argument. It is not one. A suite that confirms expected
examples says nothing about whether a security property survives hostile
input, partial failure, restart or an incorrect assumption — and Annulon's
own history is mostly defects that passing tests did not catch: KF-22 (a
hung controller produced an empty run that looked clean), KF-23 (a branch
merged with a red guard), KF-36 (four ALLOW-producing defects in code that
had full unit coverage).

**Decision.** QA is adversarial verification. The full doctrine is recorded
in `docs/PROJECT_CONTRACT.md` and the verification matrix in
`docs/TEST_EVALUATION_MASTER_PLAN.md`. Security invariants are machine-readable
in `docs/invariants.json` and each maps to tests and evidence.

**Consequences.**

- Campaign reports state assurance classes, defects found, surviving
  mutations, flaky tests, inconclusive results, claims *not* supported and
  known blind spots — not a test total.
- Mutation testing covers security-critical predicates; any mutation that
  materially weakens ALLOW/DENY semantics must be killed, and survivors are
  recorded as defects or gaps rather than averaged into a percentage.
- Established frameworks (NIST SSDF, OWASP ASVS, NIST SP 800-115, MITRE
  ATT&CK, MITRE ATLAS) are used as requirement sources and threat taxonomies.
  Mapping a control is never claimed as certification, and a framework
  version is never asserted without checking an authoritative source.
- Defect-seeded testing: every KF is generalised to its bug *family*, and the
  family is tested.
- Defect density is information. Four defects at one boundary means that
  boundary had a weak model, so scrutiny there increases rather than closing.

**Cost.** Campaigns take longer and report more uncomfortable results. That
is the intended effect.

## ADR-050 — enforcement coverage is named, never implied

**Status**: accepted, implemented in V2-SAFE-03.

**Problem.** A `meta skuid` + `ip daddr` rule restricts one address family.
Measured in the lab: with such a rule in force, the contained uid still
reached an IPv6 destination. Describing that as "egress restriction" is
false, and the falseness is invisible in the code.

**Decision.** Every enforcement result carries a `Coverage` value —
`ipv4_only`, `ipv6_only` or `all_families` — with `is_complete_egress` true
only for the last. A partial restriction cannot be described as complete
egress containment without contradicting the record the backend produced.

**Also recorded**: the measured semantics of the mechanism, published by
`inspect_state()` rather than only in prose — new connections blocked,
established connections blocked, forked children and execed binaries blocked,
uid escape not possible without privilege, IPv6 not restricted under a v4
rule, and an unrelated process sharing the target uid also contained.

**Limitation accepted for now.** `meta skuid` scopes by uid, not by workload.
For a dedicated service account that is precise; for a shared account it
means collateral containment. Per doctrine §36 this is now demonstrated
physically rather than documented, and cgroup- or unit-based targeting is the
open question for production.

## ADR-051 — mutation testing gates security-critical predicates

**Status**: accepted, implemented in V2-SAFE-04.

**Problem.** The suite was green while every authorization boundary could be
moved by one character without a single test failing (KF-42). Line coverage
did not show it: the lines executed either way. Only asking "if this check
were weakened, would anything notice?" exposed it.

**Decision.** `tools/mutate.py` applies one AST mutation at a time —
comparison flips, `and`/`or` swaps, `not` removal, guard-body deletion — and
runs a nominated test selection against the mutated source. Survivors are
reported individually and recorded as defects or testing gaps.

Scope is narrow on purpose. Run repository-wide this produces thousands of
irrelevant survivors in logging and formatting, and the number stops meaning
anything. It is pointed at authorization predicates, policy, the contract,
the backend and the verifier, where one inverted comparison is a privilege
change.

**Not a percentage.** "94% killed" is not a security statement. "The
protected-target check can be deleted without any test failing" is. Each
survivor is named, and an equivalent mutation is justified in writing rather
than counted as a pass.

**Operational note.** The tool rewrites source in place so pytest imports the
mutated module, which makes concurrent use hazardous — it corrupted a
concurrent test run before a lock was added (KF-41). It now holds an
exclusive lock and restores the original source on SIGINT/SIGTERM.

## ADR-052 — containment does not survive a reboot

**Status**: accepted, documented in V2-SAFE-05.

**Problem.** nftables rules live in kernel memory. Annulon installs no
persistence unit, so a reboot clears every restriction it created. That had
never been decided — it was simply what happened.

**Decision.** Keep it, and say so. A temporary restriction that outlived the
process which understood why it existed would be a restriction nobody can
explain and nobody will remove, and the deadline that made it temporary would
be gone with the journal's owner.

**Consequence, stated rather than hidden.** A genuinely dangerous workload is
unrestricted between boot and the core re-detecting it. That window is real,
and closing it is a detection problem, not a persistence one: the correct fix
is for the core to re-evaluate on startup, never for a rule to survive the
component that justified it.

**What the broker actually observes.** It cannot detect a reboot. It sees a
journal claiming active actions and a kernel holding none — the same shape as
a stale record, resolved the same way. The important part is that those
records are *closed*, because otherwise the active-action ceiling fills with
entries for rules that no longer exist and the broker refuses all new
containment. Tested.

**Revisit when** the agent is expected to hold containment across a
deliberate reboot during an incident. That needs a persistence mechanism with
its own expiry evaluated at boot, which is a larger design than a systemd
unit that replays rules.

## ADR-053 — network telemetry rides a private tracefs instance, with eBPF named as the stronger tier

**Status**: accepted, V2-HOST-04. Evidence:
`docs/evidence/v2-host-04a-sensor-evaluation.json`.

**Problem.** Annulon needs to observe outbound connections and attribute them
to the correct process instance. Four mechanisms were measured on one kernel
against one independent ground truth — a controlled server that counts what
it actually accepted.

**Rejected: `/proc/net/tcp` polling.** Not because it is crude, but on
evidence. At a 10 ms interval it recorded **1 ESTABLISHED sighting against
44,389 TIME_WAIT sightings** for 500 connections. Its apparent 93.8 % capture
rate counts the residue of connections that had already closed. It also
carries an inode, not a process, so attribution needs a second race-prone
scan of `/proc/*/fd`. It is retained only as a named *inventory* capability,
never as event telemetry.

**Selected: a private tracefs instance.** Creating
`/sys/kernel/tracing/instances/annulon` yields a ring buffer no other tool
shares, and three tracepoints are enabled inside it. It needs no eBPF, no
compiler, no libbpf and no BCC — which makes the packaging story a directory
and two writes. Crucially, `per_cpu/cpuN/stats` reports `overrun` and
`dropped events`, so **loss is measured rather than assumed**. That matters
more than raw capture rate: a sensor that loses events and says so is usable;
one that loses events silently is the failure mode this project keeps finding.

**Three probes, because none of them can tell the whole truth.**

| probe | gives | cannot give |
|---|---|---|
| `sys_enter_connect` | process context, application-requested destination | outcome |
| `sys_exit_connect` | the errno | whether the connection established |
| `sock/inet_sock_set_state` | actual `SYN_SENT` → `ESTABLISHED` | reliable process context |

The middle row is the one that would have caused a wrong product.
**Every one of 500 successful connections returned `-115` (`EINPROGRESS`)**,
because Python's `settimeout()` puts the socket in non-blocking mode. A
sensor equating `sys_exit_connect == 0` with success would have reported all
500 as failures. `ESTABLISHED` transitions matched the server's accept count
exactly, 500 to 500.

**eBPF is the stronger tier, and is named separately.** It alone can read
`task_struct->start_boottime` in-kernel — measured at 53304640255814 ns
against a ground truth of 5330464 ticks at 100 Hz, a match to 0.26 ms. That
captures process-instance identity *at the moment of the event*, which solves
PID reuse and the process-exit race at source rather than by correlation. It
costs a build-time compiler and BTF, or ~100 MB of LLVM at runtime. It is
recorded as `NETWORK_TELEMETRY_EBPF` and is not implemented yet.

**Capabilities are named separately (doctrine §41), never merged:**

    NETWORK_TELEMETRY_TRACEFS   selected; attribution by correlation
    NETWORK_TELEMETRY_EBPF      stronger; in-kernel instance identity; NOT_RUN
    NETWORK_SNAPSHOT_FALLBACK   inventory only; explicitly not event telemetry

**Two findings that constrain the design.**

- **PID namespace.** The sensor sees PIDs in its own namespace. The workload
  was PID 20 inside its container and PID 84658 to the sensor. Attribution
  that ignores this is confidently wrong, which is worse than absent.
- **softirq context.** The `ESTABLISHED` transition carries the `..s1.` flag.
  Its `comm` matched only because this was loopback; on a real network the
  completing ACK is processed while an unrelated task is current. Process
  context from that probe is therefore not trusted.

## ADR-054 — network liveness is proved after the queue, and a probe alone is not health

**Status**: accepted, V2-HOST-04D. Extends ADR-041 to the network sensor;
does not supersede it. Evidence:
`docs/evidence/v2-host-04d-network-liveness.json`.

**Problem.** ADR-041 established that an open descriptor and a live thread
assert almost nothing for the process sensor. The tracefs network sensor has
further ways to go quiet that no counter reports: a tracepoint disabled
underneath it, its private instance removed, or a reader that stopped
consuming while the ring buffer wraps. Measured in this branch: with
`sock/inet_sock_set_state` disabled, the reader thread stayed alive, the
descriptor stayed open, 30 real connections were made and accepted, and
Annulon observed **none of them**. A liveness check based on thread state
would have called that healthy.

**Decision, in three parts.**

*The probe exercises the selected path.* A fresh loopback listener is bound,
the sensor process connects to it once, and the check is satisfied only by
the primary semantic 04C selected — the `TCP_CLOSE -> TCP_SYN_SENT`
transition. Not `trace_marker`, not a different tracepoint, not the presence
of `per_cpu/stats`.

*The receipt is taken after the bounded queue and the normaliser.* Satisfying
the probe at the parser would report healthy while the queue was saturated
and every real observation was being dropped — the state an operator most
needs to hear about. The monitor never drains: observations are offered to it
by the ordinary consumer through `consider()`, which reads and returns, so
self-checking still cannot destroy evidence (ADR-041).

*A successful probe is necessary, not sufficient.* If the kernel ring buffer
or the userspace queue lost anything across the probe interval, the path
demonstrably works **and** something was missed. That epoch is `DEGRADED` and
its silence is not trustworthy.

**Identity.** The fresh ephemeral port is the nonce, and a match additionally
requires our own process identity, a loopback destination, the expected
operation, transport and direction, the address family, the network namespace
where known, and arrival inside the current window. Dropping any one clause
lets something else satisfy the probe; the one that matters most is the pid,
because a health check any local process can satisfy is one an attacker can
satisfy.

**Clock tolerance, stated plainly.** `observed_at` is reconstructed from
`/proc/stat` btime, which has one-second resolution, so the window is widened
by three seconds. That is tolerance for *our own arithmetic*, not a grace
period for stale events: the fresh port and the pid still have to match, so
widening it cannot admit an event from a different probe.

**Internal traffic is recognised from in-process state, never from the
event.** `is_internal` consults the set of ports this monitor actually bound.
Deciding it from a field on the observation would let any workload claim
exemption by choosing a port, and there is deliberately no blanket "ignore
loopback" rule.

**Health integrates with the existing model rather than paralleling it.**
`network_collection_health` returns `SensorHealth`, so detectors keep asking
the one question they already ask — `trustworthy_absence` — and there is no
second notion of health to keep in step (ADR-039). A failed probe removes the
right to treat silence as meaningful; it never becomes evidence that
something bad happened, because a blind sensor tells you nothing in either
direction.

**Recovery is prospective.** A later clean probe says the path works now. The
failed interval stays on the record, and `ever_succeeded` and the history are
both retained so a gap cannot be rewritten as if it had not happened.

**Not decided here.** `NETWORK_TELEMETRY_EBPF` remains a separate NOT_RUN
capability, and no latency figure in this branch is a product target — the
deadline is a small deterministic value for tests, not an owner-approved SLO.

**Mutation coverage of the 04D predicates.** The first pass over
`liveness.py` left 22 survivors, every one in a predicate this ADR relies on:
the unarmed-probe guard (`or` weakened to `and`), the deadline fallback, the
`remote is None` check, the `consider` type guard, the history bound, the
four branches of the failure explanation, and the `cancel is not None`
conjunction — whose mutation would have dereferenced `None` on the default
path where no cancel event is passed. Each now has a test that fails without
it. One duplicate was removed rather than tested twice: the socket-family
ternary appeared in both `open()` and `fire()`, could not be tested in
isolation, and behaved differently on Linux and macOS when mutated, so the
defect was invisible on whichever platform happened to be forgiving. It is
now a single `socket_family` property.

## ADR-055 — two named reference profiles, and results do not transfer between them

**Status**: accepted, V2-HOST-04G.

**Problem.** Every physical result so far came from one kernel, one
architecture and one container. Treating that as evidence about "Linux" was
never justified, and the project had already been caught out three times by
platform difference: `CONFIG_CONNECTOR` absent on linuxkit, the PID namespace
mismatch between a container and the tracefs it reads, and `AF_INET6` to a v4
loopback behaving differently on Darwin and Linux.

**Decision.** Two named profiles, recorded in `docs/ACCEPTANCE_CRITERIA.md`:

    REF-DEV    Docker Desktop Linux VM, linuxkit, aarch64, container
               -> development and integration evidence
    REF-HOST   Ubuntu LTS x86_64 on EC2, pinned AMI, SSM only, no inbound
               -> the reference profile

A capability is `SUPPORTED` only on a profile where it was physically
demonstrated. A `REF-DEV` result never promotes a capability on `REF-HOST`.

**The profile is measured, not declared.** An artifact that names its own
platform in a source literal produced a reference run labelled as a
development run (KF-52). It is now derived from the kernel release and
hypervisor presence at run time.

**Credential posture for the reference run.** AWS refuses to let a root
account assume a role, so scoped credentials required minting a key for the
near-powerless `sdnguard-operator` entry user, assuming
`sdnguard-lab-role`, and deleting the key afterwards. The lab itself ran
entirely on 1-hour STS credentials that verified as 19 expected / 0
unexpected, including ten denials — among them `iam:CreateAccessKey`, so the
scoped role cannot perform the bootstrap that created it. Root remains an
open finding (KF-19) and was used for nothing but that one IAM call.

## ADR-056 — one evidence boundary for every pack, and capability claims that must be earned

**Status**: accepted, V2-INT-01.

**Problem.** The SDN pack produced its own `SecurityFinding` and the host
pack produced Annulon `Finding`s. Two shapes meant two assessment paths, two
places to get severity-versus-confidence wrong, and no way for a correlator
to hold both. Meanwhile the trust boundaries between packs held only because
nobody had written the import that would break them.

**Decision, three parts.**

*One finding shape.* `sdnguard/v2/findings.py` maps a detector's
`SecurityFinding` onto the shared model. SDN identity survives as an
`EntityRef` of kind `SDN_ATTACHMENT` whose namespace carries the network
scope, so a host-side consumer can correlate on an attachment without
knowing what a datapath id is. Severity maps across; **confidence does not**
— a `HIGH` fabricated link whose verdict is `INCONCLUSIVE` stays weak.

*Boundaries held by test.* `test_pack_trust_boundaries.py` asserts that
observing packs cannot import the response machinery beyond the typed
contract and the asking client, that the proposal layer cannot construct a
decision, that the broker holds no execution primitive, and that exactly two
named modules may spawn a process — the enforcement backend and the process
sensor's own nonce marker. Each allowance is listed with its reason.

*Claims that must be earned.* `docs/capabilities.json` states every
capability's status, the profiles it was demonstrated on, its evidence and
its limitations. `tools/verify_all.py` refuses a `SUPPORTED` claim with no
evidence, with no profile, with an unknown profile, or whose evidence file
does not exist — and refuses a `NOT_RUN` entry that claims a profile. The
failure this guards against is the quiet one: a capability promoted by a
hopeful edit, which looks identical in prose to one that was measured.

**What this deliberately does not do.** No SDN finding offers
`TEMPORARY_CONTAINMENT`. Fabric enforcement is `NOT_RUN`, and advertising a
response nothing can carry out would invite a policy layer to propose it.
Fleet, cloud and AI capabilities are recorded as `NOT_IMPLEMENTED` rather
than sketched: the identity model reserves `AI_TASK`, `AI_MODEL` and
`AI_TOOL` entity kinds, and when that work happens none of it may bypass the
deterministic broker.

## ADR-057 — process identity is captured at start, not read after the event

**Status**: accepted, V2-REL-01. Supersedes nothing; narrows the case for
`NETWORK_TELEMETRY_EBPF` without closing it.

**Problem.** Resolving a network event's pid through `/proc` is late by
construction. Measured on the reference host: 34 resolved, 30 process-gone.
Measured in isolation against 40 deliberately short-lived processes: **0 of
40** attributable.

**Decision.** A bounded `ProcessTable` is fed by the process connector, which
reports a start *while the process is running* — the only moment its uid and
start time can be read. Network events resolve against the table. The same 40
processes: **40 of 40** attributable.

**Why this and not eBPF.** eBPF captures `start_boottime` inside the kernel
at the instant of the connect, which is strictly better and removes the last
race. It also costs a compiler, BTF, and a probe to maintain. The process
connector is already physically validated on the reference profile and needs
nothing new, so it is the strongest tier the current evidence justifies
building. `NETWORK_TELEMETRY_EBPF` stays an honest NOT_RUN rather than
becoming a plan nobody has measured.

**The risk this introduces, and how it is held.** A table that remembers pids
will be asked about a pid that has since been reused, and answering with the
current occupant is worse than the gap it replaces. Generations are therefore
kept per pid with the window each was alive for, and a lookup takes the
event's timestamp. An event from a reuse gap resolves to nobody. A credential
change closes the current generation and opens a new one, because a process
that drops privilege has two identities across its lifetime and overwriting
the uid would retroactively re-attribute its earlier connections.

**Residual window, stated.** A process that connects before its start
notification is processed is still unattributable. That window is what eBPF
would close, and it is recorded in the table's own `health()` output rather
than only in prose.

## ADR-058 — releases are signed, and the installer refuses rather than warns

**Status**: accepted, V2-REL-02.

**Problem.** An attacker who can replace the artifact does not need to defeat
the broker, the detector or the sensor — they get to write them. The update
channel is the shortest path to everything this project protects, and until
now it had no integrity control at all.

**Decision.** Ed25519 detached manifests. A release is a wheel plus a
manifest signed over a canonical serialisation of its metadata, and the
installer verifies the signature *before* the hash and the hash before
unpacking anything. Every failure aborts; none warns.

**Rejected alternatives, and why.** A hash alone proves the artifact matches
*a* manifest, not that the manifest came from the project — replace both and
nothing notices. HMAC would require every deployed host to hold a secret that
can also *create* releases, which is the wrong shape for something installed
widely. Ed25519 keeps signing keys off hosts entirely.

**Version state, because signatures are not enough.** An attacker who cannot
forge a signature can still serve an older, genuinely signed release with a
known flaw. Every byte of it verifies. So the installer records what is
installed and refuses a downgrade unless it is the single version the current
release explicitly names as its rollback target. Measured: a genuine 0.5.0
was refused against an installed 0.6.0, and a rollback to an unnamed 0.1.0
was refused even with rollback permitted.

**`cryptography` is an extra, not a runtime dependency.** The agent and
broker verify nothing; only the installer does, and it runs before they
exist. The running agent stays dependency-free, which is where a supply chain
would actually hurt.

**No silent degradation.** With no signature backend the verifier raises. A
verification that cannot detect a forged manifest must not report success.

## ADR-059 — one branch, and the gate moves from merges to commits

**Status**: accepted, supersedes the branch-per-task half of ADR-020's
working model. The layout rule is unchanged.

**Problem.** The repository ran a branch-per-task model. It worked — every
merge was gated — and it left refs to reason about, a naming rule to satisfy,
and a recurring question of what was in flight. The owner asked for `main` to
be the complete code with nothing else alongside it.

**Decision.** `main` is the only branch. Work happens on it directly, and the
gate runs against a commit rather than before a merge:
`merge_gate.py run --task <ID>` after committing, with
`verify_all`'s `main_tip_gated` failing when the tip has no passing record
naming it.

**The archive becomes a tag.** `legacy/java-topoguard-research` pointed at
`f1530e4`, which is a commit in `main`'s own history — the branch ref carried
no unique history at all. `archive/java-topoguard-research` names the same
commit. A tag says "this point mattered" without implying a line of
development somebody might commit to, and `ARCHIVE_TAGS` keeps it checked.

**What is lost, stated plainly.** Gating a merge proved that everything
arriving on `main` had passed. Gating a commit proves the *tip* passed, not
every commit on the way there. That is a genuinely weaker guarantee. It is
accepted because the alternative to an executable check is a documented
convention, and this project has already measured what those are worth:
KF-23 merged a branch with a red guard before the gate was executable, and
KF-54 put a commit on `main` around the gate entirely.

**`branch_matches_task` abstains rather than passes** on `main`. A check that
reports success when it did not run is worse than one that says it did not
apply, and the task identity is still verified — by the memory checkpoint.

## ADR-060 — `REPORTED` is a capability status, and a profile claim requires an artifact that records that platform

**Status**: accepted, 2026-12-05.

**Problem.** `docs/capabilities.json` had three statuses — `SUPPORTED`,
`NOT_RUN`, `NOT_IMPLEMENTED` — and assigned reference profiles by hand.
Two things followed, both found by triaging the audit backlog:

1. Nothing compared a profile claim against what the cited artifacts
   recorded. Measured on first implementation: **eight of ten** `SUPPORTED`
   capabilities claimed a profile that none of their cited artifacts
   recorded, including four claiming `REF-HOST` on REF-DEV evidence —
   exactly the promotion ADR-055 forbids (KF-78).
2. `check_capabilities` validated only evidence tokens beginning with
   `docs/`, so a capability whose evidence was free prose naming no file
   passed the gate that exists to refuse a claim with no evidence, and so
   did every bare filename in a comma list (KF-79).

Two capabilities — `HOST_PROCESS_TELEMETRY` and `SDN_TOPOLOGY_DETECTION` —
were `SUPPORTED` on prose alone. Neither is a false claim: the runs
happened and the numbers were recorded. But no artifact in this repository
substantiates either, so neither can be re-derived, and `SUPPORTED` means
something stronger than that.

**Current approach before this ADR.** Such a capability had two available
labels and both were wrong. `SUPPORTED` overstates — there is nothing to
check. `NOT_RUN` understates, and is false: it was run.

**Proposal.** Adopt `REPORTED` from the status vocabulary AGENTS.md §4
already defines for claims ("REPORTED (inherited)"), and bind profile
claims to evidence:

- `REPORTED` means the measurement was made and recorded, and **no
  artifact in this repository substantiates it**. It requires an
  `evidence` string and at least one `limitations` entry saying why the
  evidence is absent, and it **may not claim a profile** — a profile claim
  is a statement about evidence, and the premise of this status is that the
  evidence is not here. What was originally asserted is preserved in
  `claimed_profiles_unevidenced` so the downgrade is legible rather than
  silent.
- `SUPPORTED` additionally requires that every profile it claims is
  recorded by at least one cited artifact, enforced by
  `check_capability_profiles`.

**Why a reader and not a lookup table.** The new check derives each
artifact's profile from the artifact itself. A hand-maintained
artifact-to-profile table is the condition KF-52's fix was meant to
remove, and it would drift from the artifacts without anything noticing.
The cost is that the reader must handle the five shapes the artifacts
actually use for this — `environment` as a dict, as a list of strings,
absent with top-level `kernel`/`machine`, a free-text `profiles` map, and
nothing at all. That inconsistency is the underlying defect; the reader
makes it visible instead of fatal, and an artifact recording nothing
supports no profile claim, which is the correct answer.

**Benefits.** The difference between "we ran it and kept the proof" and
"we ran it and wrote down the result" becomes a status rather than a
footnote. Promotion from REF-DEV to REF-HOST stops being possible by
editing one field.

**Costs and risks.** `SUPPORTED` drops from 10 to 8. That is a reduction
in claimed capability with no change in the software, which is the correct
direction but makes the product look weaker than last week's document
said. The profile reader is a heuristic over strings and will need
extending as artifacts change shape; it fails toward "no profile
recorded", which refuses a claim rather than granting one.

**Migration.** Done in one commit: citations added where the evidence
existed and was merely uncited (`NETWORK_TELEMETRY_TRACEFS`,
`NETWORK_SENSOR_LIVENESS`, `EGRESS_POLICY_DETECTION`), one profile claim
withdrawn where the artifact records no platform
(`SIGNED_INSTALL_UPDATE_ROLLBACK`, REF-DEV removed), and two capabilities
moved to `REPORTED`.

**Evidence.** `check_capability_profiles` passes with 8 SUPPORTED claims
matched to their artifacts' recorded platforms; it failed with six
problems before the corrections. Tests in
`tests/tools/test_capability_profiles.py` drive both directions, including
a capability claiming REF-HOST on a REF-DEV artifact and the inverse.

**What this does not establish.** Nothing about whether the underlying
measurements were correct — only that a profile claim is now bound to an
artifact that records that platform. The two `REPORTED` capabilities
remain unsubstantiated here; restoring them needs an artifact from a real
run, not a status edit.

## ADR-061 — REF-HOST is frozen, and local evidence comes from a named third profile

**Status**: accepted, V2-REL-01.

**Problem.** REF-HOST was defined by ADR-055 as Ubuntu LTS x86_64 on EC2.
The AWS credits funding that account are exhausted, so the platform is
unreachable and no further REF-HOST run can be made. Two of fifteen
evidence artifacts record REF-HOST, and nine SUPPORTED capabilities cite
them. The remaining host work — `LIVE_PROCESS_ATTRIBUTION`, which is
`NOT_RUN` — needs a real kernel with real root, real nftables and real
netlink, and this development machine is aarch64 with only Docker, whose
container kernel is the aarch64 linuxkit VM regardless of container
architecture.

**Decision.** REF-HOST is frozen, not redefined, and a third profile is
added:

    REF-DEV    Docker Desktop Linux VM, linuxkit, aarch64, container
               -> development and integration evidence
    REF-HOST   Ubuntu LTS x86_64 on EC2, pinned AMI, SSM only
               -> FROZEN. Existing artifacts remain valid evidence about
                  the platform they ran on. No further runs are possible.
    REF-VM     Ubuntu 24.04 aarch64, own kernel and init, real root, on
               Apple Virtualization via Lima (pinned image digest)
               -> the reference profile for new host evidence

Renaming REF-HOST to mean the local VM was rejected. ADR-055's whole
content is that results do not transfer between profiles; giving two
different platforms one name performs exactly that transfer, and it would
do it retroactively to artifacts already cited by nine capabilities.
Evidence already collected is not invalidated by the funding running out —
a measurement taken remains a measurement of the platform it was taken on.

**REF-VM is weaker than REF-HOST and stronger than REF-DEV.** It has its
own kernel, its own init and genuine root, so kernel-coupled work that
REF-DEV cannot host runs here for real. It is not x86_64 and not a cloud
host, so it does not carry an x86_64 claim and does not retire the need for
one. Capabilities demonstrated only on REF-VM say REF-VM.

**qemu x86_64 was rejected.** Full-system emulation would have preserved the
architecture label and the ALLOW/DENY semantics, at 10-30x slowdown. The
claim this platform exists to measure is "detected and contained within N
seconds", and an emulated kernel cannot measure N. A profile that keeps the
word x86_64 while making the number meaningless is worse than one that
admits it is aarch64, because the first invites the promotion and the second
forbids it.

**The change activates two latent defects, both measured before this ADR
was written.** Both are the family of a claim about where something was
measured being decoupled from the measurement:

* `_PROFILE_MARKERS["REF-HOST"]` in `tools/verify_all.py` includes the bare
  string `"ubuntu"`, so a REF-HOST profile claim is satisfied by any
  artifact whose platform text mentions Ubuntu, with no kernel, no
  architecture and no host. Measured: an artifact whose only platform text
  is the note `built on ubuntu` attributes to REF-HOST, and an Ubuntu
  container on linuxkit attributes to REF-DEV *and* REF-HOST at once — the
  promotion ADR-055 forbids, reachable today without any new platform. No
  current artifact relies on it: all fifteen attribute identically under
  strict markers, so tightening carries no regression (KF-94).
* `detect_profile()` in `development/infra/local/fullchain_experiment.py`
  builds its label from `os.uname().machine`, which userland emulation
  rewrites. Measured on this machine: an amd64 container reports
  `uname -m = x86_64` on kernel `6.12.76-linuxkit`, with `/proc/cpuinfo`
  also rewritten to x86 fields. The `linuxkit` branch catches that case
  first today, so it is latent rather than live, but the branch that uses
  `machine` is the one every non-linuxkit kernel takes — which is what
  REF-VM is (KF-95).

**Consequences.** `ACCEPTANCE_CRITERIA.md` records three profiles.
`capabilities.json` gains REF-VM as a claimable profile. The EC2 lab
scripts in `development/infra/lab/` keep working but have no account to run
against; `refvm.lima.yaml` is the pinned, reproducible replacement, and it
mounts the source tree read-only so a run cannot rewrite the code it
measures. Any x86_64 claim is now historical, and the assurance case must
say so rather than implying the platform is still exercised.

## ADR-062 — the in-kernel flow tier is a capability with per-platform adapters, and macOS gets a real one

**Status**: accepted, V2-TEL-01.

**Problem.** `NETWORK_TELEMETRY_EBPF` is `NOT_RUN`, and it is the only way
to close the attribution window V2-REL-01 measured: 37 of 54 process starts
could not be enriched because the process exited before `/proc` could be
read, so a workload that connects and exits within milliseconds carries no
uid. The capability is also misnamed. eBPF is a Linux mechanism; the
requirement is *capture the connecting process's identity in the kernel, at
the moment of the connect, without a userland race*. Naming the requirement
after one operating system's implementation of it is the same error ADR-055
forbids for profiles, one layer up.

Separately, AGENTS.md declares macOS a first-class Tier 1 platform. The
repository does not honour that. Three registered profiles (REF-DEV,
REF-HOST, REF-VM) are all Linux, and exactly one source file under
`annulon/` is platform-aware (`response/ipc.py`, the Darwin peer-credential
path). The collectors are netlink and `/proc`; containment is nftables.
Native macOS is undefined, unmeasured and unclaimed.

**ALTERNATIVE_ANALYSIS.**

*Required capability.* An ordered, kernel-emitted stream that binds a
process identity (pid, and the uid in force at the time) to an outbound
connection attempt and its destination, delivered without the observer
having to read `/proc` or any other mutable userland state after the fact.

*Why the current approach fails here.* `proc_connector` is netlink
(`CN_IDX_PROC`) and `proc_poll` reads `/proc`. Neither exists on Darwin.
eBPF does not exist on Darwin either, so the named implementation is
unavailable, not merely inconvenient.

| alternative | gives the capability? | cost / risk | testable? |
|---|---|---|---|
| EndpointSecurity (`libEndpointSecurity.dylib`) | **No.** Covers exec/fork/open and `UIPC_CONNECT` (unix domain); there is no TCP connect event | requires `com.apple.developer.endpoint-security.client`, an Apple-granted entitlement plus a signed system extension — owner authority we do not hold | would need a provisioning profile; not runnable here |
| NetworkExtension `NEFilterDataProvider` | Yes — `sourceAppAuditToken` carries pid and pidversion at flow creation | same entitlement class plus a packaged system extension and user approval; also sits in the *enforcement* path, which would put the core on the data plane | not runnable here |
| DTrace `syscall::connect:entry` | Partially | SIP restricts instrumenting signed/entitled binaries, so coverage is silently partial — the worst failure mode we have, a blind spot that reads as quiet; and it is a separate privileged tool whose text output we would parse | parseable but structurally incomplete |
| `libproc` / `proc_pidfdinfo` polling | **No** | reproduces the exact race we are trying to remove | yes, and it is the negative control |
| **BSM kernel audit via `/dev/auditpipe`** | **Yes** — `AUE_CONNECT` (32, class `nt`) carries `AUT_SUBJECT32` (auid, euid, ruid, pid, sid) and `AUT_SOCKINET32` (family, port, address) in one kernel-emitted record | root to read the device; enabling audit changes global host state; Apple has signalled deprecation; `audit_ioctl.h` is absent from the public SDK | **yes, and offline** — `libbsm`'s own token constructors produce real wire bytes in userland with no privilege, so the parser is tested against Apple-generated records rather than invented ones |

*Recommended path: BSM.* It is the only alternative that supplies the
capability without an entitlement we cannot obtain, and the only one whose
wire format we can test against bytes the platform's own library produced.

**Decision 1 — the capability is renamed to the requirement.**
`NETWORK_TELEMETRY_EBPF` becomes `NETWORK_TELEMETRY_INKERNEL`, with
per-platform adapters behind the existing `HostSensor` protocol and **one
shared conformance suite** that every adapter must pass:

    macOS     BSM kernel audit, /dev/auditpipe          <- this ADR
    Linux     eBPF (or kprobe/tracepoint equivalent)    <- NOT_RUN
    Windows   ETW kernel network + process correlation  <- NOT_IMPLEMENTED

The old id is recorded as superseded rather than deleted, so the `NOT_RUN`
history is not laundered into a `SUPPORTED` by a rename. A capability is
claimed per platform; no adapter inherits another's evidence, exactly as
ADR-055 requires of profiles.

**Decision 2 — REF-MAC is a registered profile.**

    REF-MAC   macOS on Apple silicon, native, no VM. Darwin kernel, real
              root via the broker, BSM audit, pf. Tier 1 per AGENTS.md.

**Decision 3 — one kernel interface serves both the process tier and the
flow tier, and that is the reason to prefer it.** The same pipe carries
`AUE_FORK` (2), `AUE_EXECVE` (23), `AUE_POSIX_SPAWN` (43190), `AUE_EXIT`
(1) and the `setuid` family (class `pc`) alongside `AUE_CONNECT` (class
`nt`). On Linux, the ordering of "this process started" against "this
process connected" is an assumption across two independent sensors with
independent queues. Here it is a property of a single kernel-ordered
stream. The attribution window does not close because we added a faster
sensor; it closes because the ordering stops being a race.

`AUE_POSIX_SPAWN` is load-bearing and is the obvious porting hazard.
`posix_spawn` is the dominant process-creation path on macOS, not the
fallback it is on Linux. An adapter that handles only fork and exec would
drop most process creation while reporting healthy — the KF-102 family,
where a mis-recorded creation path yields universal ambiguity and the
attribution refusal looks like the guard working correctly.

**Decision 4 — reading telemetry and configuring audit are separate
privileges, and the core gets neither.** Reading `/dev/auditpipe` requires
root (`crw------- root:wheel`), unlike the Linux connector, which V2-REL-01
measured working unprivileged. That difference must not quietly promote the
core to root. Therefore:

- *Enabling kernel auditing* is a documented, reversible host provisioning
  step with global effect. It is never performed by the core, and never as
  a side effect of starting a sensor.
- *Opening the device* is done by the privileged broker, which passes a
  **read-only file descriptor** to the core over the existing unix socket
  (`SCM_RIGHTS`). The core can therefore read the stream and cannot
  reconfigure, disable or redirect auditing — `auditon` and `setaudit_addr`
  live in libSystem, not in the descriptor.

This preserves the load-bearing property. A compromised core gains a
read-only view of audit records it was already allowed to see, not the
ability to turn auditing off. A sensor that cannot obtain the descriptor
refuses to start and says so; it never falls back to polling while
continuing to report the in-kernel tier.

**Costs and risks, stated.**

1. **Apple has signalled that the audit subsystem is deprecated.** There is
   no `com.apple.auditd` launchd job on Darwin 27 — the binaries ship, the
   service does not. The interface may be removed. Mitigation is the
   adapter boundary itself: the conformance suite outlives the adapter, and
   the entitled NetworkExtension path remains the documented successor if
   the user ever holds a paid developer account.
2. **`audit_ioctl.h` is not in the public SDK.** Per-pipe preselection
   therefore depends on constants taken from the XNU source, which is an
   undocumented interface. Treated under the AGENTS.md rule for
   self-implemented infrastructure: the record parser is pure and gets
   property, malformed-input, truncation, resource-bound and fuzz tests plus
   golden fixtures, and the adapter degrades to global preselection — which
   needs no ioctl — rather than guessing.
3. **Enabling auditing is a global, observable change to the user's
   machine.** It is reversible, it is documented, and it is not done
   silently.
4. **REF-MAC is not a Linux server.** It carries no Linux claim whatsoever.
   Closing the attribution window on macOS does not close it on REF-VM;
   `NETWORK_TELEMETRY_INKERNEL` stays `NOT_RUN` for Linux until a Linux
   adapter passes the same suite.

### ADR-062 addendum (2026-12-26): corrections from REF-MAC runs 1–3

Three statements in ADR-062 are corrected or sharpened by measurement.
The selection of BSM is unchanged.

**1. `audit_ioctl.h` is not absent from the public SDK.** The comparison
table lists that as a cost of BSM. It is false: the header ships at
`usr/include/security/audit/audit_ioctl.h`; only the `bsm/` path OpenBSM
uses is missing (KF-118). The request numbers are now quoted from it,
checked against the compiled constants, and — as of run 3 — all ten the
adapter uses are answered by the running kernel. That cost is removed.

**2. The deprecation risk, with its evidence.** ADR-062 records that
Apple has signalled deprecation. The specific marker is
`__API_DEPRECATED("audit is deprecated", macos(10.4, 11.0))` in
`bsm/audit.h`, repeated on the libbsm entry points. On Darwin 27.2.0
`auditon(2)`, `auditctl(2)` and `/dev/auditpipe` nevertheless function as
root with no entitlement. No statement about later releases is
supported, and the adapter must refuse loudly where the interface is
gone.

**3. `auditd` did more than manage trail files.** ADR-062 and the probe
treated the daemon as dispensable once `auditctl(2)` was called directly.
Two of its duties have since turned out to be load-bearing: creating the
trail file the kernel will not create (KF-115), and — as a hypothesis
under test in run 4 — loading the kernel's event-to-class table (KF-120).
If confirmed, that load joins the broker's privileged provisioning step
under decision 4; the core still receives only a read-only descriptor.

**Status.** `NETWORK_TELEMETRY_INKERNEL` remains `NOT_RUN`: no audit
record has been read on REF-MAC.

## ADR-063 — three protection packs are added to the roadmap: deception, ransomware, inbound flood

**Status.** Accepted as roadmap, 2026-12-26, on the owner's instruction.
**Nothing in this ADR is implemented.** All three capabilities are
registered `NOT_IMPLEMENTED` and stay there until code and evidence
exist.

**Problem.** The owner's stated goal for Annulon is to protect server
deployments against host hijacking, DDoS, malware, ransomware and
AI-assisted attacks, and to deceive the attacker. The capability register
covers process and egress telemetry, egress containment and SDN topology
integrity. It has no deception capability, no file-activity sensor (so no
ransomware detection), and nothing that looks at inbound load. The gap
between the goal and the register was not written down anywhere.

**Current approach.** Observe process and outbound-connection activity,
derive findings, contain egress through the privileged broker. This
answers "a compromised process is talking out". It does not answer "an
attacker is exploring", "files are being destroyed" or "the host is being
flooded".

**Proposal.** Three packs, each optional, each plugging into the existing
evidence and response boundary, built in this order.

1. **`DECEPTION_DECOYS`.** Decoy credentials, files and listening ports
   that no legitimate workload touches. Any touch is a finding. Built
   first because it needs no new kernel sensor on Linux (the connection
   and process tiers already attribute the toucher) and because its false
   positive rate is structurally low. Decoys are inert: a decoy listener
   accepts and records, and never executes, proxies or returns real data.
   A decoy credential must be one that grants nothing anywhere.
2. **`FILE_ACTIVITY_TELEMETRY`, then `RANSOMWARE_CONTAINMENT`.** A
   file-activity sensor is the prerequisite and is its own capability,
   with its own loss accounting. Detection is behavioural (mass rewrite,
   rename and entropy change attributed to one process). Containment
   suspends the attributed process through the broker; it does not delete
   or "repair" anything.
3. **`INBOUND_FLOOD_DETECTION`.** Host-level only: detect and attribute
   connection and resource exhaustion, and rate-limit locally through the
   broker. **This is not DDoS protection in the volumetric sense.** A
   flood that saturates the link upstream of the host cannot be stopped
   by an agent on the host, and no wording in this project may suggest
   otherwise. That defence belongs to the network provider.

"AI-assisted attacks" is not a pack. It is a speed and volume assumption
about the attacker, and it is answered by properties the design already
requires: unattended containment in seconds, and no reliance on an
operator being present. It adds one requirement to every pack above:
detection must not depend on the attacker being slow or repetitive.

**Benefits.** The register finally describes the goal. Deception gives
high-confidence findings cheaply. File activity is reusable by other
detections.

**Costs.** Three new attack surfaces inside a security agent. A file
sensor is high volume and will need the same honest-degradation rules as
the audit pipe. Each pack needs a real counterpart per platform.

**Risks, and the rule each one imposes.**

- *A decoy becomes a foothold.* Decoy listeners run unprivileged, parse
  nothing beyond what is needed to record the touch, and are fuzzed.
- *Containment becomes the outage.* A ransomware false positive suspends
  a legitimate backup or database. Suspension is reversible and
  time-bounded like every broker action, and protected-process policy
  applies.
- *The flood pack is used against the host.* An attacker who can trigger
  rate limits can deny service themselves. Limits are narrow, expire, and
  never apply to the management path.
- *Overclaiming.* Each capability is per-platform and per-profile; none
  inherits another's status.

**Verification rule set by the owner (2026-12-26).** No suite is
trusted because it passed before, and none is kept indefinitely. Suites
are rotated: rewritten from the requirement with stronger cases and more
exploration, and the old one deleted. This applies to the regression
suites as well as to probes. An earlier draft of this ADR exempted the
regression suites; the owner overruled that, and the first rotation
showed why — the replacement found a crash the old suite had never
reached (KF-123).

Rotation must not open a window with weaker coverage, so it follows a
fixed procedure and the deletion is the last step:

1. Measure the old suite alone with `tools/mutate.py` and record its
   survivors.
2. Write the new suite from the requirement and the fixtures' own
   metadata, not from the old suite's assertions.
3. Measure the new suite alone. It replaces the old one only if every
   mutant it misses is one the old suite also missed, and it kills more.
4. Delete the old suite, then re-measure the combined result.
5. Record the rotation, the two measurements and anything the new suite
   found in `docs/CURRENT_STATE.md`.

Every known-failure family must still have a test after a rotation;
losing one is a regression of the rule, not an application of it.

**Migration.** None; additive. Sequenced after the macOS tier of
`NETWORK_TELEMETRY_INKERNEL`, which the owner asked to finish first, and
not ahead of the Ubuntu release blockers.

**Evidence.** None. This is a plan.

## ADR-064 — a refused record whose trailer confirms its header is stepped over, not allowed to end the read

**Status.** Accepted 2026-12-26. Implemented; offline evidence only.

**Problem.** The audit pipe reader stopped at the first record it could
not parse and discarded everything else from that read. On REF-MAC run 5
one read returned 141 records; the third, an `AUE_EXECVE`, carried a
token the parser did not know; two records were reported and about 138
were discarded, including every connect. One unfamiliar token cost 98%
of the stream.

**Current approach, and why it existed.** No resynchronisation: after a
refusal the next record's offset is unknown, and scanning forward for
something header-shaped lets bytes an attacker influences — an audited
path, an argument — be read as a record with a subject of their
choosing. That reasoning stands and is not weakened here.

**Proposal.** Distinguish two refusals.

- *Unsupported*: the parser met a token id it does not know, **and** the
  seven bytes ending at `offset + declared size` are a trailer token
  carrying Apple's magic and the same size. Two kernel-written fields
  agree on where the record ends. The reader counts the refusal, returns
  nothing from the record, and continues at that offset.
- *Malformed*: anything else — a known token that fails to decode, a
  size disagreement, a trailer that does not confirm. The read ends, as
  before.

Nothing is searched for. No byte of a refused record is interpreted. The
bytes at the confirmed offset must still parse as a record from a header
token onward.

**What this does not defend against, stated plainly.** A writer who
controls the header's size field and can place a matching trailer where
it points could steer the reader. Such a writer is producing audit
records, and could simply write a valid one; the audit pipe is trusted
as kernel-written and this ADR does not change that trust. A process
that only influences strings *inside* a kernel-written record cannot
move the header's size or the kernel's trailer.

**Benefits.** An unfamiliar token costs one record.

**Costs.** The parser has a second refusal type, and the reader a path
that continues after an error.

**Risks.** That the step-over is taken where the frame is not really
confirmed. Each of the three confirmations — token id, magic, size —
is tested to refuse alone; a header lying about its size in either
direction is tested not to be followed; and a complete valid record
naming pid 1, placed inside a refused record where a scanning parser
would find it, is tested never to be returned, with a control proving
the decoy parses on its own.

**Accounting.** A stepped-over record is a decode error and withdraws
`attests_completeness`. Whether refusals of events this adapter does not
consume should be counted separately is deliberately not decided: how
common unfamiliar tokens are on a real host has not been measured.

**Migration.** `test_a_malformed_record_does_not_resynchronise_onto_later_bytes`
encoded the old rule for a case this ADR changes. It is replaced, not
relaxed: the unconfirmed case keeps the old behaviour and is tested in
`test_auditpipe.py`; the confirmed case and the steering attempts are in
`TestSteppingOverIsNotScanning`.

**Evidence.** Offline: `records.py` 89 of 92 mutants killed, the three
survivors being the equivalents already named; `auditpipe.py` 36 of 38,
the two already named. On the device: none yet.

## ADR-065 — the broker provisions kernel auditing and hands the core one read-only descriptor

**Status**: accepted, V2-TEL-01. Implements ADR-062 decision 4.

**Problem.** Run 6 measured attribution with the sensor running as root
inside a lab probe. Everything that made records flow — the policy, the
kernel mask, the event-to-class table, the per-process mask, the trail —
lives in that probe and nowhere in the product. The product's sensor
cannot open `/dev/auditpipe` at all as the core's uid. So the capability
that was measured is one the product cannot yet exercise.

**Current approach.** `BsmAuditSensor` accepts a descriptor. Nothing
supplies one.

**Proposal.**

1. *Two modules, split like `broker.py` and `nftables.py`.*
   `response/audit_darwin.py` holds the three system calls (`auditon`,
   `auditctl`, the libproc pid list) and nothing else. It is the only new
   module that imports `ctypes` and is added to `PRIVILEGED_EXEMPT` with
   that reason. `response/audit_provisioning.py` holds every decision and
   reaches the kernel only through the `AuditKernel` interface, so it
   stays under the privileged-action guards.
2. *Provisioning is explicit broker configuration*, never a consequence
   of a core request and never of starting a sensor. With no
   `telemetry.bsm_audit` section the broker changes nothing.
3. *The measured sequence, each step read back.* Snapshot → policy
   (`AUDIT_CNT|AUDIT_ARGV` added, nothing removed) → kernel mask → class
   table for the consumed events only → process masks → `AUC_AUDITING` →
   trail file created, then attached. A step whose read-back disagrees
   is a failure, and a failure undoes every earlier step.
4. *Three refusals before anything is changed.* Auditing already active
   and not ours: refuse, because attaching our trail would take another
   consumer's. `AUDIT_AHLT` set in the existing policy: refuse, because
   enabling auditing under it lets an audit failure halt the machine.
   Any snapshot value unreadable: refuse, because what cannot be read
   cannot be restored.
5. *A state file written and synced before the first change.* It holds
   the snapshot. A broker killed without warning leaves auditing on; the
   next start finds the file and restores from it before doing anything
   else. An unreadable state file is a refusal, not a guess.
6. *Process masks are swept, repeatedly.* The probe set its own mask and
   audited its own children. The product's workloads are not the
   broker's children. The broker sets the mask on every pid it can list
   and re-sweeps on an interval; each sweep reports how many processes
   it found unselected, which is the size of the gap since the last one.
7. *The trail is rotated by size and never read.* The kernel requires a
   regular file; nothing else wants its contents.
8. *One descriptor per grant, over `SCM_RIGHTS`.* The broker opens the
   device read-only, applies per-pipe preselection, sends the descriptor
   with the response and closes its own copy. Who may ask is a separate
   list (`telemetry_callers`) from who may request containment. Grants
   are rate-limited per caller.
9. *The broker never receives descriptors.* It reads with `recv`, so
   rights a caller attaches are discarded by the kernel. The core
   accepts exactly one, refuses and closes on any other count, and
   refuses a descriptor that is not read-only.
10. *Telemetry failing does not stop containment.* A broker that cannot
    provision still serves action requests and answers descriptor
    requests with the reason.

**Benefits.** The core runs the in-kernel tier without root. The
knowledge the probe held becomes tested product code. The verifier
shrinks to "start the product, generate load, compare".

**Costs.** One more `PRIVILEGED_EXEMPT` entry. A root-owned state file
and trail directory. A periodic sweep of the process list.

**Risks, stated.**

- **Setting another process's mask is unmeasured.** Runs 5 and 6 set the
  probe's own. `HYPOTHESIS` until the verifier shows a process that was
  already running, and is no descendant of the broker, being attributed.
- **A process started in a new audit session runs unselected until the
  next sweep.** The gap is counted, not closed. What sets a session's
  mask on a host without `auditd` is not known.
- **A descriptor opened read-only may still accept the pipe's own
  ioctls.** If so, a compromised core can narrow or flush *its own*
  pipe. It could equally stop reading. It cannot change global auditing,
  which is the property that matters; the verifier measures which it is.
- **A killed broker leaves the trail growing** until the next start.
- **Restore after a crash clears the selected class bits on every
  process**, since per-process originals do not survive the crash. This
  is correct only because provisioning refuses a host where auditing was
  already active.
- **Whether the trail is necessary has never been isolated.** KF-113
  measured that `A_SETCOND` alone leaves the condition at `AUC_NOAUDIT`;
  no run has had every other step right and no trail.

**Migration.** `refmac_audit_probe.py` is deleted (ADR-063) and replaced
by a verifier written from this ADR that drives the product's own broker
and holds no provisioning logic. Its six artifacts stay in
`docs/evidence`.

**Evidence.** At the time of writing: none. Offline assurance classes
and the device run are recorded in `CURRENT_STATE.md` as they are
produced; until the device run, `NETWORK_TELEMETRY_INKERNEL` on darwin
stays `NOT_RUN`.


## ADR-066 — a restriction's deadline is enforced by the kernel, not only by the broker

**Status**: accepted and **implemented for Linux nftables**, verified
on one profile (REF-VM, kernel 6.8.0-147 arm64, nft 1.0.9) on
2026-12-26. Written down before the code, as the external review of
that date asked (finding 07, KF-136).

**As built — one difference from the proposal below.** The proposal
describes one long-lived rule and one shared set. Restrictions on the
same uid can carry different destinations, ports and deadlines, which a
set keyed on uid alone cannot express. So each action gets its *own*
set, named by a hash of the action id and holding one element — the uid
with the action's remaining lifetime — and its own rule matching the
uid through that set. Set, element and rule are added in one
transaction. When the kernel drops the element the rule matches
nothing; the inert rule and empty set are removed by the next release
or reconcile. Ownership is still decided from the rule's comment, so
nothing about what may be deleted changed.

**Problem.** "Time-bounded" is one of the three words the response
boundary is sold on. Today the deadline is a number in a rule comment
and the only thing that acts on it is the broker's sweeper. While the
broker is down past a deadline, the restriction stays. A broker can be
down because it crashed and systemd gave up restarting it, because it
was stopped, or because something held it down; KF-127 was a way to do
the last of these on at least one platform.

**Current approach.** `nftables.py` adds one rule per action carrying
`x=<epoch>` in its comment. `Broker.expire_due` deletes it. `reconcile`
on start removes overdue rules, so a crash *followed by a restart* is
handled. An outage spanning the deadline is not.

**Proposal.** The kernel holds the deadline.

- Linux: one long-lived rule matches `meta skuid` (and the destination,
  where the action has one) against a set whose elements carry a
  per-element `timeout`. Applying an action adds an element with the
  action's remaining lifetime. The kernel removes the element when the
  time passes, whether or not any process is alive to ask it to.
  Releasing early deletes the element.
- The broker's sweeper remains, as bookkeeping: it journals the expiry
  and confirms the element is gone. It stops being the mechanism.
- Other platforms inherit the requirement, not the mechanism. A backend
  that cannot give the operating system the deadline must say so in its
  capability record, and the claim "time-bounded" is then conditional
  for that platform. macOS `pf` and Windows WFP are to be evaluated
  against this when their backends are designed.

**Benefits.** Expiry survives the broker. The failure the design most
fears — a temporary restriction made permanent by taking the broker
down — loses its mechanism on Linux.

**Costs.** The enforcement backend, its independent verifier and the
reconciliation logic all change. Ownership of a restriction moves from
"a rule with our comment" to "an element in our set", and the verifier
must learn to read sets.

**Risks.**

- Set element timeouts count on the kernel's clock while the journal
  uses wall time; a clock step could make the two disagree. The kernel's
  view must win, and the journal must record the disagreement.
- A set element carries less metadata than a rule comment. The action
  id still has to be recoverable for reconciliation; if element comments
  are unavailable on a supported kernel, that kernel cannot be claimed.
- An early release that fails to delete the element is now the case to
  fear, and needs its own test.

**Migration.** Rules written by the current backend are still
recognised and removed by `reconcile`; no restriction outlives an
upgrade because of the change of representation.

**Evidence required before this is called done.** On a real kernel: a
restriction applied, the broker killed and kept down past the deadline,
and an independent prober showing access return with no process of ours
running. The same run with the *current* backend as the negative
control, which must show access not returning. Both on every Linux
profile for which time-bounded containment is claimed.

**Evidence.** `docs/evidence/v2-exp-01-refvm-expiry-outage.json`,
verdict `VERIFIED`. A process applied an 8-second restriction with the
product's backend and exited; no Annulon process existed from then on.
An independent prober saw the workload time out, the bystander stay
open, and access return after the deadline. The control — the same
restriction written the way the backend wrote it before this ADR — was
still blocking six seconds past its deadline. A fresh process then used
the product to remove what the kernel had left, and the table ended
empty. The full chain through the shipped CLIs was re-run on the new
backend with verdict `VERIFIED`.

**Not evidenced.** Any other distribution, kernel or architecture
(Ubuntu x86_64 on EC2 is frozen under ADR-061 and was not re-run). A
clock step during a restriction. An early release that fails. A broker
that is down past the deadline *and then restarts*: the tidy step was
run by a fresh process using the same code path, not by a restarted
broker.

## ADR-067 — on Linux the broker owns the trace instance and hands the core a read-only descriptor

**Status.** Accepted 2026-12-27. Implements the fix KF-132 names.

**Problem.** The Linux network tier creates a tracefs instance, enables
three tracepoints and reads `trace_pipe`. tracefs is `0700 root`. The
shipped unit runs the core as `annulon-core` with an empty capability
set, so the core as shipped cannot start its own sensor, and every
Linux run to date started the agent as root. The property AGENTS.md
calls load-bearing — a compromised core gains no privileged execution —
has therefore never been exercised by a Linux deployment (KF-132).

**Current approach.** `TracefsNetworkSensor.start` does the privileged
setup itself, in the core's process.

**Proposal.**

1. A `TelemetrySource` for Linux, `tracefs_network`, in
   `response/tracefs_provisioning.py`. The broker creates the instance
   `annulon_net`, sizes and clears the buffer, enables the required events,
   and on each authorized request opens `trace_pipe`
   `O_RDONLY|O_NONBLOCK` and passes it over the existing descriptor
   transport (ADR-065). Same authorization, same rate limit, same
   one-descriptor rule.
2. The sensor gains a second way to be built: from a descriptor it did
   not open. In that mode it performs no tracefs write and no tracefs
   open of any kind.
3. Loss counters. The core cannot read `per_cpu/*/stats`. The broker
   reads them and answers a new request, `telemetry_counters_request`,
   authorized exactly as the descriptor request and rate limited
   separately. A core that cannot obtain counters reports loss as
   *unknown* and does not attest completeness: an unreachable broker
   must never read as a lossless stream.
4. The process tier (netlink process connector) stays opened by the
   core. Measured on REF-VM (6.8.0-147, uid 65534): bind succeeds and
   events arrive with no capability, as KF-99 found. A kernel that
   refuses the bind leaves the core at `PID_ONLY`, which it already
   reports. A broker-served connector stream is not built here.
5. The agent chooses by configuration (`telemetry_from_broker`, strict
   boolean), not by sniffing its uid, so a misconfigured root core does
   not silently self-provision and an unprivileged one fails naming the
   setting.

**Measured before designing** (REF-VM, kernel 6.8.0-147, as root with a
child dropped to uid 65534 holding a root-opened `trace_pipe`
descriptor received over `SCM_RIGHTS`):

| Attempt by the unprivileged holder | Result |
|---|---|
| read events through the descriptor | 2 events read |
| descriptor access mode | `O_RDONLY` |
| write to the descriptor | `EBADF` |
| `fchmod` the descriptor | `EPERM` |
| reopen it read-write or read-only through `/proc/self/fd` | `EACCES` |
| open `trace_pipe`, list the instance, read `stats`, write `enable` | `EACCES` each |
| `openat` a sibling using the descriptor as a directory | `ENOTDIR` |

And: `rmdir` of the instance while a reader holds the pipe is `EBUSY`;
after the reader closes it succeeds.

**Benefits.** The core runs with no capability and no tracefs access.
What it holds can read events and do nothing else measured above.

**Costs.** Loss counters now cost an IPC round trip and depend on the
broker being up. The broker gains a second kernel surface (tracefs
writes) on Linux.

**Risks.**

- `trace_pipe` is a consuming read. Two holders split the stream. Only
  callers in `telemetry_callers` can hold one, and the rate limit bounds
  how often; a core that asks twice only harms its own view. The broker
  cannot tell whether an earlier descriptor is still open.
- Stopping the broker while the core still holds the descriptor leaves
  the instance directory behind (`EBUSY`). Events are disabled first, so
  nothing is being recorded; the next start adopts and resets the
  instance. Reported as not removed, never hidden.
- A broker killed without stopping leaves events enabled into an unread
  ring buffer: bounded memory (the buffer size), no growth. The next
  start resets it.
- The instance name is the ownership claim. An operator's own instance
  called `annulon_net` would be adopted and reset.

**Migration.** The self-provisioning path remains for root lab runs and
is selected by default, so existing configurations behave as before.
The packaged core configuration turns `telemetry_from_broker` on.

**Evidence required.** On a real kernel: the full chain with the agent
running under a uid that holds no capability, and controls showing that
uid cannot open tracefs, cannot write nftables and cannot obtain a
descriptor unless the broker's configuration names it.

**Evidence (ADR-067).**
`docs/evidence/kf-132-refvm-separated-chain.json`, verdict `VERIFIED`,
14 of 14 answers, REF-VM (Ubuntu, 6.8.0-147, aarch64). Broker uid 0;
agent uid 59001 with `CapInh/CapPrm/CapEff/CapBnd/CapAmb` all zero and
`NoNewPrivs: 1`, read from `/proc/<pid>/status` by root while it ran,
holding exactly one tracing file: the instance's `trace_pipe`. The
agent's liveness reached `HEALTHY`, which requires loss counters on
both sides of a probe, so the counters request worked end to end.
Controls in the same run: the core's uid was refused (`EACCES`) on five
tracefs operations and `Operation not permitted` by nft; the
self-provisioning agent run unprivileged exited naming the setting; an
unknown uid was refused by the broker inside the socket group and by
the filesystem outside it.

Three further artifacts, each a run that did *not* pass:

- `kf-132-refvm-separated-chain-run1-refuted.json` — the first run,
  `REFUTED`: the unprivileged self-provisioning agent died on a
  traceback (KF-140). Fixed; the run above is after the fix.
- `kf-132-refvm-separated-chain-control.json` — the broker configured
  without `socket_group`, as the units shipped: `INCONCLUSIVE`, the
  agent could not reach the socket (KF-139).
- `kf-141-refvm-stale-buffer-control.json` — the buffer-clearing defect
  put back: `REFUTED`, all five pre-restart pids reached the core
  through the next broker's descriptor (KF-141).

**Not evidenced.** The units under systemd. Any kernel that refuses the
process-connector bind without a capability. x86_64. A second core
taking a second descriptor while the first is live (the stream splits;
argued, not measured). Load: the counters request is rate limited at
240 a minute and an agent turning faster than that will report loss as
unknown, by design, and that has not been driven. macOS has the
`socket_group` setting and it has not been run there as root.

## ADR-068 · Numbered interfaces and routed hops in native Netlab · 2026-12-27

**Problem and current approach.** Peer names identify cables. A switch
virtual interface can route to a directly connected network, but has no
way to select another router. A canvas path cannot establish delivery.

**Decision.** Keep the bounded tree and existing userspace clock. Bind each
end of a cable independently. A host owns eth0, a switch has Gi0/1–63
(the existing maximum tree degree), and a lab router has Gi0/1–8. These
are lab models. Reuse the ARP and IPv4 forwarding engine with one untagged
domain per router interface. Never bridge router ports. Choose the longest
matching connected or static prefix and resolve the directly attached next
hop on that port. Keep the running design and each device's startup snapshot
in the portable project file. Do not persist terminal logs or packet data.

**Benefits, cost and risks.** This preserves host stacks and link captures
with no OS routes, VM or new privilege. It adds validation at import and
execution. Stale bindings, addressing conflicts and missing reverse routes
need negative tests. There is no dynamic routing or vendor firmware.

**Migration and evidence.** Existing links without port numbers get the
first available number in design order. Retain switch peer aliases. New
projects store both endpoints. See NETLAB-ROUTERS in the research log
for execution evidence and its limits. Status accepted for the lab only.

## ADR-069 · Programmable Netlab projects and routed graphs · 2026-12-28

**Problem and current approach.** The canvas can build a manual design,
but starts on a preset. The console CLI only offers three demo choices.
ADR-068 rejects every graph with a cycle, including a redundant routed
path whose Ethernet segments are isolated.

**Decision.** Start blank and keep examples optional. A local Python
Network builds projects and runs experiments through the same plan,
native Rust engine, capture and reporting as the canvas. The browser
may submit bounded declarations and numeric ranges to build a design.
Parse their syntax into data and call only explicit graph operations.
No interpreter, shell, filesystem operation, arbitrary attribute lookup
or program execution is exposed to HTTP. General Python runs only as
an ordinary user-launched local program. A build replaces the project
as one undoable edit. Save JSON for device snapshots and positions.

Accept connected routed graphs within the existing 64-node and 63-link
budgets. Switch-only subgraphs must remain forests, even if a link is
currently down. Router ports terminate Ethernet and IP forwarding
decrements TTL. An alternate path needs a configured route.

**Benefits, costs and risks.** This permits generated topologies, repeated
experiments, topology changes and routed cycles. Bound syntax size,
expansion and method selection and reject unsupported operations. Keep
the GUI declaration subset explicit. There is no execution of programs
inside hosts, dynamic routing, switch loop prevention protocol or VM.

**Migration and evidence.** Existing canvas JSON and command-line demos
remain usable. See NETLAB-PYTHON in the research log for positive and
negative controls. Status accepted for the local lab.

## ADR-070 · Private lab links and live defensive checks · 2026-12-28

**Problem.** A plain routed lab cannot show a VPN boundary. A connected
adapter alone cannot establish protection. The console's HTTP response
policy needs observations and named verification controls.

**Decision.** Use the established BoringTun WireGuard library with fresh
in-memory peer identities for each configured router pair. Keep handshake
and transport datagrams on the virtual wire and give the existing PCAP
tap the outer Ethernet/IP/UDP frames. Never send an inner IP frame in
clear on that link. Link failure stays a failure. Underlay ARP remains
visible. Do not expose key material or add a host tunnel device.
Live VPN services use the system VPN manager and existing profiles only.
Profile changes are explicit local user CLI operations. There is no
HTTP control plane for host changes and no automatic privilege elevation.
Collect passive checks on the console's own responses, not third-party
requests. Keep only aggregate control observations and bounded metadata.
Never store URLs, cookies, bodies or raw header values.

**Benefits, costs, risks.** The lab can compare both sides of a tunnel,
with a crypto dependency and per-run setup cost. Host VPN coverage,
egress protection and DNS behavior require independent evidence. A
positive header check has a narrow scope. Broader OWASP controls remain
unassessed until backed by evidence.

**Migration and evidence.** Plain links remain the default. The optional
adapter sampler remains permission-bound and separate from the simulator.
See NETLAB-PYTHON for test scope and negative controls. Accepted for
the local tools only.

### ADR-070 addendum · Optional transport summaries

The 18-byte physical observer cannot distinguish a TCP flow from UDP.
Keep this default. With a separate operator flag only, read at most 128
bytes per frame in the observer for bounded etherparse header decoding.
Discard bytes there. The only additional fields across the boundary are
IP protocol number and decoded TCP or UDP port numbers. A short prefix
may transiently include application data. A fragment or unsupported
header may have no port information. No browser parameters can widen
collection. Repeated samples need a user start and expire when the view
closes or loses visibility. Sampling has gaps. Full bytes remain scoped to
the isolated lab and explicitly opened files. Accepted pending the same
physical adapter checks as the base observer.

## ADR-071 · One native Netlab execution per interactive session

**Problem.** The GUI and Network.run start a new engine for each check. A
completed trace cannot pause a real forwarding decision, and a second
experiment cannot inspect the first one's caches.

**Decision before implementation.** Retain the existing Rust Lab in a
regular-user process. An opt-in stdin session pauses at the existing
decision points and exports virtual time, tables, link counters and the
actual frame when present. Read-only status and link changes run while
the simulation clock is stopped. The same command interpreter handles
ordinary CLI traffic. Python owns a bounded child lifetime. The loopback
console admits typed operations with a session handle and revision through
its existing origin, privilege and size checks. No user program or host
network command is accepted by the server.

**Benefits and costs.** One forwarding model and one packet decoder.
A session retains memory, a process and an in-progress exchange, so limit
concurrency and expire unused browser sessions. Only one traffic command
runs at once. Configuration edits outside supported live controls require
a new session. Closing discards transient state. Existing one-shot calls
and project formats remain compatible. This is a userspace simulation.
It does not supply Linux network namespaces or arbitrary guest programs.

**Status.** Accepted for local Netlab. Evidence and negative controls
belong in RESEARCH_LOG under NETLAB-SESSION. No new broker privileges.

## ADR-072 · Netlab becomes the network's model: discover, map, rehearse, protect · 2026-12-28

**Status.** Proposed. Owner direction recorded; nothing below is built.
Three decisions are the owner's and are listed at the end.

**Problem.** Owner, 2026-12-28: Netlab is not only a development aid. Once
connected to a real network — the example is an IT company on five floors
with many switches and routers — it must work out automatically what each
device is, map the whole network, monitor it, stop an attack as it starts,
and support the entire infrastructure.

**Current approach.** Netlab is a userspace simulator with no connection to
any real network; its results are not evidence about one (AGENTS.md, "Real
systems only"). Annulon observes hosts it runs on, and its SDN pack observes
one OpenFlow switch (host-hijack detection, `SUPPORTED` on REF-VM only). The
only enforcement backend is nftables on the host the broker runs on. Nothing
can discover, map or act on a switch or router it does not control.

**Proposal.** Five layers. Each is useful alone, and each is evidenced
before the next is trusted.

1. **Discovery, read-only and scoped.** An operator-written allowlist of
   subnets and device addresses bounds everything; nothing outside it is
   probed. Passive first: LLDP and CDP announcements, ARP, DHCP and
   spanning-tree frames seen from a sensor (a mirror port, a host agent, or
   the SDN controller). Active only when an operator supplies credentials:
   SNMPv3 (LLDP-MIB neighbours, BRIDGE-/Q-BRIDGE-MIB forwarding tables,
   IF-MIB, IP-MIB ARP and routes, ENTITY-MIB), NETCONF or gNMI where the
   device offers them, SSH only as a last resort. Every fact carries its
   source, time and confidence.
2. **One observed model.** What each device *is* — switch, router, access
   point, firewall, host — is inferred from evidence (forwarding tables, LLDP
   capability bits, routing tables, which ports carry many MACs) with a
   confidence, and "unknown" is an allowed answer. This model is separate
   from Netlab's simulated one, and it is kept over time, so change itself
   is a signal: a new switch on an access port, a MAC that moves, a link
   LLDP claims that forwarding tables contradict.
3. **The twin.** Netlab loads the observed model so a response can be
   rehearsed before it is applied: "if this access port is shut, who loses
   what?" The rehearsal is a prediction, labelled as one, and it is checked
   after the fact against what the network did. A response whose rehearsal
   would cut a protected scope is refused before it reaches the broker.
4. **Detection.** The existing logic, generalised from one OpenFlow switch:
   host-location hijack (KF-137…148), link fabrication, rogue devices, and
   the host agent's findings joined to where on the network the host is.
5. **Response, only through the broker.** New enforcement backends behind
   the existing `Enforcer` interface: an OpenFlow rule where the network is
   software-defined; shutting or re-VLANing one access port over NETCONF or
   SNMP; an 802.1X change-of-authorisation to a quarantine VLAN. Device
   credentials are held by the broker, never by the core, so a compromised
   core still cannot command a switch (the load-bearing property, applied to
   the network). Every action is narrow (one port or one MAC), time-bounded
   (held on the device where it supports a timer, as ADR-066 did for
   nftables), reversible, and checked after it is applied. Protected scopes
   are never touched: trunks and uplinks, core and distribution links, the
   management network, DNS/DHCP/directory servers, and Annulon's own path.

**Proposed autonomy, for the owner to confirm.**

| Tier | Example | Default |
|---|---|---|
| A | one access port of a single host with a `SUPPORTED` finding, for at most 10 minutes, rehearsal showing no protected scope affected | automatic |
| B | a server's port, several ports, a VLAN change, anything longer | operator approval |
| C | trunks, uplinks, core, management, infrastructure servers | never automatic |

**Benefits.** One picture of the network that is evidence-based rather than
drawn; containment at the switch port, which also covers devices that
cannot run an agent (printers, phones, IoT); every response rehearsed before
it is applied; the existing broker boundary carried over unchanged.

**Costs.** A credential store and per-vendor device adapters; SNMP polling
load on real switches; a much larger test surface.

**Risks.**
- **An automated port shutdown can cause the outage it is meant to
  prevent.** This is why tier A is narrow, why rehearsal must pass first,
  and why tier C is never automatic.
- **Misclassification.** A switch taken for a host, or the reverse, breaks
  both the map and the protected scopes. Confidence and "unknown" are part
  of the model so that a guess is never treated as a fact.
- **Switch credentials are a prize.** Held by the broker only, least
  privilege, read-only by default and write only where a backend needs it.
- **Discovery can look like an attack.** Hence the allowlist, rate limits,
  and passive-first.
- **Vendors differ.** The first families are an owner decision; claims are
  per vendor and per profile, never "all switches".

**Migration.** None yet. The simulator is unchanged; importing an observed
model comes after discovery is evidenced.

**Evidence required before any of it is claimed.**
1. Discovery on a real multi-device lab in REF-VM — Linux bridges or OVS in
   standalone mode as switches, FRR as routers, real `lldpd` and `snmpd`,
   hosts in namespaces, ground truth known. Measured: device roles and links
   found, wrong and missed. Negative controls: a host announcing itself as a
   switch over LLDP; a device outside the allowlist that must not be probed.
2. Rehearsal accuracy on the same lab: predicted versus measured
   reachability after each action, including actions the rehearsal said
   would be refused.
3. Response on the same lab, end to end: time from finding to port blocked,
   bystanders unaffected, release at the deadline with the broker dead,
   protected scopes refused.

**Owner decisions.**
1. The autonomy tiers above: confirm or change where A ends.
2. Which device families come first (vendor, or open software such as FRR
   and Open vSwitch).
3. The deployment form for a real site: an appliance on a mirror port, the
   SDN controller, or both.

### ADR-072, amendment 1 · one product, two deployments · 2026-12-28

**Owner, same day:** it is multipurpose. Besides a company's network, it
must also run on a product server — the example is a server running LLMs —
monitor it and secure it.

**What already covers this.** The server case is Annulon's original scope
(ADR-027): the host agent observes processes and connections, the detector
judges egress against policy, and the broker applies narrow, time-bounded
restrictions with nftables. With the core unprivileged on Linux (ADR-067)
and the red team's results (RT-01, RT-02), that boundary is measured on two
kernels. Nothing in the amendment changes it.

**What an LLM server adds, to be designed and evidenced separately:**

| Threat | Signal the host already sees, or could |
|---|---|
| a tool-using model or agent, prompt-injected, reaching out to an attacker | outbound connection from the inference or agent process to a destination its policy does not allow |
| the model or agent spawning a shell or a downloader | a process start whose parent is the inference or agent process |
| model weights or fine-tuning data copied out | reads of the model directory by a process that is not the server, followed by large egress |
| the model API exposed beyond its intended network | a new listening socket on an all-interfaces address |
| the GPU hijacked (mining, an unknown job) | a GPU process that is not a known workload |

Response is the same as for any workload: restrict the offending process's
egress through the broker, never kill the model server by default, protected
scopes include the server's own management path.

**Evidence required.** A real model server on REF-VM (a small open model
behind its own HTTP API) and, as attacks, each row above performed against
it, with an independent prober and a negative control per row. Until then
every row is `NOT_RUN`.

**Deployment, one codebase.** The same core and broker run on a server
(host agent), on a network sensor or controller (the network side of this
ADR), or both; which detectors and backends load is configuration.

## ADR-073 · Device planning and attributed site reports · 2026-12-28

**Status.** Accepted for the local console. ADR-072 remains proposed for
collectors, rehearsal and enforcement.

**Problem and current approach.** The console models ports, forwarding and
traffic. It has no compute budget and local socket observations cannot tell
us which floor a server is on or which switch port it uses.

**Proposal.** Keep optional hardware and placement in the editable project,
outside the startup network configuration. Render the same ports and apply
the same command parser in Physical, Config and CLI. A placement test checks
whole replicas per card and runs the existing isolated HTTP experiment
separately from any inference. No execution of model files.

Use the existing opt-in network read path to accept a bounded, versioned
local report from an operator-selected collector. Show source, time, gaps,
role evidence, reciprocal port reports and service health separately from
the OS snapshot. Keep unknowns, disagreements and unavailable data visible.
No credentials, probes, automatic trust, live configuration or route from
reports into the broker or lab traffic commands.

**Benefits, costs and risks.** An integration can refresh a multi-floor
view without giving the console device access. The collector and its clock
remain trust assumptions. A report can be incomplete or wrong. Resource
budgets omit runtime overhead unless included by the planner.

**Migration and evidence.** Existing project files and launches without a
feed remain valid. Test conflicting, malformed, replaced and stale reports,
old file import, CLI equivalence, capacity limits and a cut virtual link.
Site deployment and inference require independent measurements.

**Amendment, 2026-12-28 (DISCOVERY-04): version 2.** The owner asked to see changes in
the console. Version 2 is version 1 plus `findings`, `findings_total`, `changes` and
`hosts_omitted`, all required. It comes from a collector that keeps scanning and
remembers. Version 1 is still read, and a single scan still writes it. An optional field
in version 1 was rejected: a console that ignored it would show a map with its warnings
silently missing. Consoles started before this change call version 2 invalid and must be
restarted. The new text is the collector's claim, limited to printable ASCII and escaped
by the page, and reaches nothing but the display.

### ADR-073 amendment · Automatic workstation view · 2026-12-28

**Problem.** The owner wants protection without logging into or contacting
other devices. A managed controller reader would require access the owner
does not have. A route alone may be a tunnel and an internet peer may
share no network with the workstation.

**Decision.** Use the existing network permission to show a live projection
of OS observations without a file dependency. Reuse the publisher's
gateway and cache rules. Mark connected socket peers within the local
interface prefix separately. Keep the optional published snapshot and
managed site reports independent. Never initiate traffic or infer a cable,
identity, client total or ownership from these observations.

Keep recent peer labels only in the open view, bounded by time, count and
gateway binding. Use a server-lifetime opaque scope for comparison. Clear
history on uncertainty. A changed binding merits review and carries no
authority to contain a device. Keep raw hardware identifiers out of the
response, history and logs. Existing file formats remain unchanged.

**Tradeoff and evidence.** A quiet or isolated device can be invisible.
Overlapping subnets and tunnels can give misleading prefix matches.
Exercise scope changes, partial reads, address filtering, expiry and
ordinary refresh. Accepted for local observations only.
