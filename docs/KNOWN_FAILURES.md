# KNOWN FAILURES

Rejected approaches and regressions to avoid repeating.

## Defects found while building the firewall (P0)

| ID | Defect | Why it mattered | Fix |
|---|---|---|---|
| KF-01 | `\b` word boundary fails after `_` | `SUDO_PASS="…"` — the actual credential in `simulate_attack.sh` — was not redacted | anchors changed to `(?<![A-Za-z0-9])` |
| KF-02 | `/` included in the entropy character class | masked whole file paths, destroying legitimate output | `/` and `.` excluded; require ≥3 character classes and non-identifier shape |
| KF-03 | `safe_exec` echoed the command line verbatim | a secret passed as an argument escaped output redaction | the command line is redacted like any other output |
| KF-04 | allowlist matched raw basenames | `sys.executable` is `python3.12`, so every local Python call was refused | version-suffix normalisation |

## Defects found while building memory (P1)

| ID | Defect | Fix |
|---|---|---|
| KF-05 | `_check_quota` measured usage before the metadata write, so a hand-computed boundary was off by one byte | boundary is now measured empirically in the test; store behaviour was correct |
| KF-06 | the lock file counts toward the storage quota, and its payload embedded `os.getpid()` and `time.time()` — both variable-width — so total usage jittered between runs and the quota boundary was nondeterministic (~30% flaky) | fixed-width lock payload; regression test asserts usage is stable across 20 lock cycles |

## Approaches rejected

- **SQLite for the journal** — see ADR-001.
- **Wall-clock cron purge** — forbidden. GC runs only inside a verified
  development checkpoint, never on a timer.
- **Catch-up deletion after an idle gap** — forbidden. A 40-day absence must
  not retire 40 days of memory.

## Legacy defect → Python requirement → regression test (P3+)

This is the conversion the owner mandated in place of repairing Java.

### KF-07 — reference equality for switch-port identity

- **Legacy**: `TopoloyUpdateChecker.Port.equals` compared boxed `Long`/`Short`
  with `!=`, i.e. by reference. Correct only inside Java's integer cache
  (−128..127). `hashCode` was value-based, so entries hashed to the right
  bucket and then failed the equality check. A lab using datapath ids 1, 2 and
  3 could never have exposed it.
- **Python requirement**: switch and port identity are frozen value types with
  equality and hashing over the full unsigned 64-bit space.
- **Regression test**:
  `tests/domain/test_identity.py::test_independently_constructed_dpids_are_equal_and_hash_alike`
  parametrised over 15 values including `0x0000AABBCCDDEEFF`, `2**63`,
  `2**64-1`, and both `127` and `128` to straddle the old cache boundary.
  Status: VERIFIED.

### KF-08 — `dataclass(frozen=True, slots=True)` reports the wrong error

- **Found**: while testing immutability. `slots=True` rebuilds the class, so
  the generated frozen `__setattr__` closes over a stale class reference.
  Assigning a *known* field raises `FrozenInstanceError`, but assigning an
  *unknown* attribute raises `TypeError: super(type, obj): obj must be an
  instance or subtype of type`. Protection holds; the error is misleading.
- **Fix**: declare `__slots__` manually, which restores a consistent
  `FrozenInstanceError`. That in turn broke pickling, because the default
  unpickling path uses `setattr`; a `_ValueObject` mixin restores state via
  `object.__setattr__`.
- **Regression tests**: `test_slots_prevent_attribute_injection`,
  `test_survives_a_pickle_round_trip`. Status: VERIFIED.

### KF-09 — broadcast frames returned before host learning

- **Legacy**: `processPacketInMessage` called `if (eth.isBroadcast()) return
  Command.CONTINUE;` *above* the host-learning branch, so ARP -- the primary
  way a host announces itself -- never populated `mac_port`.
- **Python requirement**: a broadcast frame is a first-class host observation.
  `HostObservation` carries `is_broadcast` as data rather than as a reason to
  discard the event.
- **Regression test**: `tests/domain/test_host.py::test_broadcast_arp_is_a_valid_observation`.
  Status: VERIFIED at the domain layer; the adapter-level guarantee lands in P5-OF-07.

### KF-10 — MAC treated as host identity

- **Legacy**: the host table was keyed on MAC alone, so one MAC at two ports
  collapsed into a single record -- which is precisely the state a location
  hijack creates, making the attack invisible to every layer above.
- **Python requirement**: `HostIdentity` pairs MAC with an explicit, coarse
  `confidence` *label* (never a number), and observations of one MAC at
  different ports remain distinct values.
- **Regression test**: `test_same_mac_at_two_ports_stays_distinguishable`,
  `test_confidence_is_a_label_not_a_number`. Status: VERIFIED.

### KF-11 — no clock abstraction, so no probe could ever time out

- **Legacy**: timeouts did not exist. `probedPorts` entries were created and
  never resolved, so the "no reply implies legitimate migration" branch was
  unreachable and the map grew without bound.
- **Python requirement**: time is injected. Elapsed-time decisions use a
  *monotonic* source so that an NTP step, VM migration or manual correction
  cannot un-expire a probe or expire a live one early; wall-clock time is used
  only for timestamps that evidence bundles must display.
- **Regression tests**: `tests/domain/test_clock.py::test_deadline_survives_a_wall_clock_step_backwards`
  and `::test_deadline_does_not_expire_early_on_a_wall_clock_jump_forward`.
  Status: VERIFIED.

### KF-12 — switch removal never reclaimed port state

- **Legacy**: `PortManager.switchRemoved` was an empty method with a `TODO`,
  so `port_list` and `mac_port` accumulated entries for the process lifetime.
  Combined with the unbounded `probedPorts`, three collections grew without
  limit -- a state-exhaustion surface reachable by anyone who could make
  switches connect and disconnect.
- **Python requirement**: `PortRegistry.remove_switch(dpid)` drops every port
  of a departed switch, and every collection has an explicit limit that
  *refuses* growth rather than evicting silently. Silent eviction would let
  an attacker flush a victim's record.
- **Regression tests**: `tests/topology/test_ports.py::test_removing_a_switch_reclaims_all_of_its_ports`,
  `::test_port_count_is_bounded_and_refuses_rather_than_evicting`. Status: VERIFIED.

### KF-13 — silent eviction would let an attacker erase the evidence

- **Found while designing the host table.** The obvious way to bound a host
  table is LRU eviction. That is wrong here: an attacker who can generate
  traffic from many MACs can force the eviction of a victim's record, and
  with it the prior location that makes their own move detectable.
- **Python requirement**: bounded collections *refuse* growth and say so.
  Capacity exhaustion becomes a visible operational condition rather than
  silent evidence loss.
- **Regression test**: `tests/hosts/test_table.py::test_host_count_is_bounded_and_refuses_rather_than_evicting`
  asserts the victim's record survives the refusal. Status: VERIFIED.

### KF-14 — pruning rule that hid ordinary relocation as multi-homing

- **Found by a failing test during P4-HOST-01.** `without_stale` always kept
  the primary location, which is correct for routine pruning but wrong when
  a *new* location is being added: a host that moved after the location TTL
  retained its stale old sighting and appeared concurrently multi-homed.
  Multi-homing is the hijack signal, so this would have produced false
  positives for entirely ordinary relocation.
- **Fix**: `keep_primary` distinguishes the two needs, and the non-empty
  invariant moved to `HostTable._store`, the single point where records enter
  the table.
- **Regression tests**: `::test_old_location_ages_out_and_the_move_becomes_plain`,
  `::test_a_stored_record_always_has_at_least_one_location`. Status: VERIFIED.

### KF-15 — probe replies could be forged by any on-segment attacker

- **Legacy**: the reply check compared source IP, source MAC and a hardcoded
  controller IP. Every one of those is forgeable by an attacker on the same
  segment, and there was no nonce at all. An attacker could therefore have
  *manufactured* a hijack verdict against a host that had legitimately moved.
- **Python requirement**: three independent checks must all pass -- a
  single-use unguessable nonce, the probed host's MAC, and the port the probe
  was actually sent to. An unmatched reply is not an error; it is simply not
  evidence.
- **Regression tests**: `tests/probes/test_manager.py::test_all_three_checks_are_required`,
  `::test_an_unknown_nonce_is_not_evidence`, and
  `tests/hosts/test_movement_scenarios.py::test_attack_forged_probe_reply_with_a_guessed_id_is_rejected`.
  Status: VERIFIED.

### KF-16 — lingering table entries made every relocation look multi-homed

- **Found by the P4 integration test, not by a unit test.** The host table
  retains a previous location until its TTL expires. The detector treated any
  `concurrent_locations > 1` as concurrent presence, so an entirely ordinary
  relocation inside the TTL window produced a `HOST_MULTI_LOCATION` finding.
  Multi-homing is a hijack signal, so this was a false-positive generator on
  the most common benign event in the system.
- **Distinction that fixes it**: a stale table entry is *bookkeeping*; a probe
  reply is *observation*. Multi-location is now reported only when validation
  did not establish that the host left -- `SUSPICIOUS_MOVE` or
  `INCONCLUSIVE`, never `MOVE_ACCEPTED`.
- **Regression tests**: `tests/detection/test_deterministic.py::test_benign_relocation_is_not_reported_as_multi_location`,
  `tests/integration/test_p4_pipeline.py::test_benign_relocation_emits_no_finding_at_all`.
  Status: VERIFIED.

### KF-17 — clearing state before reading it leaked every host on a departed switch

- **Found by an adapter test.** `on_switch_disconnected` called
  `ports.remove_switch()` *before* iterating that switch's ports to forget
  the hosts attached to them. The iteration therefore found nothing and every
  host survived its switch -- the same class of leak as KF-12, reintroduced
  by statement order in the very code written to fix it.
- **Fix**: capture the port list before clearing the registry.
- **Lesson recorded**: a cleanup path needs a test that asserts what is *gone*,
  not only that the call was made.
- **Regression test**: `tests/adapter/test_contract_and_controller.py::test_disconnect_does_not_leak_hosts_on_multiple_ports`.
  Status: VERIFIED.

### KF-18 — ICMP type compared against a code field

- **Legacy**: `icmp.getIcmpCode() == ICMP.ECHO_REPLY`, where `ECHO_REPLY` is
  a *type* constant equal to `0x0`. Echo request, TTL-exceeded and
  destination-unreachable all carry code 0, so every one of them would have
  satisfied the probe-reply test.
- **Python requirement**: `ParsedFrame.is_icmp_echo_reply` checks the ICMP
  *type*, and the correlation test additionally requires a nonce, the probed
  host's MAC and the probed port (KF-15).
- **Regression test**: `tests/adapter/test_normalize.py::test_the_legacy_icmp_confusion_cannot_recur`
  asserts all three of those messages fail the check while carrying code 0.
  Status: VERIFIED.

### KF-19 — the lab is driven by root account access keys (HIGH, unresolved)

- **Found during P6-LAB-01 preflight.** `sts:GetCallerIdentity` returns a
  **root** principal. Root access keys cannot be scoped, cannot be constrained
  by a permission boundary, and cannot be contained after a leak without
  closing the account. This contradicts the project's own contract, which
  requires least-privilege IAM and short-lived credentials.
- **Status**: MITIGATED, not closed (2026-09-20). Normal operation now runs on
  temporary STS credentials from `sdnguard-lab-role`, reached through an IAM
  user whose only permission is to assume it (ADR-023). Root keys are still
  **active**; deactivating them is an owner action that must not be automated.
  See `ROOT_KEY_REPLACEMENT_READY` in CURRENT_STATE.md for the exact steps.
- **Recommendation**: create an IAM principal scoped to EC2, CloudFormation
  and SSM in `ap-south-1`, switch to it, and **delete the root access keys**.
- **Carried into**: P11-AWS-02, which cannot honestly be called complete while
  the lab runs on root credentials.

### KF-20 — a denial probe that never reached IAM authorization

- **Found while verifying the new credential.** The probe
  `ec2:RunInstances --region us-east-1` with a fake AMI id was reported as
  "NOT DENIED - PRIVILEGE TOO BROAD". The policy was correct; EC2 validates
  the AMI identifier before evaluating IAM, so the call failed with
  `InvalidAMIID.Malformed` and the region condition was never exercised.
- **Why it matters**: the error is symmetric. The same probe could as easily
  have been counted as a pass, asserting a least-privilege property that was
  never tested -- the same species of error as the legacy project's
  tautological detection.
- **Fix**: denial probes now have three outcomes, with *inconclusive* never
  counting as a pass, and region-scoped probes carry a positive control that
  proves they reach authorization (ADR-024).
- **Regression evidence**: `verify_credentials.sh` reports
  `19 expected, 0 unexpected, 0 inconclusive`, with
  `ec2:CreateSecurityGroup --dry-run` returning `DryRunOperation` in
  ap-south-1 and `UnauthorizedOperation` in us-east-1. Status: VERIFIED.

### KF-21 — two OpenFlow listeners raced for port 6653

- **Found on first real controller start.** The launcher spawned
  `OpenFlowController()` while `AppManager.instantiate_apps()` had already
  started os_ken's `OFPHandler`, whose `start()` spawns one. The loser raised
  inside an eventlet timer.
- **Why it mattered**: harmless noise on that run, but it would have masked a
  genuine bind failure, which is exactly the condition KF-22 turned out to be.
- **Fix**: let the framework own the listener. Regression: the experiment
  runner asserts exactly one listener and aborts otherwise.

### KF-22 — the controller never terminated, voiding the next experiment

- **Found by the experiment runner's own abort guard.** `--seconds 45` left a
  controller alive at 231 seconds, still holding port 6653. The next
  controller's bind failed silently, OVS logged `Connection refused`, and the
  run produced an **empty** event journal.
- **Why this is the most serious defect so far**: an empty run is
  indistinguishable from "nothing was detected". A negative control that
  silently failed to start would have *passed* -- manufacturing exactly the
  tautological result this project exists to avoid.
- **Root cause**: returning from `main()` does not end the process; os_ken
  leaves greenthreads and a hub running. SIGTERM set the stop flag, the loop
  broke, and the interpreter stayed up.
- **Fix**: explicit `manager.close()` then `os._exit(0)`; escalating
  TERM-then-KILL in the runner; and the runner now waits for a **normalised
  `switch_connected` event** before running any scenario, aborting if it never
  arrives. Status: VERIFIED -- the guard caught this defect in practice.

### KF-23 — a merge gate was skipped (process failure, not code)

- **What happened.** `feat/p6-openflow-01-osken-adapter` was merged into
  `main` while `test_the_whole_p4_core_imports_no_openflow_library` was
  failing. Three separate guards scan for framework imports; adding
  `adapter/osken.py` required updating all three, and only two were updated.
  The full suite was run, the failure was visible in its output, and the merge
  proceeded anyway.
- **Why it matters more than the one-line fix.** The explicit rule is "do not
  skip a failed merge gate merely to reach the next task". Reporting a green
  suite when it was red is the same category of error as the legacy project's
  tautological detection, committed by the process rather than the code.
- **Code fix**: the P4 guard now enumerates the core packages explicitly
  rather than scanning the whole tree, because the P4 claim is about the core
  and `adapter/` is the framework boundary by design. A companion test asserts
  the package list matches the directory tree, so a new package cannot quietly
  escape the guard.
- **Process fix**: the suite result must be read before the merge command is
  issued, not in the same command. Three overlapping guards with different
  scopes was itself the trap -- each now states what it covers and why.
- **Now enforced in code** (ADR-031). `tools/merge_gate.py` refuses any
  non-PASS required check, decides from exit status and a JUnit artifact
  rather than text, and binds evidence to a commit. The regression test
  reproduces the exact KF-23 shape and drives a real merge attempt.
- Status: code VERIFIED; process failure now VERIFIED as mechanically blocked.

### KF-25 — the gate trusted its own artifact's eligibility flag

- **Found by the gate's own tests during V2-GOV-01.** `validate()` read the
  stored `merge_eligible` boolean instead of re-deriving eligibility from the
  per-check statuses. A producer bug -- or a hand-edited artifact -- could
  therefore assert its own merge eligibility, which is the whole property the
  gate exists to provide.
- **Fix**: producer and validator share one `evaluate()` function, and a
  disagreement between the artifact's boolean and its own checks is itself a
  refusal. Regression: `test_a_forged_merge_eligible_flag_is_ignored`.
  Status: VERIFIED.

### KF-24 — the redactor masked branch names, then leaked an AWS secret shape

- **Found while reading the V2 architecture document.** Long hyphenated branch
  names such as `feat/v2-response-01-privileged-broker` are high-entropy and
  mixed-class, so the entropy rule masked them and made the milestone table
  unreadable. The same family as KF-02, which fixed `/` but not `-`.
- **Then the fix regressed the other way.** Widening the identifier rule to
  accept mixed case let `wJalrXUtnFEMI_K7MDENG_bPxRfiCYEXAMPLEKEY` -- the
  canonical AWS secret example -- through as an "identifier". Fixing
  over-redaction created under-redaction of a real secret shape.
- **Discriminator**: a slug is single-case with separators; a secret is
  mixed-case and high-entropy. Both directions now have tests, because only
  testing the direction you just fixed is how the second bug was introduced.
- Status: VERIFIED, 89 firewall tests.

### Known limitation — prose over-redaction

The `assigned_secret` rule matches a secret-ish word followed by a value, so
ordinary prose like "credential theft" and "signature checks" is masked when
reading documents. This is the safe direction and the meaning stays
recoverable from context, so it is recorded rather than fixed; tightening it
risks the KF-24 regression again.

### KF-26 — the event decoder crashed on a malformed array field

- **Found by fuzzing during V2-CORE-01.** A payload whose `entity_refs` was a
  JSON object rather than an array reached an unguarded slice and raised
  `KeyError` out of the decoder. At a trust boundary the answer to malformed
  input is a rejection; an exception escaping into the caller is a crash the
  agent cannot afford.
- **Fix**: `_as_list` coerces and bounds any list-shaped field before use.
- **Regression**: `test_a_non_list_entity_refs_field_is_rejected_not_a_crash`
  plus 6000 fuzz cases across random and structurally-valid-but-mutated
  payloads. Status: VERIFIED.

### KF-27 — a diamond ancestry was rejected as a cycle

- **Found by the evidence-model tests.** The cycle check used a single
  visited set across the whole traversal, so a node reachable by two paths --
  E4 derived from E2 and E3, both derived from E1 -- was reported as a cycle.
- **Why it mattered**: that shape is not an edge case, it is the ordinary
  structure of correlated evidence, and it is precisely the structure this
  model exists to represent. The check would have rejected the main case.
- **Fix**: depth-first with an explicit path set; only a node repeating on
  the current path is a cycle. Regression: `test_a_diamond_is_not_a_cycle`
  and `test_a_diamond_ancestry_resolves_to_one_root`. Status: VERIFIED.

### KF-28 — the deployment shipped a hand-kept package list

- **Found when the sensor experiment failed with `No module named 'annulon'`.**
  `deploy.sh` copied `development/src/sdnguard` by name, so it silently
  stopped shipping the full source the day a second package appeared.
- **Fix**: iterate every package under `development/src`. A hand-kept list is
  a defect waiting for the next addition.

### KF-29 — the payload outgrew the SSM inline limit

- The base64 transfer exceeded SSM's 97 KB cap once `annulon` was included.
  Rather than add an S3 bucket and its IAM grant, the transfer is chunked and
  the reassembled tarball is checksum-verified before extraction -- a
  truncated chunk would otherwise surface later as a confusing import error.

### KF-30 — `cp -R dir/` flattened both packages into one directory

- The trailing slash copies a directory's *contents*. Both packages landed
  directly in `src/`, so neither was importable. Trivial, and it cost a
  deployment cycle; noted because the failure mode was a confusing
  `ModuleNotFoundError` rather than an obvious copy error.

### KF-31 — two names for one predicate drifted apart

- **Found immediately by a test when liveness was added.** `collection_complete`
  and `trustworthy_absence` answered the same question through separate
  implementations. Liveness was wired into one and not the other, so a sensor
  *proven dead by its own probe* still reported that its silence was
  meaningful -- exactly the property the probe exists to deny.
- **Fix**: one implementation, the other delegates. Two names are kept
  because a detector and an operator ask the question differently, but there
  is now only one answer.
- **General lesson recorded**: duplicated predicates do not stay equal. When
  a safety property has two accessors, one must call the other.

### KF-32 — the entropy rule treated keyword arguments as secrets

- **Found by `tools/verify_all.py` on its first run**, which is the whole
  argument for periodic whole-system re-verification: the defect had been
  sitting in a shipped, tested module and no existing test looked for it.
- `=` was in the entropy candidate class, so `default_factory=CollectionQuality`
  matched as one 33-character high-entropy token. `=` is only ever *trailing*
  base64 padding, so it now appears only in that position. `Title_Snake_Case`
  doc anchors needed their own rule, discriminated from a mixed-case secret
  by each segment being capital-then-lowercase -- `wJalrXUtnFEMI_K7MDENG`
  has capitals *inside* a segment and is still redacted.
- **Regression**: both directions tested, as KF-24 taught.

### KF-33 — the privileged-action guard confused `re.compile` with `compile`

- **Found on the guard's first run.** It applied the forbidden-builtin list to
  attribute calls as well as bare names, so every module containing a regex
  failed. A guard that fires on ordinary code gets weakened or ignored, which
  would have been the real damage.
- **Fix**: bare `Name` calls are checked against the builtin denylist;
  attribute calls only against process and privilege primitives.

### KF-34 — the redactor read prose as a secret assignment and blocked memory writes

- **Found while recording owner rules.** A memory checkpoint describing
  "peer-credential auth via LOCAL_PEERCRED" was refused as
  `MEMORY_FORBIDDEN_CONTENT: probable secret material (assigned_secret)`.
- **Cause**: the assignment rule accepted bare whitespace as an assignment
  operator (`(?P<sep>\s*[:=]\s*|\s+)`), so any sentence containing
  `credential`, `token`, `key`, `secret` or `auth` followed by a four-letter
  word became a HIGH finding. `credential auth` parsed as `credential = auth`.
- **Why it mattered even though it fails closed.** No data leaked — the store
  refused the write. But durable record-keeping is itself a safety property
  here, and a redactor that blocks legitimate records is one that gets
  bypassed. A guard that fires on ordinary prose does not stay enabled.
- **Fix**: a whitespace-separated value is treated as prose when it is a
  plain alphabetic word of at most 15 characters and the name carries no
  command-line flag marker. `=` and `:` separators are unchanged, flags
  (`--password hunter2`) still match, and long all-alphabetic values stay
  suspicious because a real passphrase can be all letters.
- **Second defect during the fix**: the first flag-marker pattern matched the
  hyphen *inside* `peer-credential`, so the prose case was still treated as
  `-credential <value>`. The flag marker now requires a non-alphanumeric
  character before the dash. Both directions are tested.

### KF-35 — three RSA private keys are committed, and the secret check could not see them

- **Found while preparing to publish the archive branch.** A filename scan of
  `legacy/java-topoguard-research` returned `clab-sdn-simple/.tls/ca/ca.key`,
  `clab-sdn-complex/.tls/ca/ca.key` and `clab-win-test-lab/.tls/ca/ca.key`,
  each beginning `-----BEGIN RSA PRIVATE KEY-----`.
- **They are already public.** The same blobs are present in `origin/main`,
  which is a public GitHub repository, introduced by commit `bea42bf`. They
  are removed from the tip of the current `main` tree but remain in history.
  Publishing the archive branch therefore discloses nothing new; the
  disclosure already happened.
- **Why `committed_secrets` missed them.** That check filters to text source
  extensions (`.py`, `.sh`, `.yaml`, …) before scanning. A `.key` or `.pem`
  file is skipped entirely — the guard against committed secrets could not
  see the most secret-shaped files in the repository.
- **Fix**: a separate `key_material` check in `tools/verify_all.py` scans
  *every* tracked file for private-key headers with no extension filter, and
  reports the path without ever printing the body. Allowances live in
  `EXPECTED_KEY_MATERIAL` and a stale one is reported.
- **Assessed impact: LOW, but the keys must be treated as compromised.** They
  are Containerlab-generated CA keys for ephemeral local lab TLS. They sign
  certificates only for throwaway lab containers, and grant no access to AWS,
  to any host, or to any production system. Containerlab regenerates them per
  deployment, so nothing depends on them.
- **OWNER_ACTION_REQUIRED**: purging them from history rewrites a published
  public branch and cannot be done unilaterally. See `docs/CURRENT_STATE.md`.

### KF-36 — the broker allowed privileged actions built from coerced garbage

Four defects, all found by the V2-SAFE-02 fuzz suite, all of which produced
an **ALLOW** rather than a crash. Each was a case of the decoder being
helpful where it should have been strict.

- **`str()` coercion laundered wrong types.** `ActionRequest.from_dict` read
  every text field through `str(raw.get(field, ""))`. A JSON `null` reason
  became the string `"None"` — non-empty, under the length cap, and
  therefore an acceptable justification for a privileged action. An integer
  `request_id` of `9223372036854775808` became a string that matched the id
  pattern and was allowed. Fixed with `_require_str`/`_require_int`, which
  refuse a wrong type instead of reinterpreting it.
- **`True` passed as schema version 1.** `bool` is a subclass of `int` in
  Python, so `raw.get("schema_version") != SCHEMA_VERSION` was false for
  `true`. `_require_int` rejects `bool` explicitly.
- **A blank reason was accepted.** `if not self.reason` passes for `" "`.
  An action with no stated reason is unauditable, which defeats the point of
  recording one. Now `reason.strip()` must be non-empty, and control
  characters are refused in `reason` and `policy_version` alike: a newline in
  a field that lands in an audit record is a log-forging primitive.
- **`policy_version` was unbounded.** Every other recorded string had a cap.
  Now 64 characters.
- **`json` accepted `NaN` and `Infinity`.** Non-standard tokens Python's
  decoder allows by default. Nothing in the contract can represent them, and
  a float that compares false against itself has no place in a privileged
  decision. `read_message` now passes `parse_constant` and rejects them.

The common lesson is that every one of these was a *coercion*, not a missing
check. The checks were present and were being handed values that had already
been reshaped into acceptable form.

Three test defects were found in the same pass and are worth recording so
they are not reintroduced: a cap-sized message deadlocked a socketpair
because the send was not on its own thread; reusing one `request_id` across
fuzz cases made replay protection look like a contract failure; and low
active-action ceilings in the fuzz fixture denied everything after the
fourth case for an unrelated reason, hiding the property under test.

### KF-37 — `nft` text output can be forged by the data it describes

- **Found while choosing how to read rule ownership.** A rule comment
  containing a double quote makes `nft -a list` render ambiguously:
  `comment "annulon;a=a-1;evil" ; rm -rf /"`. Anything parsing that text
  could be steered by the comment it is trying to classify — a crafted
  comment could make a foreign rule look Annulon-owned, or hide an owned one.
- **Fix**: ownership is read exclusively from `nft -j list`, where the
  comment is a JSON string field and round-trips verbatim. Commands are
  likewise written through `nft -j -f -` from a structure built of typed
  values, so nft's own grammar never sees Annulon data. Verified: the same
  hostile comment round-trips through JSON unchanged.
- **Generalised** (doctrine §51): the bug family is *a tool's human-readable
  output being used as a machine interface*. Any other place that parses CLI
  text where a structured mode exists is now suspect.

### KF-38 — an IPv4-scoped rule does not restrict IPv6

- **Found by the bypass experiment**, not by reasoning about the code. Under
  a rule matching `meta skuid 1500` and an IPv4 destination, an IPv6
  connection from the same uid stayed `OPEN`.
- **Why it matters**: "egress restricted" would have been a false claim. An
  attacker reaching a dual-stack destination is unaffected by the v4 rule.
- **Measured contrast**: an *unscoped* rule (no destination match) in the
  `inet` family does cover both families — the same v6 probe timed out.
- **Fix**: `Coverage` (`ipv4_only` / `ipv6_only` / `all_families`) is computed
  per action and reported on every enforcement result, with
  `is_complete_egress` false for a single-family rule. The capability is now
  named *IPv4 egress restriction* where that is what it is. Full dual-family
  destination scoping is not yet implemented and is `NOT_RUN`.

### KF-39 — the bypass harness measured the wrong process's socket

- **Nearly produced a false finding.** The "established connection" probe
  opened its socket in the experiment's own root process, which
  `meta skuid 1500` never matches. It reported that a pre-existing
  connection survived containment — which would have been a serious gap, and
  was entirely an artefact of the harness.
- **Corrected**: the connection is now opened and resumed by a subprocess
  running as the target uid. Re-measured, the established connection is
  **blocked** (`TimeoutError`), so the drop does apply to existing flows.
- **Also fixed in the same pass**: the forked-child probe's output was lost
  because `os._exit` skips flushing, so a measured path silently reported
  nothing. Both `fork` and `exec` are now observed blocked.
- **Doctrine §11 in practice**: the harness must measure the thing the claim
  is about. This one was measuring a different identity entirely, and it
  failed in the direction that invents a defect rather than hiding one —
  which is the safer direction, but still a defect in the evidence chain.

### KF-41 — the mutation tester corrupted a concurrent test run

- **Found while running mutation testing in the background.** Four unrelated
  `test_nftables_backend.py` tests failed in a full-suite run and passed in
  isolation. The cause was not in the tests: a mutation run was holding
  `verification.py` rewritten on disk at that moment, so the suite imported
  mutated source.
- **Why it is a real defect, not a usage mistake.** A tool that rewrites
  source in place while other processes may import it produces failures that
  point at the wrong code. The cost is paid by whoever debugs the next
  mysterious failure — and under this project's own doctrine, a flaky
  security test blocks its claim, so a tool that manufactures flakiness
  attacks the evidence chain directly.
- **Fix**: an exclusive lock file refuses a second concurrent run with an
  explanation; `atexit` and SIGINT/SIGTERM handlers restore the original
  source even when the run is killed. Previously, interrupting a run left
  mutated source on disk indefinitely.
- **Generalised** (doctrine §51): the family is *test infrastructure that
  mutates shared state other processes depend on*. Also applies to the lab
  scripts, which now use their own nftables table and their own container
  network for the same reason.
- **Recurrence in V2-HOST-04E, and the real fix.** The lock stopped a second
  *mutation* run but nothing stopped an ordinary `pytest` invocation, and a
  full-suite run started while a mutation was applied reported **21 unrelated
  failures** that passed on a re-run. The advisory rule in `AGENTS.md` did
  not prevent it — the same shape as KF-46, where a generalised rule lived in
  a document while the defect lived in new code. A repository `conftest.py`
  now refuses any test run while the lock is held, unless it carries the
  environment marker `tools/mutate.py` sets for its own pytest subprocesses.
  Silent corruption became a loud refusal, which is what the rule should have
  been in the first place.

### KF-40 — a target uid had several spellings, including non-ASCII digits

- **Found by the compromised-core suite**, in the policy-confusion cases the
  doctrine requires (§25).
- **The defect**: a `service_uid` identifier was validated with
  `str.isdigit()` and converted with `int()`. Both accept Arabic-Indic
  (`١٥٠٠`), Devanagari (`१५००`) and fullwidth
  (`１５００`) digits, so those strings resolved to uid 1500 and were
  authorized. Leading zeros (`01500`) gave the same uid a second spelling.
- **Was it exploitable?** Not directly, and the suite says so rather than
  overstating it. Both the permitted-uid check and the protected-uid check
  go through `.uid`, so they agreed with each other: a protected uid written
  in confusables was still protected. The danger is structural — one
  identity with several representations is how a future check that compares
  *strings* comes to disagree with one that compares *numbers*, and the
  journal recorded a spelling that the installed rule did not use.
- **Fix**: a `service_uid` identifier must match `^(0|[1-9][0-9]{0,9})$` —
  canonical ASCII decimal, no sign, no padding, no Unicode digit variants —
  and must be within the kernel's uid range. `Target.uid` no longer
  re-derives a number from anything that merely looks like one.
- **The test proves the threat is real** before asserting the fix: it
  verifies that those confusable strings genuinely satisfy `isdigit()` and
  convert to 1500. Without that, refusing them would be trivially safe and
  the test would be theatre.
- **Generalised** (doctrine §51): the family is *validating a value with one
  function and using it with another*. `isdigit`/`int`, `strip`/`==`,
  `lower`/`in` and normalisation before comparison are all the same shape.

### KF-42 — every authorization limit was tested inside its range, never at it

- **Found by mutation testing**, which is the only reason it was found at
  all: the suite was green, and stayed green with the checks altered.
- **The pattern**: `request age`, `clock skew`, `rate limit`, `active-action
  ceiling`, `TTL`, `policy max_ttl`, `replay-cache size` and the `rate
  window` were each exercised well inside their range and well outside it,
  and never *at* the boundary. Flipping `>` to `>=` — the classic off-by-one
  that turns "exceeds the limit" into "is at the limit" — changed
  authorization semantics in every one of those places with no test failing.
- **The worst instance**: `if ttl > MAX_TTL` in `BrokerPolicy.load`. Mutated
  to `>=`, a policy at exactly the contract ceiling becomes unloadable — and
  an unloadable policy denies everything, so this is a silent, total
  containment outage. Nothing detected it.
- **A second pattern**: guards that never fired. Deleting the
  `permitted_target_kinds` check survived because only one `TargetKind`
  exists and it is permitted by default, so the guard was never exercised.
  The same was true of most of `contract.py`'s type guards, which the JSON
  decode path can never reach — they exist for programmatic misuse, and
  nothing constructed those objects wrongly on purpose.
- **Fix**: `test_authorization_boundaries.py` and `test_contract_guards.py`
  cover before / exact / after for every limit, and construct every type
  incorrectly on purpose. Results: `contract.py` 0 survivors of 91,
  `nftables.py` 0 of 72, `policy.py` 1 of 48 (verified equivalent —
  `ip_network(None)` raises, so the `except` returns the same value).
- **Generalised** (doctrine §51): the family is *a limit whose boundary is
  never the test input*, and *a guard that no test can reach*. Both are
  invisible to coverage tools, because the line executes either way.

### KF-43 — `$` in a validation regex accepted a trailing newline

- **Found by the network contract's own adversarial suite**, before shipping,
  which is the first time in this project a defect of this family has been
  caught at that stage rather than after.
- **The defect**: `re.compile(r"^[\x20-\x7e]{1,64}$")` looks like it forbids
  control characters, and does — except that Python's `$` also matches
  immediately *before* a trailing newline. `"worker\n"` passed validation.
  The same pattern let `"obs-1\n"` through as an observation id.
- **Why it matters**: both fields reach logs and audit records. A newline in
  an identity field is a log-forging primitive, which is exactly the hazard
  `reason` and `policy_version` were hardened against in KF-36. The guard was
  present and looked correct.
- **Fix**: `\A...\Z` throughout, which has no newline exemption. Both fields
  are also type-checked before the regex, because `re.match(None)` raises
  `TypeError` rather than the contract's own error, and the decoder above
  catches only the contract error.
- **Generalised** (doctrine §51): the family is *an anchor that does not mean
  what it appears to mean*. KF-01 was `\b` failing after an underscore; this
  is `$` admitting a newline. Every validation regex in the repository is now
  suspect until checked, and `fullmatch` or `\A...\Z` is the standard.

### KF-44 — closing the trace pipe from another thread deadlocked the sensor

- **Found by the sensor hanging** in its first live run: the container sat
  for minutes producing nothing, with the main thread parked in
  `futex_wait_queue`.
- **Cause**: the reader iterated a buffered file object over `trace_pipe`,
  which blocks until an event arrives. `stop()` then called `close()` from
  another thread. In CPython, `io.BufferedReader.close()` acquires the same
  internal lock the blocked `read()` is holding, so shutdown waited forever
  for a read that was waiting for traffic that had stopped.
- **Why it matters beyond a hang**: a sensor that cannot be stopped cannot be
  restarted, and the shutdown path runs during exactly the incident where
  restarting matters. It also silently defeats liveness checks, which would
  see a thread that is alive and conclude health.
- **Fix**: a raw non-blocking descriptor with `select` and a 0.2 s timeout,
  so the reader wakes on its own and observes the stop flag. `stop()` joins
  the thread *before* closing, because the reader owns the descriptor while
  it runs. Partial reads are buffered, since a read can land mid-line and
  parsing the fragment would discard a real event while counting it unparsed.
- **Generalised** (doctrine §51): the family is *closing or mutating a
  blocking resource from a thread that does not own it*. KF-41 was the
  mutation tool rewriting source another process was importing; this is the
  same shape at a smaller scale.

### KF-45 — the connect syscall tracepoint cannot say what was connected to

- **Found while explaining a discrepancy**: the sensor counted 9 connect
  attempts where the workload had made 5. Consistently four extra, every run.
- **Cause**: `sys_enter_connect` fires for *every* address family. The four
  extras were AF_UNIX connects made by the Python interpreter during startup.
  Worse, tracefs renders the syscall's argument as a pointer
  (`uservaddr: ffffda4bd498`), not as an address — so the entry event cannot
  supply the destination, the port, or even the address family. A sensor
  built on it alone would report "a connection to somewhere" and count local
  socket activity as network activity.
- **Root cause**, stated plainly: the syscall tracepoint has the right
  *process* context and the wrong *content*; the socket tracepoint has the
  right content and, at ESTABLISHED, the wrong process context.
- **Fix — the design inverted.** The primary process-attributed event is now
  `inet_sock_set_state` on the `TCP_CLOSE -> TCP_SYN_SENT` transition, which
  is IP-only by construction, carries `saddr`, `daddr`, `sport`, `dport`,
  `family`, `protocol` and the v6 forms, and runs in task context. Measured:
  **35 of 35 task-context transitions carried the correct PID.** The syscall
  pair is kept for the outcome errno and for attempts that never reach
  SYN_SENT, correlated by pid and time rather than treated as authoritative.
- **What this changes about the claim**: the capability is
  process-attributed *IP* connection observation. Local socket activity is
  not counted as network activity, which it would have been.

### KF-46 — the network parser converted non-ASCII digits into a real port

- **Found by the 04E adversarial suite**, in the family the doctrine's §51
  rule said to look for: KF-40 was `str.isdigit()` plus `int()` accepting
  Arabic-Indic, Devanagari and fullwidth digits in a *uid*, and the same pair
  was used for a *port* in a parser written afterwards.
- **The defect**: `raw_port.isdigit()` then `int(raw_port)` turned
  `dport=١٥٠٠` into port 1500. A destination expressible in several
  spellings defeats any policy that compares ports as text, and lets one
  logical destination present as two observations or two as one.
- **Fix**: `\A(0|[1-9][0-9]{0,4})\Z` — canonical ASCII decimal, no padding,
  no sign, in range by construction. The test proves the confusables really
  do convert to 1500 before asserting they are refused, so it is not
  theatre.
- **The lesson is about process, not about digits.** Generalising KF-40 into
  a rule was correct and still did not prevent the recurrence, because the
  rule lived in a document while the defect lived in a new parser. The
  durable fix is that a *test* now encodes the family, in both the privileged
  contract and the network contract.

### KF-47 — a connect attempt was recognised from the destination state alone

- **Found by the same suite**, by deleting the `oldstate` field.
- **The defect**: the normaliser matched `newstate == "TCP_SYN_SENT"` and
  ignored `oldstate`. ADR-053 declares the primary semantic to be the
  *transition* `TCP_CLOSE -> TCP_SYN_SENT`; the implementation accepted any
  event whose destination state was SYN_SENT, including a line carrying no
  `oldstate` at all. A malformed or partial line therefore produced a
  confident connect attempt.
- **Fix**: both halves of the transition are required, so the code now means
  what the ADR says. Events that do not match are counted as ignored rather
  than silently dropped.
- **Severity**: low in practice — SYN_SENT is reached from CLOSE in normal
  operation — but it is precisely the "stronger statement than the evidence
  supports" shape 04E exists to find, and it made a missing field
  indistinguishable from a complete one.

### KF-48 — an anomalous positive connect return was upgraded to ESTABLISHED

- **Found by mutation testing in 04E**, not by any hand-written case.
- **The defect**: tracefs prints syscall returns unsigned, so the normaliser
  folded large values to a signed errno and then did
  `if value > 0: value = 0  # a success return, not an errno`. But
  `connect()` returns 0 or a negative errno and **never** a positive value.
  A small positive return — which the kernel is not supposed to produce —
  was therefore rewritten to zero and classified `ESTABLISHED`.
- **Why it matters**: this is the exact shape 04E exists to find. An
  unexplained value was converted into the strongest possible claim, rather
  than the weakest. Anything that could make the field anomalous — a parser
  change, a different tracefs format, a truncated line reassembled wrongly —
  would have produced confident "connection established" records.
- **Fix**: a positive return is left alone and maps to `OTHER_ERROR`:
  unexplained, which is what it is. Zero still means established, and that
  positive control is tested so the fix cannot degrade into refusing
  everything.
- **Generalised** (doctrine §51): the family is *a normalisation step that
  rewrites an out-of-range value into an in-range one*. Coercion upward is
  always the dangerous direction; the same shape produced KF-36's
  `str(None) -> "None"` and KF-46's non-ASCII digits.

### KF-49 — attribution was resolved too late to attribute anything

- **Found by the first full-chain run**, which stopped honestly rather than
  guessing: the detector produced no supported finding.
- **Measured**: the sensor observed all 12 connection attempts and recorded
  the correct pid, but resolution ran as a batch afterwards and `/proc`
  found the process gone for **11 of the 12**. Zero observations could be
  bound to a workload.
- **Root cause**: enrichment was a *stage* rather than part of the pump. A
  short-lived workload exits in well under the time between batches.
- **Fix**: resolution happens inside the drain loop, so the gap between the
  event and the `/proc` read is milliseconds rather than seconds — which is
  what a continuously draining agent does anyway.
- **Residual, stated rather than closed**: a process that connects and exits
  inside one drain interval is still unattributable. That is the strongest
  argument for `NETWORK_TELEMETRY_EBPF`, which captures `start_boottime`
  in-kernel at event time and removes the race at source. Still NOT_RUN.

### KF-50 — the full chain was aimed at a destination the broker protects

- **Found on the second run**: the chain reached the broker and was denied
  `destination_protected`.
- **Cause**: the experiment's services were on `127.0.0.1`, and `127.0.0.0/8`
  is protected because the broker's own IPC and health checks run over it.
- **Not a product defect** — the safety property working exactly as designed
  against a badly aimed experiment. Recorded because the failure mode is
  instructive: a containment capability that cannot be demonstrated against
  loopback is a *feature*, and an experiment that quietly removed the
  protection to get a green result would have destroyed the evidence.
- **Fix in the experiment**: a non-loopback host address, which is also what
  real egress looks like.

### KF-51 — enforcement was coarser than the detection that justified it

- **Found by the benign-continuity requirement**, which is the only reason it
  surfaced: the containment worked, and took out traffic it should not have.
- **Measured**: the workload's prohibited service and its permitted service
  shared an address and differed only by port. The backend matched
  `ip daddr` alone, so restricting the destination blocked **both** —
  `workload_to_permitted: TimeoutError` while the detector's rule was about
  one port.
- **Why it matters more than it looks**: a containment that breaks
  legitimate traffic is one an operator turns off, and then nothing is
  contained at all. Granularity mismatch between detection and enforcement
  is a route to that outcome.
- **Fix**: an optional `destination_port` carried through contract ->
  proposal -> nftables, with the contract refusing a port without an address
  (a port alone would restrict that service everywhere, which is not a
  narrowing anyone can reason about). Verified: forbidden service blocked,
  permitted service on the same address stays reachable throughout.

### KF-52 — an evidence artifact misnamed the platform it ran on

- **Found on the first reference run.** The full chain executed on Ubuntu
  24.04 on EC2, x86_64, and produced an artifact whose `environment.profile`
  read `docker-desktop-linux-vm`.
- **Cause**: the profile was a hard-coded string in the experiment rather
  than something derived from the machine.
- **Why this is serious rather than cosmetic**: the entire value of a
  reference profile is that results are *not* transferable between
  platforms. An artifact that names the wrong one is an assurance case built
  on a false premise, and it would have been read as a second development
  result rather than the reference validation it actually was.
- **Fix**: the profile is derived — `linuxkit` in the kernel release gives
  `REF-DEV`, an `-aws` release or a hypervisor UUID gives
  `REF-HOST/ubuntu-ec2-<arch>`, anything else is `unclassified`. The
  distribution string is recorded alongside it.
- **Generalised**: any field in an evidence artifact that describes the
  environment must be *measured at run time*, never asserted in source. The
  same argument the project already applies to security claims applies to
  the metadata that scopes them.

### KF-53 — the deploy transfer stopped shipping new experiments

- **Found when the reference run had nothing to run.** `deploy.sh` copied
  `development/infra/lab/*.py`, and every experiment written since V2-SAFE-03
  lives in `development/infra/local/`. The reference host received the old
  lab scripts and none of the current ones.
- **Exactly the KF-28 family**, which was about a hand-kept *package* list.
  The fix then generalised over `development/src/*/`; the experiment list was
  left specific and silently rotted the moment a second directory appeared.
- **Fix**: the payload now iterates every directory under
  `development/infra/` except `aws/` (templates, not code).
- **The lesson that keeps recurring**: generalising one instance of a defect
  is not the same as generalising the *shape*. Both KF-28 and this are "a
  transfer enumerated by hand", and fixing one did not fix the other.

### KF-54 — a commit reached `main` without passing the merge gate

- **Found by the gate itself, indirectly.** A later run reported
  `current_state_updated: CURRENT_STATE.md unchanged` for a file that had
  visibly been updated. The update had been committed to `main` directly,
  because a `git checkout main` earlier in the same command chain meant the
  following `git add`/`git commit` ran on the wrong branch.
- **Why it matters more than the one commit.** The merge gate is an
  executable check that runs *on a branch*. Nothing stopped work landing
  straight on `main` and skipping every check it performs — the full suite,
  the framework guards, the firewall tests, the checkpoint, the ownership
  release. The governance rule existed in `AGENTS.md` and was enforced by
  habit.
- **Fix**: `tools/verify_all.py` gained `main_history`, which lists
  first-parent non-merge commits since the discipline began and fails on any
  that is not an explicitly pinned allowance. `--first-parent` matters: a
  plain `--no-merges` also lists every commit that arrived *through* a merge,
  which is the normal case.
- **The offending commit was left in place.** Rewriting history to hide a
  governance failure would be a worse act than the failure, and the content
  was a correct documentation update. It is pinned in
  `MAIN_DIRECT_COMMIT_ALLOWANCES` with its reason, so the record shows what
  happened rather than concealing it.
- **Generalised** (doctrine §51): the family is *a control that only runs
  where somebody remembers to invoke it*. The same shape produced KF-23 (a
  branch merged with a red guard, before the gate was executable) and KF-41
  (a rule in a document that a concurrent process ignored).

### KF-55 — the protected destinations were IPv4-only while IPv6 containment worked

- **Found while closing `SAFE-IPV6-01`.** The moment IPv6 enforcement was
  verified, the protection list became a gap rather than a limitation:
  `::1`, the AWS IPv6 metadata endpoint `fd00:ec2::254`, link-local
  `fe80::/10` and v4-mapped forms such as `::ffff:127.0.0.1` were all
  containable.
- **Why it was latent, not new.** The list was written when only IPv4 could
  be enforced, so an unprotected v6 address could not be restricted anyway.
  Adding the capability turned a harmless omission into a way to cut a
  workload off from its own management path — the exact failure
  `ProtectedScopes` exists to prevent.
- **Fix**: the v6 equivalents are protected, and a v4-mapped v6 address is
  unmapped before comparison so it inherits the v4 protection. Only a
  host-sized mapped address is unmapped; a wider prefix that merely overlaps
  the mapped range is not equivalent to any single v4 network, and treating
  it as one would be a guess.
- **Generalised** (doctrine §51): the family is *a protection scoped to the
  capabilities that existed when it was written*. Adding a capability must
  include re-reading every guard that constrains it, because a guard silently
  becomes partial rather than failing.

### KF-56 — a gate check that could not pass, and failed closed

- **Found while completing the single-branch migration (ADR-059).** The gate
  reported `current_state_updated: FAIL` on the very commit that introduced
  ADR-059 — a commit whose diff plainly contains `docs/CURRENT_STATE.md`.
- **Cause.** The check diffed `merge-base main HEAD`..HEAD. That is correct
  while work happens on a branch, and degenerate once HEAD *is* main: the
  merge base of main and itself is HEAD, so the range was `HEAD..HEAD` —
  empty for every commit that has ever existed. The check could not pass on
  any input.
- **Why it survived.** `tests/tools/test_merge_gate.py` asserted
  `check_state_updated(None).status == FAIL` on a feature branch, and
  nothing anywhere asserted that the check could reach `PASS`. A test that
  only ever confirms the failing direction cannot distinguish "correctly
  rejects" from "rejects everything". Every other test in that file either
  drove one check in isolation or wrote synthetic statuses through
  `write_gate()`, so the real checks were never once asked whether a
  correctly-prepared commit on main could satisfy them.
- **Why failing closed made it worse, not safer.** A check that always fails
  produces no pressure to fix it; it produces pressure to waive it. The
  waiver (`--waive-current-state`) already existed, so the cheap response to
  this defect was to pass the flag forever and call the gate green.
- **Fix**: the range is `HEAD^1..HEAD` — the commit being gated. A parentless
  commit is `INCONCLUSIVE`, which is not in `MERGEABLE`, so it blocks rather
  than passing by default. Two tests now assert both directions on main, and
  `test_every_git_derived_check_can_come_out_non_blocking_on_main` runs every
  git-derived check for real against a commit prepared to satisfy all of them.
- **Generalised** (doctrine §51): the family is *a predicate that goes
  degenerate when the model around it changes*. Both halves are defects — a
  check that cannot fail proves nothing, and a check that cannot pass is
  indistinguishable from one that is merely strict. Every check needs a test
  in the direction that is supposed to succeed, and changing the model
  underneath a check means re-deriving its inputs, not just re-reading its
  logic. ADR-059 changed what `HEAD` means relative to `main`; this check
  read git through an assumption that change invalidated.

### KF-57 — the repository-wide verifier trusted the gate record's self-assessment

- **Found while auditing the single-branch model.** `verify_all.py`'s
  `check_main_tip_gated` decided whether main's tip was gated by reading
  `merge_eligible` out of `memory/runtime/gate/main.json`.
- **Cause.** `merge_gate.validate()` deliberately refuses to trust that
  field, re-deriving eligibility from the per-check statuses through
  `Gate.evaluate` — "the single place merge eligibility is decided, used by
  both the producer and the validator so they cannot drift apart" — and
  `test_a_forged_merge_eligible_flag_is_ignored` holds it to that. A third
  reader was added in the single-branch migration and did not get the memo.
  `check_main_tip_gated` had no tests of any kind.
- **Impact.** Editing one boolean in a gitignored file was sufficient to make
  the repository-wide verifier declare main's tip gated with a failing suite
  in the record. Under ADR-059 that artifact is the whole of main's integrity
  claim, so its weakest reader set the real bar. Demonstrated: a record with
  `full_suite: FAIL` and `merge_eligible: true` was accepted as `OK`.
- **Fix**: `check_main_tip_gated` calls `Gate.evaluate` on the stored checks,
  validates `schema_version`, and reports `FAIL` when the record disagrees
  with its own checks. Six tests cover it, including the forged flag, a
  deleted check entry, a forged `NOT_APPLICABLE` on a check that may not have
  one, staleness, and an unknown schema version.
- **Generalised** (doctrine §51): the family is *a second reader of a
  trust-boundary artifact that re-implements the decision instead of calling
  it*. A security decision needs exactly one implementation, and every new
  consumer of a signed, gated or otherwise authoritative artifact must be
  checked against the strictest existing reader — not against the format.
  The format was followed here; the decision procedure was not.

### KF-58 — the rollback restriction did not apply when no target was recorded

- **Found auditing the supply chain**, by asking what `--allow-rollback` does
  on a host that has never been upgraded.
- **The intent.** `manifest.py` states it plainly: "an attacker who cannot
  forge a signature can still serve an older signed release, so a downgrade
  is refused unless it is this one", and `_ROLLBACK_TARGETS` exists so "a
  rollback can only go to the version that release explicitly named".
- **The code.** `if expected is not None and manifest.version != expected:`
  — when `expected` is `None` the condition is False, so the restriction was
  skipped entirely and verification fell through to
  `"signature, hash and version accepted"`. An unknown target permitted
  *any* validly signed older release rather than none.
- **Why it was reachable, not theoretical.** `_ROLLBACK_TARGETS` is in-memory
  module state, empty in every fresh process. `install()` populates it only
  under `if state.version and state.rollback_to:`, and `rollback_to` is
  written from the *previous* version — so a first install leaves it `None`.
  A freshly installed host was precisely the unrestricted case, which is also
  the host least likely to be noticed rolling backwards.
- **Evidence**: demonstrated with real Ed25519 signatures. Installed 1.1 with
  `rollback_to=None`, served a validly signed 0.1 with `allow_rollback=True`:
  `ACCEPTED`, reason `"signature, hash and version accepted"`. The negative
  control — the same downgrade with `rollback_to="1.0"` recorded — was
  refused with `"rollback permitted only to 1.0, not 0.1"`, so the mechanism
  worked whenever it was consulted. It was a fail-open default, not a missing
  feature.
- **Fix**: an absent rollback target is now a refusal in its own right,
  stating that an unknown target cannot authorise an arbitrary older release.
  Two tests cover it, with the `allow_rollback=False` path as the control so
  the refusal cannot be attributed to downgrades being refused outright.
- **Generalised** (doctrine §51): the family is *a security restriction whose
  "unknown" case is permission*. A lookup that returns `None` for "no policy
  recorded" must mean refuse, never allow; and a test that always establishes
  the precondition never learns what happens without it. Both existing
  rollback tests registered a target first.

### KF-59 — `str.isdigit()` is not `int()`-parseable, and versions were unvalidated

- **Found in the same audit**, reading `_compare` adversarially.
- **Two defects, one root cause.** `_compare` classified a version segment as
  numeric with `piece.isdigit()`, then called `int(piece)`:
  - `isdigit()` is True for `²` and `⑨`, which `int()` **rejects**, so
    `_compare` raised `ValueError` instead of ordering the versions — a crash
    in a security decision path rather than a refusal. Reachable from the
    local install state, which is not signed.
  - `isdigit()` is also True for non-ASCII *decimal* digits, which `int()`
    **accepts**: `1.٩` compared numerically equal to `1.9` while being a
    different string. A version is read two ways — `_compare` numerically,
    the rollback check with `manifest.version != expected` as a string — and
    those two views disagreed. `_rollback_target` is a dict keyed by the
    version string, so a homoglyph version also missed the lookup, which
    before KF-58's fix meant unrestricted rollback.
- **The deeper gap**: `from_dict` validated `artifact_sha256` as lowercase
  hex and `artifact_bytes` as a positive non-bool integer, but `version` and
  `rollback_to` were accepted as any non-empty string.
- **Fix**: `_VERSION = re.compile(r"\A[0-9A-Za-z][0-9A-Za-z.+-]*\Z")` applied
  to both fields at the parse boundary, so a version that two comparisons
  would read differently never reaches either. `_compare` now tests
  `isdecimal() and isascii()` and orders rather than raising. Non-numeric
  segments still order as text, so `1.0-rc1` remains a version.
- **Generalised** (doctrine §51): the family is *a validating predicate that
  is not the one the consumer applies*. `isdigit()`/`int()`, `isdecimal()`/
  `int()`, `str()`/`len()` on surrogates — wherever a guard and the operation
  it guards use different notions of validity, the gap between them is the
  bug. The guard must be the consumer's own predicate, or stricter. This is
  the same shape as KF-36's coercion defects and KF-43's `$`-versus-`\Z`:
  a check that is *nearly* the right check.

### KF-60 — deleting one unsigned local file disabled downgrade protection

- **Found auditing the supply chain**, by asking what the downgrade check
  compares against when the install state is missing or damaged.
- **The mechanism.** `verify_manifest` guards the whole downgrade comparison
  with `if installed_version is not None:`. `InstallState.load` mapped every
  failure — missing file, empty file, truncated JSON, a JSON array, a dict
  whose `version` was `null` — onto `InstallState()`, whose `version` is
  `None`. "No state is a first install, not a failure" was the stated
  intent, and it made *absent* and *unreadable* the same answer.
- **Impact.** An attacker who can serve an old signed release — the exact
  adversary `manifest.py` names — and can delete or corrupt one unsigned
  local file gets the downgrade check skipped entirely. No signature is
  forged; the check simply never runs.
- **Evidence**, with the intact state as the control:

  | install state | result |
  |---|---|
  | intact (`version: "1.1"`) | REFUSED — "refusing to downgrade from 1.1 to 0.1" |
  | file absent | **ACCEPTED** |
  | file empty | **ACCEPTED** |
  | truncated JSON | **ACCEPTED** |
  | a JSON array | **ACCEPTED** |
  | `{"version": null}` | **ACCEPTED** |
  | `version` a float / bool / list | **crash** — `AttributeError: 'float' object has no attribute 'split'` |

- **Fix**: `load` now distinguishes the three cases. A missing file returns
  `None`; a file that exists and cannot be believed raises
  `InstallStateError`; a file recording no version is in the second category,
  because `install()` only ever writes a concrete one. `install()` refuses on
  a damaged state rather than treating it as a clean host, and a genuinely
  new host is affirmed explicitly with `first_install` — a deleted state file
  is indistinguishable from a new host, so the operator says which it is.
  Types are validated against the same version grammar the manifest uses, so
  the crash is a refusal. All six acceptances are now refusals, and the
  legitimate paths — first install, upgrade, rollback to the named target,
  reinstall — were re-checked and still work.
- **Generalised** (doctrine §51): the family is *a security check that is
  skipped when its input is missing, where the input is attacker-reachable*.
  `if x is not None:` around a comparison is a conditional security control,
  and the condition belongs to whoever can delete the file. Related to KF-58:
  both are "unknown means allow". The project's own maxim already covers it —
  absence is not innocence — and it had not been applied to the installer's
  own state.

### KF-61 — the check ADR-059 rests on could not fail, and CI skipped the release suite

- **Found by an adversarial audit of the single-branch model**, then
  confirmed by execution. Two defects with one shape.
- **`main_tip_gated` could not fail.** It returned `WARN` both when no gate
  record existed and when the record named an earlier commit, and
  `verify_all.main()` computes its exit status from `FAIL` alone — so an
  ungated tip exited 0. AGENTS.md, ADR-059 and CURRENT_STATE all state that
  this check *fails* when the tip has no passing record naming it; no code
  path produced that. It is the only executable expression of the guarantee
  ADR-059 traded the branch model for.
- **It is worse in CI than locally.** `memory/runtime/` is gitignored
  deliberately, so that a gate result cannot be committed or hand-edited
  into history. No clone can have one. CI ran `verify_all.py` on every push,
  where the record is *necessarily* absent, so the check was permanently
  `WARN` there — unable to pass and unable to fail, the degenerate-predicate
  family of KF-56, on the mechanism the whole model depends on. The workflow
  comment claimed "a green gate and a green CI mean the same thing."
- **And CI never ran the release tests.** CI installed `pytest` alone.
  `development/tests/supply/test_release_manifest.py` carries a module-level
  `skipif(not signing_available())`, so without `cryptography` all **55**
  tests — the entire signed install, update, downgrade and rollback path,
  including the KF-58 and KF-59 regressions — skipped, and the build went
  green. Reproduced in a clean venv containing only pytest:
  `55 skipped in 0.05s`.
- **Fix**: absent and stale are both `FAIL`. A fourth status, `N/A`, is
  reported — and named individually in the summary — for a check whose
  evidence is unavailable *by construction*, and CI passes
  `--no-local-evidence` so it states that rather than warning. CI installs
  the `verify` extra, runs with `-ra` so skips are visible, and asserts the
  backend directly, because a skip cannot be seen in an exit code. The same
  assertion is a `signature_backend` check in `verify_all`.
- **The honest residue**: CI *cannot* verify that main's tip was gated, and
  no change here alters that. ADR-059's enforcement is local-only. That is
  now stated in the workflow, in the check's docstring and in ADR-059, rather
  than being implied to work everywhere.
- **Generalised** (doctrine §51): two families, both already named and both
  recurring here. First, *a status that does not affect the outcome is not a
  check* — WARN for a condition the documentation calls a failure is a
  documented guarantee with no enforcement behind it. Second, *a skipped test
  is NOT_RUN and must never be read as PASS*; a suite guarded by an optional
  dependency silently stops existing when the dependency is absent, so the
  skip condition must be asserted separately from the suite. The audit also
  caught a test written in this same session —
  `test_verify_all_warns_when_the_record_names_an_earlier_commit` — that
  pinned the observed WARN rather than the documented FAIL. Writing the test
  from the code instead of from the contract is how a defect acquires
  coverage that protects it.

### KF-62 — the JSON depth limit ran after the parser had already recursed

- **Found by the audit, confirmed by execution.** `ipc.read_message` checked
  nesting depth with `_check_depth(payload)` — on the *parsed* object.
- **Cause.** `json.loads` recurses as it parses, so a sufficiently nested
  message raises `RecursionError` *inside the parser*, before the depth
  check exists to run. `RecursionError` derives from `RuntimeError`, so it
  matched neither `read_message`'s
  `except (json.JSONDecodeError, UnicodeDecodeError, ValueError)` nor the
  server loop's `except ipc.IpcError` — the latter sitting directly above a
  comment promising "a decode failure is answered, not crashed on".
- **Reachability, measured.** `MAX_MESSAGE_BYTES` is 65536 and array nesting
  costs one byte per level, so 20000 levels is 40000 bytes — well inside the
  cap. Measured: depth 1000 and 5000 parse and are refused correctly; depth
  20000 and 32768 raise `RecursionError` that escapes. A caller the broker
  accepts can therefore stop the privileged broker with a message the depth
  limit was written to refuse, using less than two thirds of the size limit.
- **Impact.** Denial of containment, not privilege escalation. The broker is
  the component that applies and expires restrictions; a compromised core is
  explicitly inside the threat model, and "must not yield arbitrary
  privileged execution" is intact. But the core being able to silence the
  broker by sending it 40 KB is a real loss of the property the broker
  exists to provide.
- **Fix**: depth is rejected by scanning the raw text before parsing, in one
  pass that cannot recurse and that tracks string literals and their escapes
  so brackets inside values are not counted as structure. `RecursionError`
  is also caught at the parse site, and the server loop's handler around
  `read_message` is deliberately broad, because the component holding the
  privilege must not stop running over something its reader did not expect.
- **Generalised** (doctrine §51): the family is *a limit enforced after the
  operation it was meant to bound*. A size, depth, count or time limit
  checked on the result of the work has already paid for the work. The guard
  must run on the untrusted input, in a form that cannot itself be made
  expensive. Related in shape to KF-59: the check was nearly right and sat
  one step too late rather than one predicate off.

### KF-63 — a sensor attested completeness over a window it knew had a hole

- **Found by the audit, confirmed by reading and by test.** The tracefs
  sensor's `health()` returned
  `attests_completeness = running and loss.lossless and not reader_error`,
  while reporting `unparsed_lines` in the same dictionary and leaving it out
  of the boolean. The docstring two lines above said the field "is false
  whenever anything was lost".
- **Impact.** An event lost because its line could not be parsed — or a line
  dropped for exceeding the 1 MiB line cap — did not disturb the
  attestation. The sensor reported a complete, attested observation over a
  window it had itself recorded as incomplete, and `degraded_reasons` did
  not mention it either. This is the A2 "truthful observation" claim's core
  property, and the project's own maxim is that degraded observation must
  never read as security success.
- **Why the obvious fix would have been wrong.** `_unparsed` conflated two
  different things. `parse_trace_line` returns `None` for tracefs' own
  header comments and blank lines as well as for unrecognised event lines,
  and tracefs emits headers in normal operation — so simply including
  `_unparsed` in the attestation would have made it permanently false. That
  is the other half of KF-56: a check that cannot pass is no better than one
  that cannot fail, and it would have been "fixed" by being ignored.
- **Fix**: `is_ignorable_trace_line` separates the two. A blank line or a
  `#` header is not a loss and is no longer counted; anything else that
  fails to parse is a line that should have been an event, is counted, and
  now both clears `attests_completeness` and appears in `degraded_reasons`.
  `CPU:n [LOST n EVENTS]` is deliberately on the counted side — that is the
  kernel reporting a drop. Tests assert both directions.
- **Generalised** (doctrine §51): the family is *a completeness claim
  computed from a subset of the known failure modes*. Every counter a
  component keeps because something went wrong belongs in the predicate that
  claims nothing went wrong, and if including one would make the predicate
  always false, the counter is measuring two different things and needs
  splitting — not excluding. The giveaway here was structural: the excluded
  counter was being printed one line above the boolean that ignored it.

### KF-64 — the broadest containment request bypassed the protection the narrow one hit

- **Found by the audit, confirmed by execution.** Two defects in
  `BrokerPolicy`, both in the privileged-response boundary.
- **The inversion.** The protected-destination check read
  `if request.destination_cidr is not None and
  self.protected.covers_destination(...)`. An unscoped request — no
  destination at all — skipped it. `require_destination_scope` defaults to
  **False**, so nothing else caught it either. Measured on the default
  policy:

  | requested destination | decision |
  |---|---|
  | `169.254.169.254/32` | denied `DESTINATION_PROTECTED` |
  | `127.0.0.1/32` | denied `DESTINATION_PROTECTED` |
  | `fd00:ec2::254/128` | denied `DESTINATION_PROTECTED` |
  | `10.0.0.5/32` | allowed |
  | *(none — restrict all egress)* | **allowed** |

  The unscoped request subsumes all three denials. The narrow action aimed
  at the metadata endpoint was refused; the broad one that cuts off the
  metadata endpoint *and everything else* was permitted. The enforcer offers
  no escape: it installs drop rules into a chain with `policy accept` and
  carves nothing out, so no total block spares those addresses.
- **The loader drift.** `BrokerPolicy.load`'s fallback for
  `protected_destinations` was the hand-written literal
  `["169.254.169.254/32", "127.0.0.0/8"]`, while `ProtectedScopes` carries
  five entries. Any policy file omitting the key loaded without the three
  IPv6 protections — `covers_destination("fd00:ec2::254/128")` returned
  `False` — reintroducing KF-55 through the loader after it had been fixed
  in the dataclass.
- **Fix**: an unscoped egress restriction is denied `DESTINATION_PROTECTED`
  whenever any destination is protected, which is the same reasoning the
  contract already applies to a port without an address ("not a narrowing
  anyone can reason about"). The loader's fallbacks now come from a single
  `ProtectedScopes()` instance instead of a copy. A scoped request at an
  unprotected address is still allowed, asserted as a control.
- **Consequence, stated**: whole-egress containment is unavailable while any
  destination is protected. That is what protecting them means.
- **Generalised** (doctrine §51): two families. *A guard whose scope is
  narrower than the thing it guards* — a check conditioned on the request
  being specific, when the dangerous case is the unspecific one; the test
  for any allowlist or denylist check is whether the empty or absent
  selector is handled, because that is usually the broadest request. And
  *a default copied rather than referenced*, which is how KF-55's fix was
  undone: two spellings of the same list drift, and the one in the loader
  is the one that runs in production.

### KF-65 — the shipped agent's attribution was labelled as though a guard had run

- **Found by the audit, confirmed by reading the delivery path.**
- **The chain is not wired.** `WorkloadResolver.resolve` upgrades an
  observation to `AttributionConfidence.CORRELATED` whenever the `/proc`
  read succeeds. The pid-reuse guard above it compares a recorded start
  time against the live one — but `annulon-agent` constructs the resolver
  and no process table, and `normalize.py` never captures `start_ticks`
  (zero occurrences), so in the shipped path `recorded` is always `None`,
  the guard never fires, and every still-alive pid was upgraded anyway.
- **Why the label is wrong, specifically.** The enum defines `CORRELATED` as
  "the PID was resolved against a process table", and
  `sufficient_for_workload_attribution` is true for it and false for
  `PID_ONLY`. So an unchecked pid — one that may have been reused between
  the event and the `/proc` read — was carrying a finding about a specific
  workload. The stats compounded it: unverified resolutions were counted in
  `resolved`, so the counter reported the resolver working.
- **The claim rested on the harness.** `LIVE_PROCESS_ATTRIBUTION` was
  `SUPPORTED` on the strength of "40 of 40 on REF-DEV", measured by
  `development/infra/local/fullchain_experiment.py`, which builds a
  `ProcessTable` and feeds it with direct `note_start()` calls. It does not
  use the real netlink connector either, and `annulon-agent` uses neither.
  All three components exist and are separately evidenced —
  `collectors/proc_connector.py` has its own tests and physical runs — but
  connector → table → resolver has never been run as one chain outside the
  harness.
- **Why no test caught it.** Every resolver test passes
  `expected_start_ticks` explicitly, so all of them exercise the harness
  configuration. There is no `test_attribution.py`; the resolver the shipped
  agent runs was tested only through the detector's tests, and never in the
  configuration the agent actually builds.
- **Fix**: `CORRELATED` is assigned only when the guard ran; otherwise
  `PID_ONLY`. `resolved_unverified` is counted apart from `resolved`. The
  agent reports an `attribution_tier` every turn saying plainly that no
  process table is wired. The capability is now `NOT_RUN` with the harness
  provenance stated. Three tests cover the shipped configuration, with the
  verified case as the control so the downgrade cannot become universal.
- **Not fixed here**: the wiring itself. Doing it needs the netlink
  connector in the agent's loop and a REF-HOST run to evidence it; writing
  it on a machine that cannot execute netlink and calling the capability
  restored would be the same defect in the other direction. Recorded as the
  next task.
- **Generalised** (doctrine §51): the family is *a confidence label assigned
  from the success of a lookup rather than from the evidence the label
  names*. Every enum value that means "we checked X" must be unreachable
  along a path where X was not checked, and the way to find these is to ask
  which configuration the tests construct versus which one the entry point
  constructs. Here they differed, and only the entry point ships.

### KF-66 — the cost check queried one region out of eighteen

- **Found while answering a question about AWS credits**, not by a test:
  `check_cloud` had no tests at all, which is how three defects fit into
  fourteen lines (KF-66, KF-67, KF-68).
- **The defect.** `base = ["aws", "--profile", "sdnguard", "--region",
  "ap-south-1"]` was shared by every query, so `aws_instances` and
  `aws_volumes` described one region and reported on the account. An
  instance running in any of the other seventeen enabled regions was
  reported as `OK — 0 instance(s) not terminated`.
- **Why it mattered here specifically.** $271.07 of $280 in promotional
  credit was consumed, $248.21 of it EC2 compute — instances left running,
  not experiments. The check whose entire purpose is noticing that was
  blind to 94% of the account while printing `OK`.
- **Evidence.** A test double for the `aws` CLI reporting three instances
  and four volumes in `us-east-1`: the old code returned
  `OK  aws_instances  0 instance(s) not terminated`.
- **Fix**: the enabled-region list is asked for (`ec2 describe-regions`,
  deliberately *not* `--all-regions`) and every region is queried. Regions
  holding something are named individually in the detail.
- **Found while fixing it, by running it.** `--all-regions` lists regions
  the account has not opted into. Those cannot hold a billable resource,
  and a query against one blocks until the timeout rather than erroring —
  the first live run died with `TimeoutExpired` on `me-south-1`, which
  would have aborted every remaining check in the verifier. Both are now
  handled: enabled regions only, and a timeout is recorded as an
  unqueryable region rather than propagating.
- **Also found by running it, and not fixed here.** The `sdnguard` role is
  authorized for `ec2:DescribeInstances` in `ap-south-1` only, so the
  profile the verifier uses *structurally cannot* audit the account. The
  old check concealed this by only ever asking the one region it was
  permitted to ask. This is now a FAIL marked `EXTERNAL_ACTION_REQUIRED`
  naming the IAM change needed; the account-wide sweep that found the
  account clean used the root default credentials, not this profile, and
  that distinction is the finding.
- **Generalised** (doctrine §52): the family is *a check whose scope is
  narrower than the claim in its own output*. A query pinned to one region,
  one host, one interface or one address family, reporting in the language
  of "the account", "the host" or "all traffic". KF-55 was the same family
  for IPv4-only protections. The test is to ask what the check would have
  to query to earn the noun in its message, then make it query that or
  narrow the noun.

### KF-67 — a failed query was read as a count of zero

- **The defect.** `check_cloud` discarded the exit code of every `aws`
  call. The status came from `out.strip() in ("0", "")`, so a call that
  failed with no output produced `OK` and the detail `? instance(s) not
  terminated` — the check printed a literal question mark where the count
  belongs and called it a pass.
- **Why it survived.** A real failing `aws` invocation writes to stderr,
  and `_run` concatenates stderr into `out`, so the usual failure happened
  to land on `WARN`. The guard was the error text, not the code: a failure
  killed by a signal, OOMed, or wrapped by something that swallows stderr
  returns no output and passes.
- **Evidence.** A double exiting 255 with no output:
  `OK  aws_instances  ? instance(s) not terminated`.
- **Fix**: the exit code is checked; a non-numeric payload on exit 0 is
  also refused, because exit 0 carrying `None` means the query changed
  shape rather than that the answer is zero. An unqueryable region makes
  the whole check FAIL rather than contributing 0 to a sum, since 0 from a
  region that errored is indistinguishable from a region that is empty.
- **Generalised**: this is the KF-56 family — *a predicate that cannot
  reach one of its two outcomes*, here "I could not look" collapsing into
  "there is nothing there". Absence of an answer must never share a code
  path with an answer of zero. Fourth instance of this family (KF-56,
  KF-61, KF-63, KF-67); it is now the most common defect shape in this
  repository.

### KF-68 — the credential check inspected the one profile that was healthy

- **The defect.** `aws_credential_type` ran `sts get-caller-identity
  --profile sdnguard` and passed when the ARN contained `assumed-role`. It
  does, correctly — that profile is a temporary session. Meanwhile this
  machine's *default* credential chain resolves to
  `arn:aws:iam::…:root`: account-root long-lived access keys (KF-19),
  usable by any process on the machine, held by everything that does not
  name a profile. The one tool whose job is surfacing blockers could not
  see the largest standing one.
- **Why it survived.** The check asked a question it could already answer
  favourably. Reading the code is what resolved the apparent contradiction
  between `aws_credential_type: temporary session` and
  `sts get-caller-identity` returning `:root` on the same machine.
- **Fix**: `aws_default_credentials` is a separate check that asks the
  default chain, with `AWS_PROFILE` explicitly unset so it cannot be
  answered by a profile nobody named. Root → FAIL naming KF-19,
  long-lived non-root → WARN, no identity at all → OK (the desired state),
  temporary session → OK. The two checks must disagree when the machine is
  in this state, and a test pins that.
- **Not fixed here**: the keys themselves. Rotating and deleting account
  root access keys requires the account owner.
- **Generalised**: the family is *a security check scoped to the
  configuration the project controls, reporting on the environment the
  project runs in*. Asking "is our profile safe" and printing "credentials
  are temporary". For every such check, enumerate the other ways the same
  capability can be obtained — here, the default chain, an instance
  profile, and an environment variable — and either check them or say
  which ones are out of scope.

## Defects found triaging the audit backlog (2026-12-04)

Five confirmed from the `docs/AUDIT_BACKLOG.md` rows, each reproduced by
execution with a negative control before any fix. Two of them were each
other's cause.

### KF-69 — blocked-path screening was case-sensitive on a case-insensitive filesystem

- **Audit row 22**, confirmed by execution.
- **The defect.** `_any_match` used `fnmatch.fnmatch`, which is
  case-sensitive on POSIX, against caller-supplied paths. So the gateway
  refused `secrets/ca.key` and **allowed** `SECRETS/ca.key`.
- **Why that is a disclosure, not a cosmetic miss.** macOS's default APFS
  is case-insensitive. `open("SECRETS/ca.key")` returns the bytes of
  `secrets/ca.key`. The gateway was therefore serving the exact files the
  policy names, through a spelling the policy did not recognise — on the
  Tier 1 development platform, which AGENTS.md makes first-class.
- **Evidence.** Measured before the fix: `SECRETS/key.txt`,
  `Secrets/Key.txt`, `PATENT/a.md`, `lab.PEM`, `lab.Pem`, `ID_RSA`,
  `.SSH/id`, `datasets/PRIVATE/a` — all ALLOWED. Their lowercase spellings
  were all refused. Eight of twelve probes bypassed the boundary.
- **Why some variants did not.** `captures/x.PCAP` and `.AWS/credentials`
  were refused, each by a *different* pattern that happened to match in
  lowercase. Partial coverage by coincidence is what made this hard to
  notice: the bypass was not uniform.
- **Fix**: both path and patterns are `casefold()`ed and matched with
  `fnmatchcase`. Folded unconditionally rather than probing the
  filesystem — these are denylist patterns, so folding on a case-sensitive
  filesystem can only refuse an unprotected path with a protected
  spelling, while not folding discloses a protected file. Those costs are
  not comparable, and the behaviour must not depend on which machine the
  gateway runs on.
- **Generalised**: the family is *a security comparison performed in a
  namespace more precise than the one the resource actually lives in*.
  Case here; elsewhere Unicode normalisation, trailing dots and spaces,
  symlinks, `..` segments, and percent-encoding. Any denylist compared
  against a caller-supplied string needs the comparison done in the
  namespace the kernel will resolve, not the one the string is written in.

### KF-70 — a literal secret containing a dot was treated as a code reference

- **Audit row 50**, confirmed by execution.
- **The defect.** `_NOT_A_LITERAL`'s last alternative was
  `[A-Za-z_][A-Za-z0-9_]*[.(][A-Za-z0-9_.()\[\]'"]*` — an identifier, then
  a dot or paren, then any run of word characters, dots and parens.
  Matching it means "this is a reference to a secret, not the secret", so
  the value is left **unredacted**.
- **Evidence.** `AWS_SECRET = wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY` was
  masked. The same credential written
  `wJalr.UtnFEMI.K7MDENG.bPxRfiCYEXAMPLEKEY` was passed through
  completely. So was `password = Correct.Horse.Battery.Staple.99`. One
  character defeated the rule.
- **Fix**: every dot-separated segment must satisfy `_IDENTIFIERISH`, the
  pattern that already exists to tell a slug from a mixed-case secret, and
  the de-dotted value must not itself look high-entropy. `K7MDENG` fails
  the first (capitals and a digit with no separator); `self.config.value`
  passes both. Quoted values are literals by construction and never get
  the exemption.
- **Two regressions this caused, caught by the existing tests.**
  `password = os.environ["PW"]` — the value arrives truncated at `]`, so
  stripping quote characters from both ends made a non-quoted value
  compare as quoted; and `self.auth_token = get_token()` — a bare call has
  no dot, so requiring one rejected it. Both are now explicit: quoting is
  tested by matching delimiters, and a reference needs a dot *or* a call.
- **Generalised**: this is the KF-24 family — *a heuristic exemption whose
  pattern is broader than the thing it means to exempt*. An exemption in a
  redactor fails open by definition, so its pattern must be the narrowest
  description of the safe case, never a convenient superset. The test is
  to take the canonical secret and ask what single character makes it
  match the exemption.

### KF-71 — ordinary prose using a colon was a HIGH finding

- **Audit row 51**, confirmed by execution.
- **The defect.** KF-34 exempted prose from the `assigned_secret` rule,
  but only when the separator was whitespace. A colon stayed a hard
  assignment, so *"The auth: boundary is the load-bearing property"* was a
  HIGH finding and the memory store refused the whole record — the same
  failure KF-34 fixed, in the one separator it did not cover.
- **Fix**: a colon-separated value is exempt when it is a single short
  alphabetic word **and** the sentence continues after it with two or more
  further words. Deliberately narrower than the whitespace exemption,
  because a colon is a real assignment in YAML: a config line ends at its
  value, so `password: hunter2` and `password: swordfish` are both still
  masked, verified as negative controls.
- **Residual risk, stated rather than hidden**: an unquoted YAML scalar
  that is a short alphabetic word followed by two or more words —
  `password: correct horse battery` — is exempted and passes through. That
  shape is not covered, and the entropy rule does not reach it either.

### KF-72 — a keyword at end of line consumed the next line as its value

- **Found while fixing KF-73**, not in the audit.
- **The defect.** `_SECRET_NAME`'s separator alternative was `\s+`, which
  matches a newline. So Python's bare `pass` statement was read as an
  assignment whose value was the first token of the *following* line. No
  syntax assigns across a line break without a separator.
- **Impact.** Noise, not disclosure — but noise is what caused KF-73. Of
  26 files the committed-secrets check flagged on re-admitting the rule,
  this one defect accounted for the largest share.
- **Fix**: the bare-whitespace branch is `[ \t]+`. The `[:=]` branch may
  still cross a newline, because `password:\n  value` is real YAML.
- **Also narrowed here**: bare `pass` is the Python statement and a shell
  counter far more often than a credential name (`pass=$((pass+1))`,
  `did not pass: ...`), so it now needs a flag or a quoted value to count.
  `password`, `passwd` and `passphrase` are untouched.
- **A regression this caused, caught by the suite**: `pass` preceded by
  `_` or `-` is the tail of a compound credential name, and narrowing
  without that distinction left `SUDO_PASS=hunter2trustno1` unredacted.
  Caught by `test_secret_in_command_output_is_redacted` and
  `test_secret_in_a_checkpoint_is_refused` — the two tests that assert the
  redactor protects the two boundaries that matter. Both were doing their
  job; the narrowing was wrong and is now conditioned on the preceding
  character.

### KF-73 — the committed-secrets check discarded its only credential rule

- **Audit row 27**, confirmed by execution.
- **The defect.** `check_secrets` filtered its findings with
  `real = [f for f in result.findings if f.kind != "assigned_secret"]`.
  That is the only rule that detects a credential assigned to a
  secret-named variable — the commonest shape a committed credential
  actually takes. The check could not fail on it.
- **Evidence.** A planted `API_SECRET = "wJalrXUtnFEMI…EXAMPLEKEY"`
  produced exactly one finding, of kind `assigned_secret`, which the
  filter removed: status `OK`. After the fix, `FAIL`, with a clean tree as
  the negative control returning `OK`.
- **Why it was excluded, and why that is the real lesson.** The rule
  over-fired on ordinary prose (KF-71) and on keywords at end of line
  (KF-72). The response was to discard every finding the rule produced,
  which converted a false-positive problem into a blind spot. **Suppressing
  a noisy security rule is not tuning it**; it removes the rule while
  leaving its name in the code, so the check still reads as covering the
  shape it no longer detects.
- **Fix**: the two over-firing causes are fixed, the rule is admitted, and
  the genuine fixtures are named individually in `EXPECTED_SECRET_SHAPES`
  with a reason each. False positives went 26 → 0 across the tracked tree.
  The allowlist's staleness check then correctly reported one allowance as
  unnecessary, which is evidence that the allowlist cannot quietly grow.
- **An ordering gap, found by the gate immediately after committing this
  fix.** `check_secrets` enumerates `git ls-files`, so an **untracked**
  file is invisible to it. While the new test file was untracked the check
  reported its allowance as stale, and removing it looked correct; the
  moment the file was committed the same check failed on it. So the check
  cannot see the change that is being introduced — only the change that
  already was. That is survivable because the merge gate runs *after* the
  commit and caught it, which is the layering working as intended, but it
  means a local `verify_all` run is not evidence about files you have just
  written. Recorded rather than fixed: making the check scan the working
  tree would scan build output and scratch files, and the post-commit gate
  already closes it.
- **Generalised** (doctrine §53): the family is *a filter that removes a
  whole finding class to control noise*. Any `!=` or `not in` applied to a
  finding kind, severity or rule name inside a security check is this
  defect until proven otherwise. The permitted form is an allowlist of
  named instances with a justification each, which an allowance-staleness
  check can audit; the forbidden form is dropping the class.

### KF-74 — one valid-JSON non-object permanently bricked the memory journal

- **Audit row 23**, confirmed by execution in an isolated store.
- **The defect.** `tools/memory.py::_json_list` is annotated
  `list[dict]` and enforces nothing: it parses `--blocker`, `--decision`
  and `--test` with `json.loads` and appends whatever comes back. A bare
  string serialises fine and passes the bucket scan, then
  `Record.unresolved_blockers` calls `.get` on it and raises
  `AttributeError` — inside `rebuild_index`, which `checkpoint` calls
  **after** the journal append has already committed.
- **Measured sequence.** (1) a well-formed checkpoint, `validate() == []`;
  (2) `blockers=["just a string"]` raises `AttributeError` — *and the line
  is already on disk*; (3) `rebuild_index()` raises, `validate()` still
  returns `[]`; (4) **a later well-formed checkpoint is refused with the
  same error.** Permanent.
- **Why this is severe out of proportion to its cause.** AGENTS.md §3
  requires every session to checkpoint, and says the obligation survives
  context compaction. A journal that refuses all writes is a denial of the
  governance facility itself, and `validate()` — the integrity check whose
  entire job is noticing this — reported a healthy journal. An integrity
  check that calls a bricked store healthy is worse than no check.
- **Fix, in three layers, because one was not enough.**
  1. `_validate_payload` rejects a non-object entry in any of `tests`,
     `decisions`, `blockers` **before** the append. This is the commit
     point, and the old code validated size and secrets here but not type.
  2. `unresolved_blockers` skips non-dict entries instead of raising, and
     a new `malformed_entries()` reports them. A journal damaged *before*
     the guard existed must stay readable: raising made `rebuild_index`
     fail, which made every later checkpoint fail. Verified by planting
     the exact record the old code would have written — the store indexes,
     reports, and accepts new records.
  3. `validate()` emits `MALFORMED_RECORD_FIELD`, so existing damage is
     visible rather than silent.
  The CLI also refuses with a message naming the flag the caller typed.
- **Generalised** (doctrine §54): the family is *a type annotation standing
  in for a validation at a trust boundary*, and the aggravating factor is
  *validation ordered after the commit point*. Anything written to durable
  storage must be validated before the write, not by the first reader; and
  a reader of durable data must tolerate what earlier versions could
  write, because the data outlives the code that rejected it. 34 tests
  cover all three fields against six non-object types in both directions.

### KF-75 — the control-byte injection test injected no control bytes

- **Audit row 16**, confirmed by execution.
- **The defect.** `test_control_bytes_in_comm_cannot_reach_an_observation`
  parametrised `"worker\\nfake"`, `"worker\\x00"` and `"\\u202eworker"`.
  Double-escaped in the source, those are the literal strings
  `worker\nfake`, `worker\x00` and `‮worker` — a backslash and a
  letter, pure printable ASCII. No control byte was ever injected, so both
  assertions (`"\n" not in comm`, `"\x00" not in comm`) were unreachable.
- **The security property holds.** Measured with *real* control bytes —
  newline, NUL, tab, CR, ESC, and U+202E — the normalizer refuses all six
  and produces no observation. So this is a test defect, not a product
  vulnerability, and that distinction is recorded rather than blurred.
- **Fix**: single-escaped parameters, three more cases (CR, ESC, DEL), an
  assertion over the whole C0 range plus DEL rather than two specific
  bytes, and a negative control — `test_a_clean_comm_still_produces_an_observation`
  — because with no case reaching the assertions a normalizer that refused
  *everything* would also have passed.
- **Generalised**: this is the KF-56 family again, reached by a different
  route — not a predicate that cannot fail, but a *fixture that cannot
  exercise it*. For any test asserting that dangerous input is handled,
  assert first that the input is dangerous: a fuzz or injection corpus
  needs a test that its own payloads contain what they claim. Escaping in
  a parametrize list is invisible at review because the source and the
  intent read identically.

### KF-76 — pid-reuse windows overlapped, and the tie went to the newer process

- **Audit row 8**, confirmed by execution, and the finder understated it.
- **The defect.** `ProcessRecord.alive_at` widens the generation's window
  by its 2-second clock tolerance at **both** ends: `moment + tolerance <
  first_seen` and `moment - tolerance > exited_at`. Two consecutive
  generations of one pid therefore both answer "alive" across a window up
  to twice the tolerance, and `lookup` returned `matching[-1]` — the
  newest.
- **Measured.** Generation A (uid 1001, `victim`) alive T0..T0+10;
  generation B (uid 1002, `attacker`) from T0+10. Before the fix, `lookup`
  returned `attacker` at **every** probed moment from T0+8 to T0+12 — so a
  connection made by `victim` at T0+9.5 was attributed to `attacker`, and
  at T0+8 and T0+9 the answer was a process that **did not yet exist**.
  This is the precise misattribution direction the module exists to
  prevent, which is why the tolerance docstring's claim that it is "slack
  on *our* arithmetic, not a grace period" was not true of the newer
  record's start.
- **Fix**: more than one matching generation is ambiguity, not a tie to
  break. `lookup_detail` returns no record and counts
  `generation_ambiguous`; `resolve` leaves the observation `PID_ONLY`.
  Two generations of one pid cannot genuinely have been running at one
  moment, so any multi-match is an artefact of the tolerance and the only
  honest answer is "cannot say".
- **Negative control**: a non-overlapping lookup still resolves, to
  `victim` before the boundary and `attacker` well after it. Without it,
  refusing every lookup would satisfy the tests above.
- **Generalised**: the family is *a tolerance applied symmetrically to an
  asymmetric risk*. Slack that admits an earlier record is conservative;
  the same slack admitting a *later* one invents history. Any window
  comparison where one direction means "not yet existing" needs the
  tolerance on one end only — and where two records can both match, the
  tie-break must be refusal, never recency.

### KF-77 — a detected reuse boundary fell straight through to /proc

- **Audit row 9**, confirmed by execution.
- **The defect.** `lookup` returned `None` for three different situations:
  the pid is unknown; the pid is known but no generation covers the moment
  (a reuse boundary, counted as `generation_mismatch`); and — after KF-76
  — the moment is ambiguous. `resolve` could not tell them apart, so after
  counting a mismatch it called `enrich_pid`, which can only report the
  pid's **current occupant**, and labelled the result `CORRELATED`.
- **So the check undid itself three lines after making it.** The comment
  above the mismatch counter states that "answering with the current
  occupant would attribute one workload's connection to another"; the code
  then did exactly that, with a confidence label whose enum definition is
  "the PID was resolved against a process table".
- **Measured.** `generation_mismatch` incremented from 0 to 1 and the
  observation still came back `CORRELATED` with the new occupant's uid.
- **Fix**: `lookup_detail` returns the reason alongside the record, and
  `resolve` refuses the `/proc` fallback for `reuse_boundary` and
  `ambiguous`, counting `refused_reused_pid`. For those two outcomes the
  table positively knows the current occupant is the wrong answer — this
  is not missing information, it is contrary information.
- **Negative control, and the one that keeps the fix honest**: a pid the
  table never saw still falls back to `/proc` and still earns
  `CORRELATED`. That is the case the fallback exists for, and disabling it
  wholesale would have been the same defect in the other direction —
  exactly the trap recorded in KF-65.
- **Generalised**: the family is *a sentinel return value collapsing
  distinguishable outcomes, where one of them is a security decision*. A
  bare `None` meaning both "no information" and "information that
  contradicts the fallback" guarantees the caller takes the unsafe branch.
  Any function whose `None` can mean "I checked and the answer is no" must
  return the reason, and the caller must branch on it.

## Claim-inflation defects found triaging rows 17–21 and 26 (2026-12-05)

Six confirmed. They are one defect wearing five faces: **nothing bound a
profile claim to an artifact that recorded that platform**, so every
document was free to say REF-HOST about a REF-DEV run, and three of them
did. ADR-060 records the structural fix.

### KF-78 — eight of ten SUPPORTED capabilities claimed a profile no artifact recorded

- **Audit row 21**, confirmed by execution, and far wider than the two
  capabilities the row named.
- **The defect.** `docs/capabilities.json` assigns reference profiles by
  hand and nothing checked them. Measured when
  `check_capability_profiles` was first written:

  | capability | claimed | its artifacts record |
  |---|---|---|
  | `HOST_PROCESS_TELEMETRY` | REF-HOST | *nothing — prose evidence, no artifact* |
  | `NETWORK_TELEMETRY_TRACEFS` | REF-DEV, REF-HOST | REF-DEV |
  | `NETWORK_SENSOR_LIVENESS` | REF-DEV, REF-HOST | REF-DEV |
  | `EGRESS_POLICY_DETECTION` | REF-DEV, REF-HOST | REF-HOST |
  | `SDN_TOPOLOGY_DETECTION` | REF-DEV | *nothing — prose evidence* |
  | `SIGNED_INSTALL_UPDATE_ROLLBACK` | REF-DEV, REF-HOST | REF-HOST |

- **Why it survived: there was no schema to check against.** The artifacts
  record their platform in **five different shapes** — `environment` as a
  dict, `environment` as a list of strings, no `environment` with
  top-level `kernel`/`machine`, a free-text `profiles` map, and nothing at
  all. A checker could not have been written without first reading all
  fifteen artifacts, which is why nobody wrote one.
- **The corrections are not all downgrades, and that matters.** Three
  claims were true and merely uncited: `v2-host-04g` records REF-HOST and
  names `NETWORK_TELEMETRY_TRACEFS` in its own environment block, and
  carries a `sensor_liveness` section; `v2-host-04f` and `v2-rel-01`
  produce `network.egress_policy_violation` findings on REF-DEV. Citations
  added. One claim was withdrawn (`SIGNED_INSTALL_UPDATE_ROLLBACK` no
  longer claims REF-DEV, because `v2-rel-02` records no platform). Two
  became `REPORTED`. **Reading the evidence before editing the claim is
  the whole method**: a blanket downgrade would have been as inaccurate as
  the inflation, and would have been KF-65 in the other direction.
- **Fix**: `check_capability_profiles` derives each artifact's profile
  from the artifact itself and fails when a claimed profile is recorded by
  none of the cited ones. A reader rather than a lookup table, because a
  table is the hand-maintenance KF-52's fix was meant to remove.
  `SUPPORTED` went 10 → 8 with no change to the software.
- **Generalised** (doctrine §55): the family is *a claim about where
  something was measured, stored separately from the measurement*. Any
  field asserting scope — profile, platform, environment, version,
  tenant — must be derivable from the evidence it refers to, or it is
  prose that happens to sit in a JSON file. The test is to ask what would
  change if the field were edited to something false, and the answer here
  was nothing.

### KF-79 — the capability gate validated only evidence paths beginning with `docs/`

- **Audit row 26**, confirmed by execution with a negative control.
- **The defect.** `check_capabilities` ended with
  `if token.startswith("docs/") and not (root / token).exists()`. So
  evidence that named no file at all was never checked, and neither was
  any bare filename — which is the form **every second item of every
  comma list** took in this file.
- **Measured.** `evidence: "we tried it once and it seemed fine"` → `OK`.
  `evidence: "v2-this-file-never-existed.json"` → `OK`. The same
  non-existent file written `docs/evidence/v2-this-file-never-existed.json`
  → `FAIL`. The gate was one string prefix away from working, and ADR-056
  states its purpose is to refuse a claim whose evidence file does not
  exist.
- **Fix**: `evidence_artifacts()` extracts every `*.json` token in any of
  the three spellings used, resolves bare names against `docs/evidence/`,
  and a `SUPPORTED` capability naming no artifact is now a problem rather
  than a pass.
- **Generalised**: the KF-73 family — *a validator whose filter excludes
  the cases it exists to catch*. A guard conditioned on the well-formed
  shape of its input checks only inputs that were already fine.

### KF-80 — A1's denial table was scoped to REF-HOST, where no denial was attempted

- **Audit row 18**, confirmed by reading both cited artifacts.
- **The defect.** The A1 section "What was physically attempted, and
  defeated" was headed "On `REF-HOST` (Ubuntu 24.04.4, kernel
  7.0.0-1012-aws, x86_64) and `REF-DEV` unless stated", and no row stated
  otherwise. But `v2-safe-04-unauthorized.json`, which holds all eight
  physical denials, records `Linux 6.12.76-linuxkit` / `aarch64` —
  **REF-DEV**. And the REF-HOST artifact it cites alongside,
  `v2-host-04g`, has `authorization: {outcome: "applied", reasons: []}` —
  a **positive control**, with no denial cases at all.
- **So the load-bearing claim of the whole document asserted that thirteen
  malicious actions were defeated on the reference profile, where zero
  were attempted.** A1 is the privileged-response boundary — the one
  property AGENTS.md calls load-bearing — which makes this the most
  consequential of the six.
- **Fix**: the scope is stated plainly, naming the artifact and its
  recorded kernel, and saying that no unauthorized request has been
  physically attempted on REF-HOST.
- **Not fixed**: running the denial suite on REF-HOST. That needs an EC2
  instance and is the single highest-value piece of outstanding evidence
  in the project; $8.92 of credit remains and a focused run costs well
  under $1.

### KF-81 — thirteen actions listed as physically attempted, eight of them were

- **Audit row 19**, confirmed by enumerating the artifact.
- **The defect.** The A1 table listed 13 malicious actions under a heading
  saying "physically attempted". The artifact contains 8 cases:
  `metadata_endpoint`, `protected_service_name`, `root_uid`,
  `stale_request`, `ttl_beyond_policy`, `uid_outside_allowlist`,
  `whole_internet`, `wrong_boot`. The other five — replaying a granted
  request, inventing an action type, adding a permission-shaped field,
  claiming to be the core in the body, and flooding — exist only in the
  unit and property suites.
- **The document contradicted itself two paragraphs apart**: the table
  listed 13 while the prose below said "for all **eight** physical
  unauthorized requests". The inflated sentence is the one a reader takes
  away, and the correct number was sitting underneath it.
- **A fourteenth row now exists.** "submit a stale or future-dated
  request" was one row covering two attacks; only `stale_request` is in
  the artifact. One row spanning two cases reads as physical evidence for
  both, so it is split.
- **Fix**: an `evidence` column on every row, `physical, REF-DEV (<case
  name>)` or `tests only`, with the distinction defined in the text —
  AGENTS.md classes test-held refusals as `SUPPORTED_BY_STATIC_ANALYSIS`,
  never `VERIFIED`.
- **Generalised**: the family is *a table under a heading that asserts a
  stronger evidence class than its weakest row*. A heading applies to
  every row, so either every row earns it or each row carries its own
  class. Count the rows against the artifact.

### KF-82 — A3 claimed six substitution refusals on both profiles

- **Audit row 17**, confirmed by reading the harness and the artifact.
- **The defect.** A3 opened "Physically attempted and refused on both
  profiles:" and listed six attacks. All six are recorded in
  `v2-rel-02-signed-install.json`, **which has no `environment` key at
  all** — no kernel, no machine, nothing. They cannot be attributed to any
  profile, let alone two. `refhost_release_validation.py` implements
  exactly one of the six, `untrusted_key_refused`.
- **The document again carried its own correction**: the very next
  sentence said "On `REF-HOST` the same genuine artifact was refused
  against a key file that did not contain its signer", which is the one
  case. The sentence before it claimed all six on both.
- **Fix**: A3 states that the six are recorded in an artifact with no
  platform, that one of them was physically attempted on REF-HOST, and
  that the remaining five are `SUPPORTED_BY_STATIC_ANALYSIS`.
  `SIGNED_INSTALL_UPDATE_ROLLBACK` now claims REF-HOST only, with the
  limitation recorded in `capabilities.json`.
- **Why the artifact was not retro-labelled.** Adding an `environment` to
  a record of a past run would be writing evidence rather than keeping it.
  AGENTS.md: never falsify evidence to preserve an existing design. The
  artifact stays as it is and the claim moves to match it.

### KF-83 — the release-grade table promoted three REF-DEV results to REF-HOST

- **Audit row 20**, confirmed against `capabilities.json` and the
  artifacts.
- **The defect.** `docs/CURRENT_STATE.md`'s table headed "Release-grade
  status for the **Ubuntu/x86_64 profile**" marked five blockers "closed".
  Three were not closed on that profile: the short-lived attribution gap
  (measured on REF-DEV, and by a harness the shipped agent does not
  resemble — KF-65 had already made the capability `NOT_RUN` without this
  table being updated), IPv6 containment (`IPV6_EGRESS_CONTAINMENT` is
  `SUPPORTED` on REF-DEV alone), and signed install/update/rollback (five
  of six substitutions unattributable to any platform).
- **Why a table like this is especially dangerous.** AGENTS.md §1 requires
  every session to read `CURRENT_STATE.md` before proposing anything, so an
  overstated row here propagates into every later session's premises. One
  such row had already outlived the KF-65 correction by two commits.
- **Fix**: an explicit "on which profile" column, three rows restated as
  not closed or partially closed, and a summary sentence naming what *is*
  evidenced on REF-HOST and what is not.
- **Generalised**: the family is *a status table whose heading supplies a
  scope its rows do not repeat*. Combined with KF-81 this is now a pattern
  worth a standing rule: **a scope stated once in a heading is inherited
  by rows nobody re-checks.** Put the scope in the row.

## Audit triage of 2026-12-05 — the `high` rows (KF-84…KF-92)

Rows 4, 7, 10, 11 and 15 of `docs/AUDIT_BACKLOG.md`. All five reproduced by
execution with a negative control before any fix, per ADR-049; four further
defects were found while fixing them, three by mutation testing the modules
that changed. Running reproduction score for the audit: **22 of 22 candidates
real**.

### KF-84 — the REF-HOST release validation could not fail on its own sensor check

- **Audit row 4**, reproduced by calling `_completion` directly.
- **The defect.** `refhost_release_validation.py` decided the network sensor
  was present with `"sensor_available" in str(report.get(
  "installed_agent_check", ""))`. That string is a JSON *key*, printed by
  `annulon-agent --check` whether the value is `true` or `false`. Measured:

  | `--check` reported | verdict |
  |---|---|
  | `{"sensor_available": true, …}` | `COMPLETE` |
  | `{"sensor_available": false, "missing": ["tracefs not mounted", …]}` | `COMPLETE` |
  | *(absent)* | `EVIDENCE_INCOMPLETE` |

  So the check could only fail by the field being missing entirely — never by
  the measurement coming back negative. A REF-HOST run on a host with no
  usable sensor would have recorded the release blocker as closed.
- **A second path to the wrong answer.** The field was stored as the last 260
  characters of the output. `sensor_available` is printed first, so a long
  `missing` list pushed it out of the tail and flipped the verdict by the
  length of an error list rather than by its content.
- **Fix**: `_sensor_was_available()` locates the JSON object, parses it, and
  requires `parsed.get("sensor_available") is True` — `is True` and not
  truthiness, because `1`, `"false"` and `"yes"` are all truthy and none is
  what `json.dumps` writes for that field. Fails closed on anything it cannot
  read as the agent's own report. The stored tail is now 4000 characters.
- **Generalised**: the family is **testing for a field's presence where the
  requirement is about its value** — the same shape as KF-56's unreachable
  branch, reached from the other side. A `key in output` test on structured
  output is a parse waiting to be written. Every other requirement in
  `_completion` now has a test proving it can fail on its own.

### KF-85 — a prerelease ranked above its own release, inverting the downgrade refusal

- **Audit row 15**, reproduced against `_compare` and then end-to-end through
  `verify_manifest`.
- **The defect.** `_compare` tagged a numeric segment `(0, int(piece))` and a
  non-numeric one `(1, piece)`. Tuples compare on the first element, so
  *every* non-numeric segment sorted above *every* number in the same
  position. Measured: `_compare("1.0.0-rc1", "1.0.0") = +1`.
- **Why this is an attack and not a cosmetic ordering bug.** `verify_manifest`
  refuses a downgrade because "an attacker who cannot forge a signature can
  still serve an older signed release". With the inversion, replaying the
  project's own signed `1.0.0-rc1` over an installed `1.0.0` was not a
  downgrade at all — no forgery needed, and `--allow-rollback` not required.
  It inverted in both directions: installing the real `1.0.0` over `1.0.0-rc1`
  *was* refused as a downgrade, so the legitimate upgrade needed the rollback
  flag.
- **Reachable from any signed manifest.** `_VERSION` is
  `\A[0-9A-Za-z][0-9A-Za-z.+-]*\Z`, so `1.0.0-rc1`, `1.0.0a` and `2.0.0+build`
  all validate.
- **Fix**: `_split_version()` separates the numeric release from the
  prerelease designation and discards build metadata, which carries no
  precedence. A prerelease now sorts below the release it leads to. Two
  *different* prereleases of the same release (`rc1` against `beta2`) have no
  order defined here, so `_compare` returns `None` and `verify_manifest`
  refuses: "no ordering is defined against the installed …, so this cannot be
  shown not to be a downgrade".
- **Why not a full semver implementation.** AGENTS.md sets a higher test bar
  for infrastructure we write ourselves, and a total order over the whole
  grammar is not needed to hold the requirement. Declining to compare is
  fail-closed and does not claim an ordering that was never specified.
- **A requirement that was *not* lowered.** The first fix zero-padded release
  tuples to equal length, which made `1.0` and `1.0.0` compare equal. An
  existing test (`test_versions_compare_numerically_not_as_text`) asserted
  `_compare("1.0.0", "1.0") == 1`, and it was right: treating them as equal
  would let `1.0` be served over an installed `1.0.0` without the refusal
  firing. The padding was removed and the new test was corrected to match the
  stricter pre-existing contract.
- **Generalised**: the family is **a comparison key whose sort tag orders the
  categories before the values**. Any `(kind, value)` tuple used for ordering
  encodes a claim about which kinds outrank which, and that claim is usually
  unexamined. Where an order is genuinely undefined, return no answer rather
  than whichever one the tuple happens to produce.

### KF-86 — a process could hide its own connections by renaming itself

- **Audit row 10**, reproduced against `NetworkNormalizer`.
- **The defect.** `ProcessRef` requires `comm` to be printable ASCII, at most
  64 characters, and documents the field as "useful for humans, never an
  identity". The normaliser passed the kernel's raw bytes straight in and
  caught the resulting `NetworkContractError` by discarding the **whole
  observation** — destination, port, pid and all. Measured, with the same
  connection to `203.0.113.9:443` each time:

  | `comm` | observation |
  |---|---|
  | `curl` | produced |
  | `evil\x01proc` | **none** |
  | `\x01` | **none** |

- **Attacker-controlled.** A process sets its own name with
  `prctl(PR_SET_NAME)` and may put arbitrary bytes there. The tracefs parser's
  comm pattern is `(?P<comm>.+?)-(?P<pid>\d+)`, and `.` matches control bytes,
  so the hostile name reaches the normaliser and the observation dies there.
  This is an evasion primitive against the egress detector, not a parsing
  nicety: rename yourself and your outbound connections never become
  observations at all.
- **And the drop was invisible.** It was counted in
  `NormalizationStats.unusable_fields`, and `Agent.turn()` reported
  `observations`, `findings`, `trustworthy_absence`, `attribution_tier` and
  the resolver's stats — never the normaliser's. `trustworthy_absence` is
  derived from ring-buffer loss counters and the liveness monitor, so it
  stayed `true` while connections were being discarded.
- **A third defect in the same object.** `NormalizationStats.produced` was
  declared and reported in `to_dict()` and never incremented, so any drop rate
  computed against it read as 100%, and a reader of `produced: 0` would
  conclude nothing had been seen.
- **Fix**: `_safe_comm()` reduces the name to what the contract accepts and
  returns whether it had to change it; `_process_ref()` counts the rewrite in
  a new `comm_sanitised`. The evidence is kept and the decoration is repaired
  — the opposite trade from the one this code made. `produced` is now
  incremented, and `Agent.turn()` reports `normalization`.
- **The contract was not loosened.** `ProcessRef` still refuses a malformed
  `comm`, and tests assert that it does. Repairing the value is the
  normaliser's job; accepting a bad one is nobody's.
- **Generalised**: the family is **a decorative field able to destroy the
  evidence it decorates**. Wherever a validator covers a whole record, the
  fields that are load-bearing and the fields that are presentational must
  fail differently. Stated as a rule: *a field that is never an identity must
  never be able to discard one.* Audit every `except …Error: continue` around
  a record construction for which field actually raised.

### KF-87 — `tgid` was fabricated from the trace line's PID column

- **Audit row 11**, confirmed from the observation's own fields.
- **The defect.** `normalize.py` built `ProcessRef(pid=event.pid,
  tgid=event.pid, …)`. `RawEvent.pid` is the PID column of the tracefs line,
  which for any multithreaded process is the **thread** id, not the thread
  group. The tier has no way to read the thread group, so the value was
  asserted rather than measured.
- **Why the fabricated field was the dangerous one.**
  `ProcessRef.instance_key` is `f"{self.tgid or self.pid}@{…}"` — it prefers
  `tgid`. The invented value was the one that would have identified the
  process across PID reuse, which is precisely the question `instance_key`
  exists to answer.
- **Fix**: `tgid` is left `None`. Attribution confidence is unchanged
  (`PID_ONLY` before and after), because not fabricating a field neither
  raises nor lowers what this tier can establish — it only stops it claiming
  more.
- **Generalised**: the family is **a field populated from a differently-named
  source because the types line up**. Both are `int` and both are "a process
  number", so nothing complained. Same shape as the `v4`/`v6` address
  confusion of KF-38 and the `pid`/`tid` confusion here: when two fields are
  interchangeable to the type checker and not to the kernel, the assignment
  needs a comment saying which one the source actually is — or it needs to not
  happen.

### KF-88 — one counter could not be incremented, another conflated a blind spot with an empty scope

- **Audit row 7**, confirmed by reading `_violation` and reproducing both
  counter paths.
- **The dead counter.** `DetectionResult.unattributable_violations` was
  guarded by `if finding is None:` after `self._violation(...)`, and
  `_violation` has no `return None` path — it always returns a `Finding`. The
  branch was unreachable and the field read `0` on every run, so a consumer
  asking "did any violation go unattributed?" always saw "no".
- **Why it is unreachable by construction.** A violation is only found after a
  rule matches; a rule only matches after the workload is identified. "A
  violation that could not be attributed" cannot exist in this design. The
  field was removed rather than given an invented path, and the reason is
  recorded in the dataclass.
- **The conflated counter.** `skipped_uncovered_workload` absorbed two
  different outcomes: *a workload was identified and has no rule* (out of
  scope, correctly silent) and *the observation could not be bound to any
  workload at all* (a blind spot — the connection happened and went
  untested). Both existing tests asserted the same counter, and one of them
  was named `test_an_unresolvable_workload_is_counted_not_accused` — it was
  counted, under a name meaning "this host has no policy for that service".
- **Fix**: `_rule_for` returns the reason alongside the rule
  (`UNATTRIBUTED` / `UNCOVERED`), and the two are counted separately as
  `unattributed_observations` and `skipped_uncovered_workload`. An entity of
  the wrong kind and an unparseable identifier both count as unattributed:
  in each case there is no usable workload identity.
- **What was deliberately not changed.** The detector still produces no
  finding for an unattributed observation — without a subject, no
  workload-scoped rule has been shown to be broken, and the existing test's
  reasoning ("naming somebody would not be" correct) stands. It also still
  does not downgrade its own collection health: `trustworthy_absence` is
  passed in, because the detector must not be able to decide for itself that
  it can see (ADR-054). It only reports what it could not look at.
- **Generalised**: the family is **two outcomes sharing a counter because only
  one of them had a name**. Sibling of KF-56 (a predicate that cannot reach
  one of its outcomes) — this is a *metric* that cannot distinguish two of
  them. The rule: a counter whose name describes scope must never be
  incremented by a failure of observation.

### KF-89 — eleven mutation survivors in the release-manifest parser

- **Found by** `python tools/mutate.py --module
  development/src/annulon/supply/manifest.py --tests development/tests/supply`
  while mutation-testing the comparison fixed in KF-85. Result before:
  **56 killed, 12 survived of 68 applied**.
- **The gaps.** Guard bodies at L148 (`schema_version`), L161 (required
  strings), L164 (`artifact_bytes`), L167 (the sha-256 digest) and L174
  (`rollback_to` type) could each be replaced with `pass` without a single
  test failing — and `size <= 0 → size < 0`, and both `or`s, likewise. This
  parser reads attacker-supplied bytes: it runs **before** the signature is
  verified, because it has to find the signature. Every one of those guards
  is the only thing standing between a hostile manifest and the fields the
  rest of the module trusts.
- **Two behavioural gaps, not just test gaps.** At L281, `comparison < 0 and
  allow_rollback` survived both `Lt → LtE` and `And → Or`, meaning neither "a
  same-version reinstall under `--allow-rollback`" nor "an upgrade under
  `--allow-rollback`" was covered. Both are states a real installer reaches,
  and in both the mutated code refuses a legitimate install — a self-inflicted
  denial of the update path, which is how a host stays unpatched. At L326,
  `is_valid_version` would raise `TypeError` instead of returning `False` for
  a non-string, and `install.py` calls it on a value read from a state file.
- **Fix**: tests covering every guard, each naming the mutation it kills.
  Result after: **69 killed, 1 survived of 70** — the survivor being an
  equivalent mutant in KF-85's own fix (`>` → `>=` on a branch only reached
  when the tuples already differ, so no test can distinguish them).
- **Generalised**: **a parser at a trust boundary needs a negative test per
  guard, and mutation testing is how you find the ones you skipped.** The
  suite was 97 tests and green; the guards were untested anyway, because the
  tests all approached the parser through valid input.

### KF-90 — `schema_version: true` parsed as schema version 1

- **Found while writing the KF-89 tests**, which is the point of writing them
  per-guard: `test_a_foreign_schema_version_is_refused` failed for `1.0` and
  `True`.
- **The defect.** `if raw.get("schema_version") != MANIFEST_VERSION:` with
  `MANIFEST_VERSION = 1`. In Python `True == 1` and `1.0 == 1`, so a manifest
  declaring `"schema_version": true` was accepted as a version-1 manifest by
  a guard whose whole purpose is to reject anything that is not one.
- **Bounded honestly.** `to_signing_bytes()` covers `schema_version`, so a
  type-confused value would not match a legitimately signed manifest, and this
  is not by itself a signature bypass. It is a type-confusion hole in a parser
  that reads untrusted bytes before any signature is checked, and the guard
  named a type it did not enforce.
- **Fix**: `isinstance(schema, int) and not isinstance(schema, bool) and
  schema == MANIFEST_VERSION`.
- **Generalised**: this is the KF-72 / §54 family again — **a guard that
  compares a value where the requirement is about its type**. In Python
  specifically: `bool` is a subclass of `int`, and `==` crosses numeric types,
  so *every* `x != SOME_INT` version or enum guard reading untrusted input
  needs an `isinstance` beside it. `artifact_bytes` on L164 already had the
  `isinstance(size, bool)` check; `schema_version` four lines above did not.

### KF-91 — a finding could be emitted without declaring what it could not see

- **Found by** `python tools/mutate.py --module
  development/src/annulon/detect/egress_policy.py --tests
  development/tests/detect` after the KF-88 fix: **28 killed, 11 survived of
  39**.
- **The gaps that matter.** Three guards building the finding's `missing`
  evidence were deletable undetected — the process-instance gap (L274, and
  `not X → X` also survived, so it could be declared on a finding that *has*
  an identity), the degraded-collection gap (L282), and the health detail
  carried into it (L287). The `missing` list is how a finding states its own
  blind spots; a finding that omits it reads as better-supported than it is.
- **The worst of them.** L341 maps the assessment outcome to the finding
  state, and `Is → IsNot` survived: an `INCONCLUSIVE` assessment would carry
  state `OPEN` and vice versa. State is what a consumer filters on, so an
  inconclusive finding arriving as `OPEN` is one an operator acts on. No test
  read `finding.state` at all.
- **A test that passed for the wrong reason.** The first attempt at covering
  the `observation.remote is None` guard used a `CONNECT_RESULT` observation,
  which is filtered one guard earlier by the operation check. The assertion
  (`observations_considered == 0`) passed while the guard under test was never
  reached — and the mutation survived, which is how it was caught. The test
  now uses a `CONNECT_ATTEMPT`, which the contract does permit without a
  remote.
- **Fix**: tests for every declared gap, the finding-state invariant asserted
  as `inconclusive is (state is INCONCLUSIVE)`, and the input guards
  exercised. Result after: **38 killed, 1 survived of 39**, the survivor being
  `rule_for(None)`'s guard, which is equivalent because `None == uid` is false
  for every rule.
- **Generalised**: **the code that records a finding's uncertainty needs the
  same assurance as the code that records its conclusion.** A suite that
  checks outcomes and severities but never reads `missing` or `state` is
  testing the alarm and not the caveat — and the caveat is the part that stops
  a weak finding becoming a privileged action.

### KF-92 — a non-string `comm` would have stopped the whole drain

- **Found by mutation-testing the KF-86 fix**: `python tools/mutate.py
  --module development/src/annulon/network/normalize.py --tests
  development/tests/network` → **47 killed, 5 survived of 52**, one of them
  the `isinstance(raw, str)` guard the fix had just added.
- **The defect.** Every test for the fix passed a string, so the guard was
  untested. Without it, `"".join(c for c in raw …)` raises `TypeError` on a
  non-string, which is not a `NetworkContractError` and so is not caught by
  `normalize()` — one malformed event would stop the drain rather than one
  observation. `RawEvent.comm` is annotated `str` and nothing enforces it; the
  tracefs parser builds it from a regex, but `RawEvent` is also constructed
  directly by the correlator and by tests.
- **Fix**: tests passing `None`, `bytes`, a list and an object, asserting the
  observation survives, carries `comm == ""`, keeps its destination, is
  counted in `comm_sanitised`, and does not stop the batch. `_safe_comm` now
  returns `(text, rewritten)` so a discarded non-string name is recorded
  rather than silently reading as unchanged.
- **The remaining four survivors are equivalent mutants, named not averaged.**
  Recorded because an unexplained survivor and an unkillable one look
  identical in a count, and only one of them is a defect:
  - L265 `local.family is IPV6 and remote.family is IPV6` → `or` is
    equivalent: `_endpoint` is called with one `family` for both endpoints, so
    they are never different. The second clause is redundant.
  - L314 `if not address` → `ipaddress.ip_address("")` raises `ValueError`,
    which the next block already returns `None` for.
  - L320 `parsed.version != family.version` → `Endpoint` itself refuses
    ("address '203.0.113.9' is IPv4 but family says IPv6") into the same
    `None`.
  - L332 `if mapped is None` → `Endpoint(str(None), …)` is refused as a
    malformed address, likewise into `None`.

  All four are shielded by the `Endpoint` contract rejecting exactly what the
  guard rejects. That is genuine defence in depth rather than dead code, and
  the behaviour each guard exists for now has a test asserting the *outcome*.
- **Generalised**: **a fix needs its own adversarial pass; it is new code and
  inherits none of the assurance of the code it replaced.** Three of the four
  defects in this batch's second half were in, or exposed by, code written
  earlier in the same batch.

### KF-93 — a 32-character CamelCase identifier reads as a credential

- **Found by the gate**, immediately after committing the `sdnguard` role
  widening: `check_secrets` went FAIL on
  `development/infra/aws/iam-baseline.yaml` and `docs/CURRENT_STATE.md`.
- **Not a defect in either file.** The flagged string was an IAM statement id,
  `Ec2CleanlinessReadOnlyAllRegions` — 32 characters, three character
  classes, no separators. The entropy rule is doing roughly what it should; a
  string of that shape *is* token-shaped.
- **Measured threshold**: `Ec2ReadOnlyInLabRegion` (22),
  `Ec2LabMutationsInLabRegion` (26) and `Ec2ReadOnlyAllRegions` (21) are all
  clean. The new one at 32 was not.
- **Fix**: the Sid was renamed to `Ec2ReadOnlyAllRegions`, which also reads
  better beside the existing `Ec2ReadOnlyInLabRegion`.
- **What was deliberately not done.** Neither file was added to
  `EXPECTED_SECRET_SHAPES`. `iam-baseline.yaml` is exactly the kind of file a
  real credential could end up in, and allowlisting it to quiet one false
  positive is the §53 mistake — removing a rule while leaving its name in the
  code. The entropy heuristic was not loosened either: it has a history
  (KF-02, KF-70, KF-71) of breaking in the under-redacting direction, and it
  is not worth touching to accommodate a name that was free to change.
- **Generalised**: **long CamelCase identifiers in committed configuration
  will trip the entropy rule, and the identifier should move, not the rule.**
  Keep IAM statement ids, resource logical names and similar under ~26
  characters, or give them separators.

## Defects found moving the reference platform and wiring the process tier (V2-REL-01)

The platform change is ADR-061. Two of these defects were latent only
because the EC2 host existed; the rest are in the shipped agent's own entry
point and were found by mutation testing, not by reading.

### KF-94 — a distribution name satisfied a reference-profile claim

`_PROFILE_MARKERS["REF-HOST"]` in `tools/verify_all.py` was
`("ref-host", "-aws", "ubuntu")`. A marker is matched against everything an
artifact records about its platform, so the bare string `ubuntu` was enough.

Measured, before any change:

    artifact platform text                          attributed to
    {"notes": "built on ubuntu"}                    REF-HOST
    linuxkit kernel + image ubuntu:24.04            REF-DEV *and* REF-HOST
    7.0.0-1012-aws, x86_64, REF-HOST/ubuntu-ec2     REF-HOST

The second row is the defect in one line: `check_capability_profiles` exists
to stop a REF-DEV result claiming REF-HOST — the promotion ADR-055 forbids —
and it could be satisfied by a REF-DEV result. No new platform was needed to
reach it; an Ubuntu container was enough, and the check reported
`8 SUPPORTED capability claim(s) match their artifacts' recorded platforms`
throughout.

Not live in the sense that mattered: all fifteen artifacts attribute
identically under strict markers, so no current claim rested on it. It would
have become live immediately, because REF-VM is Ubuntu.

Fix: a marker names a kernel flavour or an explicit profile label, never a
distribution. `REF-HOST` is `("ref-host", "-aws")`, `REF-VM` is
`("ref-vm", "ubuntu-lima")`. Generalised: **a platform marker must be a
string only one platform can produce.** A distribution, a package version
and a language runtime all fail that test.

### KF-95 — the architecture in an evidence label came from the userland, not the kernel

`detect_profile()` built its label with `os.uname().machine`, which reports
the architecture of the *calling userland*. Emulation rewrites it. Measured
on the development machine:

    docker run --platform linux/amd64 alpine uname -m  ->  x86_64
    docker run --platform linux/amd64 alpine uname -r  ->  6.12.76-linuxkit
    /proc/cpuinfo in that container                    ->  x86 fields,
                                                           "VirtualApple"

So there is no cheap in-process source that contradicts it: cpuinfo is
rewritten to match. The existing `linuxkit` branch catches that one case by
kernel release, which is why this was latent rather than live — the only
branch that *used* `machine` in a reference-profile name was the EC2 one.

The live form is what the obvious REF-VM implementation would have been.
Measured, with a branch written in the style of the three already there:

    if release.endswith("-generic"):
        return f"REF-VM/ubuntu-lima-{u.machine}"
    # emulated amd64 userland on the aarch64 REF-VM kernel:
    #   -> REF-VM/ubuntu-lima-x86_64

An x86_64 reference-profile claim from an aarch64 kernel — and since losing
REF-HOST is exactly what removed x86_64 from the project, that is precisely
the claim someone would want and precisely the one that would be false.

Fix: the architecture is not inferred in-process when something outside it
has recorded one. `/etc/annulon/profile.json` is written by the VM's boot
provisioner, as root, outside any emulated process; `detect_profile()`
cross-checks kernel release and machine against it and returns
`unclassified/attestation-disagreement` rather than preferring either side.
Generalised: **a claim about where a measurement was taken must not be
produced by the process being measured.** Same shape as ADR-054, where the
detector does not decide its own collection health.

Rejected: writing the attestation once at image build. A kernel upgrade then
makes it disagree with the running kernel, and the refusal fires on
maintenance rather than on a real problem. It is rewritten every boot.

### KF-96 — the shipped agent's containment-proposal predicates were untested

Mutation testing of `development/src/annulon/cli/agent.py` against every
test directory that mentions containment (`integration`, `detect`,
`response`) left three predicates in `turn()` undetected:

    if finding.assessments[-1].outcome is not AssessmentOutcome.SUPPORTED:
    if not self.propose:
    if proposal.request is None:

Broadening the test selection changed nothing, which is the finding: no test
in the repository exercised the path from a finding to a broker request in
the shipped entry point. What each inversion does:

* the first proposes containment for findings the detector declined to
  support — an action on evidence that does not carry it;
* the second makes an agent deployed with `propose_containment: false`
  propose containment, and an agent deployed to act observe instead.
  Observe-only is the posture an operator picks when they do not yet trust
  the detector, and it was enforced by one untested `not`;
* the third hands `None` to the broker.

The broker decides independently, so none of these is arbitrary privileged
execution — that boundary is doing its job. "The broker would have caught
it" is not a reason to leave the core's own predicate untested, because the
two-independent-limits design in `ContainmentPolicy`'s own docstring only
holds if both limits work.

Fix: `development/tests/integration/test_agent_proposal_path.py`, driving
real findings from the real detector and real proposals from the real
`ContainmentPolicy`, with only the broker client stood in for. 18 of 21
mutations now killed.

### KF-97 — a configuration key could silently empty the allowlist

Same mutation sweep, four `or` defaults undetected, of which one matters
most: `for entry in config.get("workloads") or []`. Changed to `and`, it
yields `[]` whenever workloads *are* configured. The allowlist loads empty,
every destination is uncovered, the agent reports zero findings forever, and
nothing in the report distinguishes that from a quiet host. A detector that
cannot fire is the KF-56 family again, reachable here from one
operator-supplied key.

The other three set `host_id`, `boot_id` and the broker socket path. The
first two form the scope of every `EntityRef` the agent emits
(`host=<id>;boot=<id>`), so taking them from the wrong place attributes one
host's findings to another.

Fix: `TestTheConfigurationIsActuallyRead`, including a negative control that
an empty allowlist covers nothing, so the positive test cannot pass by
coincidence.

### KF-98 — the report named an attribution tier that had not run

Found by a test written for this change, before it was committed. The report
line re-derived the condition that `turn()` had already decided:

    "attribution": (self.table.health() if self.table is not None
                    else self.resolver.stats.to_dict()),

while resolution branched on `self.process_source is not None and
self.table is not None`. An agent with a table but no process source
resolves through late `/proc` and reported the *table's* health — a report
naming a tier that had not run, which is KF-65 reappearing one line below
the fix for KF-65.

Fix: `turn()` records `used_table` once and both the branch and the report
key off it. Generalised: **a condition that selects a code path and a
condition that describes it must be the same expression, evaluated once.**
Two copies drift, and the copy in the report is the one nobody tests.

### Named survivors, not averaged

Three mutations in `cli/agent.py` survive and are recorded rather than
counted: `while not stopping["now"]`, the body of `if args.once:`, and the
body of `if __name__ == "__main__":`. All three are process-lifecycle
control in `main()`, which has no unit test; inverted, the agent either
never loops or never exits, which is not a security semantic and does not
fail quietly. They are a test-coverage gap in the CLI wrapper, stated here
so the figure `18 of 21 killed` is not read as `86%`.

One further mutation was killed only after a test was tightened, and the
reason is worth keeping: deleting the body of the preflight guard in
`_wire_process_tier` left every test passing, because `HostAgent.start()`
re-runs preflight and raises with the same detail. Two independent refusals
carried the same reason, so an assertion that merely looked for the reason
was satisfied by either path. The guard is still correct and was not removed
as redundant; the test now asserts which refusal produced the string. This
is the third time in this project a test has passed while the guard under
test was never reached (KF-77, and the egress survivor of KF-88).

### KF-99 — a sensor declared a privilege requirement it did not have

`ProcConnectorSensor.requires_root()` returned `True` with the comment
"CAP_NET_ADMIN to join the multicast group". Measured on REF-VM (kernel
6.8.0-147-generic, aarch64), using the project's own sensor rather than a
reimplementation:

    euid 501  preflight ok, start ok, 150 events for 50 processes,
              every one matching a launched pid, negative control 0
    euid 0    identical: 150 events, 150 matching, control 0

So no elevation is needed on this kernel, and the architecture question this
was blocking — whether the unprivileged core can feed the process table
directly, or needs a privileged emit-only feeder beside the broker — is
answered: **it can feed it directly, and the core stays unprivileged.**

It still returns `True`. The requirement belongs to (kernel, configuration,
capabilities) rather than to the sensor, kernels that refuse the bind with
`EPERM` exist, and a lower bound that is sometimes wrong would have a
deployment skip a working sensor or trust a broken one. It is now documented
as a declared upper bound, with `preflight` named as the authority, and the
`HostSensor` protocol says so too. Nothing gates on the value; it is
recorded in evidence artifacts, which is why it had to stop reading as a
fact about the host.

A first attempt measured this with a hand-rolled netlink probe that received
zero events as root as well as unprivileged. `cn_msg` is
(idx, val, seq, ack, len, flags) and the probe packed something else. "The
connector does not work" would have been a false finding drawn from a broken
instrument, and the instrument was only caught because the root run was
treated as a control rather than skipped.

### KF-100 — the process table could not be fed by the only sensor that feeds it

`ProcessTable.ingest()` read `getattr(event, "kind", "")`. The connector's
`Event` carries **`event_type`**. So every real event was discarded here
with no trace, and the docstring's claim — "accepts anything carrying a
`kind` ... so the table is not coupled to one sensor's event class" — was
true of no sensor that exists.

Measured on REF-VM, with the agent wired and the sensor working: the
connector delivered 150 events for 50 processes, and the table reported
`observed_starts: 0`, `tracked_processes: 0`, `resolved_from_table: 0`, with
every resolution falling back to late `/proc`. The 40-of-40 attribution
figure cited for this tier came from the experiment harness, which calls
`note_start` directly and so never crossed this boundary (KF-65 said the
harness was the source; it did not say the boundary was impassable).

Fix: `ingest` reads `event_type` or `kind`, in either an object or a dict,
and **counts what it could not interpret** in
`stats.ingest_uninterpretable`. Generalised: **a deliberately tolerant
reader must count what it rejects.** Tolerance plus silence is
indistinguishable from a quiet host, and that is how this survived.

### KF-101 — the agent reported a fed table while the table was empty

`attribution_tier` said "process_table: fed by the netlink process
connector while processes are alive, so a table hit is CORRELATED and
sufficient to name a workload" in the same report that carried
`observed_starts: 0`.

The string was an accurate description of the *wiring* and said nothing
about the *feed*, and the difference is the entire claim. This is the third
instance of one shape: KF-52 hard-coded a platform label, KF-65 hard-coded
an attribution tier, and this described a component instead of measuring
it.

Fix: the tier appends the measured feed — starts ingested, resolutions from
the table, resolutions from late `/proc` — and a table with zero starts
reads as "treat this as PID_ONLY-grade until starts appear". Generalised:
**a report about a capability must carry the measurement that would
distinguish it from the capability being absent.**

### KF-102 — an exec was recorded as a second process, so nothing could be attributed

`ingest` routed both `.fork` and `.exec` to `note_start`, and `note_start`
appends a generation. An ordinary process — fork, then exec — therefore
produced **two generations of one pid**. `alive_at` widens each window by
the clock tolerance at both ends, so the two overlapped, every lookup in
that window was `generation_ambiguous`, and the reuse guard of KF-76
refused to answer.

Measured on REF-VM, three successive runs of the same scenario:

    before any fix     25 starts, 18 lookups, 18 ambiguous, 18 refused,
                        0 resolved from the table
    start_ticks only   25 starts, 10 coalesced, 6 ambiguous, 6 refused,
                       12 resolved from the table
    fork/exec split    29 starts, 25 execs, 0 ambiguous, 0 refused

The first fix coalesced two start notifications that carried the same
kernel `start_ticks`. It worked whenever `/proc` enrichment succeeded and
failed whenever it did not: under heavier churn, 42 of 54 starts were
unenriched, `start_ticks` was `None` for both records, the coalescing
condition was false, and the ambiguity returned at 40 of 40 lookups. A fix
that depends on winning a race against process exit is not a fix.

The real error was upstream and needed no inference: **the kernel already
distinguishes fork from exec.** A fork creates a process; an exec replaces a
process's image and keeps its pid and start time. `note_exec` now updates
the live generation, refuses to fold when the kernel's start time proves a
different instance (counting `generation_mismatch` instead), and falls back
to `note_start` when nothing live exists — which also covers a sensor that
reports exec but not fork.

**The symptom was the safety guard appearing to work.** Refusing every
attribution is safe and useless, and it reads in the stats exactly like a
reuse guard earning its place. Generalised: **a guard firing on every input
is a defect report, not a reassurance** — and a guard that fires on
duplicates the system created itself is measuring its own bookkeeping.

### KF-103 — the shipped agent never proved the network path, so it could never conclude anything

`cli/agent.py` constructed a `NetworkLivenessMonitor` and called
`consider()` on every observation. It never called `run()` — the method
that fires a probe and waits for it to come back. So `monitor.status()`
stayed `NEVER_PROBED` for the life of the process,
`network_collection_health` appended "the network path has never been
proved: absence of observations means nothing yet",
`trustworthy_absence` was `False` forever, every finding came out
`INCONCLUSIVE`, and **no containment could ever be proposed by the shipped
agent.**

Measured on REF-VM before the fix: a nine-second run with a working sensor
produced 18 observations and 12 attributions from the process table, with
`findings: 0` and `trustworthy_absence: false`. The detector was right to
refuse — it was blind by its own measure — and the blindness was the
agent's own omission rather than the host's.

With the probe wired: `liveness: HEALTHY`, `trustworthy_absence: true`, and
the same scenario produced supported findings, a broker authorization and
real nftables rules.

Fix: `maybe_prove_liveness` fires on the first turn and every
`liveness_interval_seconds` after, down the same drain and the same
normaliser as real traffic — a probe along a second path proves that path,
not this one. The status is reported separately from
`trustworthy_absence`, because a consumer seeing only `false` cannot tell a
blind sensor from one nobody has asked yet. `liveness_enabled: false` is
permitted and is safe in the only direction that matters: with no probe the
monitor stays `NEVER_PROBED` and the detector refuses to conclude.

### KF-104 — an experiment discarded the evidence that explained its own failure

`fullchain_experiment.py` raised `RuntimeError` when a stage could not
continue, and `main` replaced the entire report with a completion and a
one-line reason. A run that stopped at DETECT therefore reported *that* it
stopped and nothing about *why*: the attribution confidence, the table
health, the observation count and the resolver stats were all computed and
then thrown away. `Chain.detect` likewise returned only findings and
dropped the `DetectionResult` counters, so zero findings could not be
distinguished between "every observation unattributed", "every workload
uncovered by a rule" and "a genuinely quiet host".

Found by needing them: the first REF-VM run reported only "the detector
produced no supported finding" and could not be diagnosed without changing
the code. With both fixed, the same run reported
`observations_considered: 9, unattributed_observations: 6,
skipped_uncovered_workload: 3` — which named the cause immediately.

Generalised: KF-91 required a finding to declare what it could not see. The
same obligation applies to the **absence** of a finding, and to a failed
experiment: the diagnostic value is highest exactly when the run did not
work.

### KF-105 — the reference experiment's table feed rests on a timing assumption

`run_workload` notifies the table with `note_start(process.pid)` and then,
after `time.sleep(0.15)`, calls `note_credential_change(pid)` to pick up
the uid after `setpriv` drops privilege. The pid is right — `setpriv`
execs in place rather than forking — but the privilege drop is caught by a
fixed sleep rather than by an event.

Measured on REF-VM: zero supported findings, with
`unattributed_observations: 6` and `skipped_uncovered_workload: 3` — three
observations attributed to a uid with no rule, which is what recording root
instead of the workload produces. The same code reached `COMPLETE` on
REF-HOST, so the assumption held on one platform and not on another, which
is the condition ADR-055 exists to make visible.

Not fixed here, and the reason is recorded rather than deferred silently:
the production path no longer needs this harness. The shipped agent feeds
the table from the connector, and the full chain was demonstrated through
`annulon.cli.agent` and `annulon.cli.broker` instead. The harness's own
feed remains a REF-HOST-era shortcut, and any future use of it on a new
platform must re-establish the timing rather than inherit it.

### KF-106 — `true` was a valid pid, and it meant init

`note_start` and `note_exec` guarded with
`if not isinstance(pid, int) or pid <= 0`. `isinstance(True, int)` is True
in Python and `True > 0`, so a boolean passed the guard and was used as
**pid 1**. A connection would have been attributed to init.

Worse, `ingest` coerced before checking:

    pid = int(pid)        # int(True) is 1

so an event carrying `"pid": true` was *laundered into a plausible pid*
before any downstream guard saw a boolean at all. The guards in
`note_start` and `note_exec` would have rejected a boolean; they never got
one. Found by a parametrised test that included `True` among the non-pid
values, after mutation testing pointed at the guard.

This is the same confusion as KF-90, where `schema_version: true` parsed as
schema version 1. Two instances make it a family: **a numeric check that
uses `isinstance(x, int)` admits booleans, and a coercion that runs before
the type check manufactures valid input.** `note_exit` and
`note_credential_change` had no pid guard at all.

Fix: one shared `_usable_pid`, used by all four entry points, excluding
`bool` explicitly; `ingest` refuses a boolean before coercing and counts it
as uninterpretable. A negative control asserts pid 1 is still accepted when
it is genuinely 1, because refusing init would be a different defect.

### Named survivors in the process table, not averaged

Mutation testing of `detect/process_table.py` after this work: **69 killed,
46 survived of 115 applied.** The pre-change baseline on the pre-existing
suite was 39 killed, 31 survived of 70. The new code added 45 mutation
points; 37 were killed and 8 survive, each named here with why:

* the `pid is None` early return in `note_exec` — an **equivalent mutant**.
  Deleting its body lets a `None` pid through to `note_start`, which
  applies the same `_usable_pid` guard and refuses it. The outcome is
  identical, so no test can distinguish them. The guard is kept because
  relying on a caller's guard is how one of them comes to differ.
* `comm=details.comm or ""` and `exe=details.exe or previous.exe` — two
  mutants on fields the contract documents as "useful for humans, never an
  identity". Not security predicates.
* four mutants on `enriched_live` — verified to be reported only, never
  gating a decision anywhere in the tree.
* `if len(generations) > 4` — the per-pid generation bound. `>` to `>=`
  retains one fewer. The memory bound that matters is
  `MAX_TRACKED_PROCESSES`, which is tested.

The 22 surviving mutants outside the new code are pre-existing and are not
claimed as fixed. **The figure is not 60%.** Two of the mutations that
matter — the fork/exec split and the reuse-boundary refusal — are killed,
and the eight above are accounted for individually, which is the only form
this number is allowed to take.

### KF-107 — libbsm and the format disagree on an IPv6 port, and only the kernel can settle it

`au_to_sock_inet32` and `au_to_socket_ex` emit socket ports that read
correctly as big-endian, which is what a network-byte-order format
specifies. `au_to_sock_inet128` does not: it copies `sin6_port` with no
conversion, so for port 443 it emits `0xbb01` where every other socket
token emits `0x01bb`.

This was found by generating golden fixtures with Apple's own libbsm and
discovering that the IPv6 record would not round-trip while the IPv4 one
did. The temptation was to byte-swap that one token until the suite went
green. That would have been the wrong layer: **libbsm is a userland
writer, and the sensor does not read from libbsm.** The kernel writes
audit records from its own implementation in `audit_bsm.c`. Tuning the
parser to match a library we never read from, and then calling IPv6
destination ports verified, would have been a measurement of the wrong
thing.

Resolution: the parser reads every port big-endian, as the format
specifies. The fixture records both candidate values under
`port_disputed` and asserts neither as correct. The IPv6 *address*
decodes unambiguously either way, so the limitation is narrow — an IPv6
destination is still attributable, only its port is unconfirmed.

Status: open, and resolvable only by capturing a real kernel IPv6 connect
record. `NETWORK_TELEMETRY_INKERNEL` must not claim IPv6 port fidelity
until then.

**Family.** A claim resting on a stand-in for the real source (§55, and
the "no fakes in the delivery path" rule). The generalisation: wherever a
fixture is produced by something other than the component we actually
read from, the fixture validates our agreement with the *generator*, not
with the source. That is still worth having — it caught three real bugs
here — but what it licenses is narrower than it appears.

### KF-108 — the loop-termination guard could never fire

`parse_record`'s token loop carried an explicit forward-progress check:

    before = reader.pos
    next_token = reader.u8()        # pos is now before + 1
    ...
    if reader.pos <= before:
        raise BsmParseError("token consumed nothing")

`before` was captured *before* the token id was read, and reading the id
always consumes a byte, so `reader.pos` was unconditionally greater than
`before`. The guard could not reach its failing branch under any input.

Found by mutation testing: both the comparison mutation and the
body-deletion mutation survived, which is the signature of a dead
predicate.

A guard that cannot fire is worse than no guard, because it states that
the invariant is enforced at that line when it is really structural —
`remaining` is checked at the top of the loop and the id read strictly
decreases it. A later reader trusting the guard might add a decoder that
genuinely consumes nothing and assume it was covered.

Resolution: the guard was removed and termination is demonstrated by a
test that parses a 200-token record, with a comment stating why progress
is structural.

Status: closed.

**Family.** KF-56 — a predicate that cannot reach one of its two
outcomes. Third instance in this project. The generalisation being
tested: every guard in security-critical code must have a test that
reaches its failing branch, and if none can be written, the guard is
either dead or the invariant lives elsewhere.

### KF-109 — a hostile argument count could spend the trailer reserve

`_read_exec_args` bounded an attacker-influenced string count against
`reader.remaining`, with a comment stating that a declared four billion
arguments "must cost nothing". `remaining` runs to the end of the record,
trailer included, so a count that exceeded the token content but fitted
within the trailer's 7 bytes passed the check and consumed the trailer as
string content. Parsing then resumed inside what was left of it.

The record was still refused — several bytes later, as an unknown token,
with a diagnostic naming the wrong offset — so this was never a
misattribution. But the bound did not mean what it said, and a decoder
that can eat the structure delimiting the record is one decoder away from
being able to eat the next record's header.

Found by a boundary test written to kill a mutation survivor, which is
the sequence working as intended: mutation pointed at the predicate, and
writing the test to reach its boundary exposed that the predicate was
wrong rather than merely untested.

Resolution: `_TRAILER_SIZE` is named once and reserved. The count is
bounded against `remaining - _TRAILER_SIZE`, and a test asserts that no
successfully parsed record ends on anything but a trailer token,
whatever the declared count.

Status: closed.

**Family.** §52 — a check narrower than the claim it is written under.
The generalisation: every bound expressed against "bytes remaining" must
state which bytes are already owed to something else.

### KF-110 — a bounded drain would have discarded valid records as corruption

`AuditPipe.drain` reads a chunk, parses as many records as the caller
asked for, and carries the remainder to the next call. The first version
decided what the remainder *was* by measuring it:

    if len(remainder) > self.MAX_CARRY:
        self.desyncs += 1
        self._carry = b""          # discard
    else:
        self.partial_tails += 1
        self._carry = remainder

There are two reasons a remainder exists, and length cannot tell them
apart:

* **truncation** — the tail is a prefix of one incomplete record, so it
  is structurally smaller than `MAX_RECORD_SIZE`. Carrying it over is
  right.
* **the record limit** — the tail is whole, valid, unparsed records, up
  to a full `READ_CHUNK` of them. Discarding it destroys good telemetry.

Under load, which is when a bounded drain actually binds, the second case
is the normal one. A `drain(limit=1)` against a full read chunk would
have dropped roughly 1700 records per call and recorded the loss as a
*desynchronised stream* — so the sensor would have reported a framing
fault, and an operator would have gone looking for corruption that was
never there while the real cause was its own backpressure.

The guard was also unreachable for the case it named. A truncated tail
cannot exceed `MAX_RECORD_SIZE`, so the desynchronisation branch could
only ever be entered by the limit case it then mishandled.

Resolution: `_parse` returns *why* it stopped — `complete`, `truncated`,
`limit` or `error` — and the caller branches on the reason rather than on
the length. Nothing is ever discarded to keep the buffer small; instead
`drain` applies backpressure, parsing what it already holds rather than
reading more from the device while the buffer is full. A separate defect
found alongside it: the early return on an idle pipe discarded the carry
buffer, losing any record split across two reads whenever the next read
was slow.

Found by writing a test for the desynchronisation branch and discovering
it could not be reached by the condition it described.

Status: closed.

**Family.** Two at once. §52 — a check narrower than its claim, here a
length test standing in for a cause it cannot observe. And KF-108/KF-56 —
a branch that cannot be reached by the condition it names. The
generalisation being tested: wherever code infers *why* something
happened from a measurement of *what* is left over, the reason must be
returned by the thing that knows it.

### KF-111 — the committed-secrets rule flagged a wire-format parser's own vocabulary

`check_secrets` failed on two new files with `assigned_secret`. The
trigger was the word **token**, which is in the rule's credential keyword
list and is also BSM's name for every structural element of its wire
format — Apple's own API is `token_t`, `AUT_*`, `au_close_token`.

Four findings, three shapes:

    records.py:694   token = reader.u8()          a call expression
    records.py:733   next_token = reader.u8()     a call expression
    records.py:12    token *n+1*                  prose
    test_...py:230   def _wrap(token: bytes)      a type annotation

The call-expression findings were a genuine defect in the rule.
`_is_reference_chain` exists precisely to exempt code that *refers* to a
secret from being read as the secret, and it required every dotted
segment to pass `_IDENTIFIERISH`. That test accepts letters-only names
and separator-bearing slugs, so an ordinary method name carrying a digit
without a separator — `u8`, `u16`, `sha256`, `utf8`, `md5` — failed it.
`reader.read()` was exempt and `reader.u8()` was not, for no reason
relating to secrets.

Resolution: where a call or subscript suffix is present, a segment need
only be a Python identifier. A call or subscript is what proves the value
is code, because a literal credential cannot contain a parenthesis or a
bracket.

**The narrowing was deliberately confined to that case.** Two wider fixes
were available and both were rejected:

* Widening `_IDENTIFIERISH` itself would also loosen the entropy rule,
  which uses it to tell a slug from a secret.
* Relaxing the *bare* dotted case would exempt
  `password = hunter2.longvalue.trustno1`, which has no parenthesis to
  prove it is code. A test asserts that shape is still caught, alongside
  the KF-70 dotted-AWS-key regression.

The prose and annotation findings were *not* fixed in the rule. They were
reworded and renamed in the Annulon source. Annotations in particular
(`token: bytes`) are a real residual over-fire — common in typed Python,
and currently escaping detection only by accident of length, since `int`
is under the four-character floor and `bytes` is not. Widening the colon
branch is a larger change to a security-critical rule than this task
should carry, so it is recorded here rather than done quietly.

**A third over-fire shape, and a widening that was proposed and
rejected.** The colon branch crosses newlines deliberately, because
`password:` followed by an indented scalar is real YAML. Markdown's
indented code block has the same shape, so a sentence ending in the word
*password* followed by a fenced `sudo ...` example is read as assigning
the secret `sudo`. This cost two edit cycles while writing the REF-MAC
probe notes.

A narrowing was drafted: treat a separator carrying two or more newlines
as prose, on the reasoning that YAML never puts a blank line between a
key and its scalar while a Markdown code block always does. It was
**rejected** on its own test table. The same change exempts

    api_key:

        <a real key, indented>

and pasting a credential into a fenced block in a README is one of the
commonest ways a secret actually gets committed. The rule would have
stopped flagging the shape it most needs to catch, in exchange for
occasional friction when writing documentation about secrets. Rewording
the prose is the cheaper side of that trade.

Recorded because a rejected change is worth more in the record than a
silent decision: a later session hitting the same friction should find
the reasoning rather than re-derive it and quietly make the swap.

Status: closed for the call-expression defect. The annotation over-fire
and the prose-colon-before-a-code-block over-fire are both open, both
documented, and both deliberately unfixed -- the available fixes cost
more detection than they buy.

**Family.** A screening rule whose vocabulary collides with a problem
domain's vocabulary. The generalisation: the fix belongs on the *value*
test, which can tell code from a credential, and never on the keyword
list, which cannot. Renaming the domain's terms to appease the scanner
would make the source lie about the format it parses.

### KF-112 — auditd cannot be launched on macOS 27, and the probe did not need it

The first REF-MAC probe wrote `/etc/security/audit_control` and started
`/usr/sbin/auditd`. The kernel killed the daemon instantly with SIGKILL.
The reason, from the kernel log:

    AMFI: Launch Constraint Violation (enforcing), error info:
    c[1]p[1]m[1]e[1], (Constraint not matched) launching
    proc[vc: 1 pid: 7684]: /usr/sbin/auditd, launch type 0

Apple's launch constraints restrict which parent may start a system
binary and under what launch type. `auditd` may not be started from a
shell, the constraint is *enforcing*, and there is no
`com.apple.auditd` launchd job to start it legitimately instead — the
binary ships and the service does not. The daemon path is closed by
platform policy, not by configuration. `auditd` also carries the
Apple-private entitlement `com.apple.private.protected-audit-control`.

**The tool was not the requirement.** `auditd` manages *trail files*. An
audit pipe needs only the kernel in `AUC_AUDITING`, which is a direct
`auditon(2)` call. Rewriting the probe around `auditon` removed the
daemon, removed the `/etc/security/audit_control` write, and removed the
audit trail on disk entirely — without `auditd` no trail vnode is ever
configured, so records go only to open pipes. The replacement touches
strictly less of the machine than the version it replaces.

This is the AGENTS.md rule about artificial dead ends working as
intended. "Start auditd" was never the requirement; "put the kernel into
`AUC_AUDITING` and read the pipe" was. The shell probe was deleted rather
than kept with a caveat: a script that cannot work on the only platform
it targets is a trap for the next reader, and git history preserves it.

**What remains genuinely unknown.** Whether `auditon(A_SETCOND,
AUC_AUDITING)` succeeds for root, or is gated on
`com.apple.private.protected-audit-control` — an entitlement no third
party can obtain, which would close this mechanism the same way
EndpointSecurity and NetworkExtension are closed, and would require
reopening ADR-062's ALTERNATIVE_ANALYSIS.

One datapoint narrows it: `auditon(A_GETCOND)` as an ordinary user
returns **EPERM, not ENOSYS**. The syscall is implemented and
privilege-gated rather than removed. That is necessary but not
sufficient — EPERM is also what an entitlement check returns.

Status: closed for the daemon dependency; the entitlement question is
open and is what the live run answers.

**Family.** A tool name mistaken for a requirement. Same shape as the
Mininet-on-macOS reasoning in AGENTS.md: the requirement was a
controllable datapath, not a particular program. The generalisation
being tested: when a dependency fails, name the capability it was
supplying before looking for a replacement, because the replacement is
often smaller than the thing that failed.

### KF-113 — `A_SETCOND` returns success and does not enable auditing

The first REF-MAC run produced this pair of facts:

    setcond:                      {"errno": "OK"}
    audit_condition_after_enable: {"name": "AUC_NOAUDIT"}

`auditon(A_SETCOND, AUC_AUDITING)` succeeded as root — no entitlement
gate — and the audit condition did not move. Zero records followed.

The reason is that two different pieces of kernel state are involved.
`A_SETCOND` clears the *suspended* flag. `A_GETCOND` reports
`AUC_AUDITING` only when `audit_enabled` is also set, and
`audit_enabled` is set when a **trail vnode is attached**, via
`auditctl(2)`. Normally `auditd` does that. AMFI will not let `auditd`
run (KF-112), so nothing had ever attached a trail and the subsystem
stayed inert while reporting that the request had been honoured.

A call that returns success and changes nothing is worse than one that
fails, because it reads as progress. The probe now verifies the condition
actually moved and records
`questions.auditing_actually_enabled` separately from
`questions.auditon_setcond_permitted`, so "the call was allowed" can
never be mistaken for "the thing is on".

Resolution: the probe calls `auditctl(2)` directly. It is declared in
`bsm/audit.h` and exported by libSystem, so the blocked daemon is not
required to reach it. A trail is therefore written to disk — unavoidable,
since attaching one is the enabling act — so it goes to a directory the
probe owns and deletes, never the system default, and it is detached
before the file is removed so the kernel stops writing first.

Status: open. Whether `auditctl` itself is permitted for root, or gated
on `com.apple.private.protected-audit-control`, is what the next run
answers.

**Family.** §55, a claim stored separately from the measurement that
would support it — here inside the kernel's own API, where the setter and
the getter report on different state. The generalisation: after any
enabling call, read the state back. A success return is a statement about
the request, not about the world.

### KF-114 — five of ten reconstructed ioctl numbers were wrong, and the design is what showed it

`bsm/audit_ioctl.h` is not in the public macOS SDK, so the auditpipe
request numbers were reconstructed from OpenBSM's command ordering. The
first REF-MAC run measured which ones the kernel answers:

    answered   GET_QLEN 1, GET_QLIMIT 2, GET_QLIMIT_MAX 5,
               SET_PRESELECT_FLAGS 7, SET_PRESELECT_NAFLAGS 9
    ENOTTY     SET_PRESELECT_MODE 16, GET_INSERTS 19, GET_READS 20,
               GET_DROPS 21, GET_TRUNCATES 22

Everything below 10 was right and everything from 15 up was refused —
the signature of an off-by-one rather than scattered error. OpenBSM
numbers `GET_PRESELECT_MODE` at 14; an earlier reading put it at 15,
shifting every command above it. All ten are now renumbered accordingly,
and the source states which five are *confirmed by measurement* and which
are *corrected but not yet re-measured*, because those are different
confidence levels and collapsing them would be the §55 family again.

What matters more than the mistake is that it was visible. The adapter
records `ioctl_support` per request and treats an unanswered request as
*unknown*, never as a zero. So a wrong number produced "the drop counter
is unreadable, therefore absence is not evidence" instead of "zero drops,
everything is fine" — a loud degradation rather than a quiet false
attestation. Had `kernel_stats` defaulted a failed ioctl to 0, this run
would have reported a healthy sensor attesting completeness it had never
measured, and the off-by-one would have been invisible.

Status: closed for the renumbering; the corrected numbers are a
hypothesis until the next run.

**Family.** The honest-degradation rule earning its cost. The
generalisation: every value a sensor cannot obtain must be
representable as *unknown*, distinctly from any legitimate value it could
have had — and `0` is always a legitimate value for a counter.

### KF-115 — `auditctl(2)` refused with ENOENT because the trail file did not exist

**Round.** REF-MAC run 2, `docs/evidence/v2-tel-01-refmac-audit-probe.json`.

**What happened.** The probe created the trail *directory* and passed a
path inside it to `auditctl(2)`. The call refused with `ENOENT`. The
kernel opens that path with `FWRITE | O_APPEND` and no `O_CREAT`, so the
file itself has to exist before the call. `auditd` creates it; nothing
else did.

**Consequence.** `audit_enabled` was never set, so the condition stayed
`AUC_NOAUDIT`, no records flowed, and every measurement downstream was
`NOT_RUN` rather than a negative result about the adapter.

**Fix.** The probe creates the trail file with `O_CREAT | O_EXCL` at mode
0600 before the call, and reports whether creation succeeded alongside
the `auditctl` errno, so a future `ENOENT` distinguishes "we did not make
it" from "the kernel would not take it".

**Family.** A syscall's preconditions are part of its contract, and the
one that bit here is invisible in the prototype. The generalisation: for
any syscall taking a path, record whether the path existed at call time
in the same evidence that records the errno — otherwise `ENOENT` is
ambiguous between two very different diagnoses.

### KF-116 — a non-permission errno was reported as possible evidence of a permission gate

**Round.** REF-MAC run 2.

**What happened.** On the `ENOENT` of KF-115 the probe emitted this
limitation: *"auditctl refused … so the enable path may be gated on an
entitlement no third party can obtain. If so this mechanism is closed to
us and ADR-062's ALTERNATIVE_ANALYSIS must be reopened."* `ENOENT` says
nothing whatever about permission. The text was written in advance for a
refusal that had not happened and was then printed for one that had.

**Why it matters more than the typo it resembles.** That sentence is an
instruction to reopen an architecture decision. Had it been believed, the
cost would have been abandoning a mechanism that works, on the strength
of a missing file — and the artifact is the kind of document that gets
read later without the errno being re-examined.

**Fix.** The entitlement limitation is emitted only for `EPERM` or
`EACCES`. Any other errno gets a limitation that says so explicitly and
leaves the entitlement question `NOT_RUN`.

**Family.** §55, the claim stored separately from its measurement — here
a conclusion pre-written for one observation and attached to another. The
generalisation: a limitation that names a cause must be gated on the
evidence for *that* cause, not on the failure of the step in general.

### KF-117 — the statistics ioctls are commands 100–103, and a one-sided check hid it

**Round.** REF-MAC run 2.

**Two defects, one symptom.**

*The numbers.* Round 1's off-by-one (KF-114) was corrected by shifting
everything from 14 upward down by one, which put the four statistics
requests at 18–21. Apple's header puts them at **100–103**, in a separate
numbering block. So `GET_DROPS` was refused with `ENOTTY` again — and the
drop counter is the single value that decides whether this tier may ever
attest completeness. Two live runs were spent with it unreachable.

*The check.* The probe reported
`auditpipe_ioctl_numbers_correct: true` while four of ten requests were
being refused, because the expression was `bool(answered)` — true if
*any* number answered. A claim about every number resting on evidence
that one number passed.

**Consequence of the second.** The artifact for run 2 asserts the numbers
were correct, immediately above an `ioctl_support` map showing four
`false` entries. A reader skimming the questions block would have
concluded the ioctl layer was settled.

**Fix.** Constants quoted from the header and checked against the
compiled values in `TestTheRequestNumbersMatchApplesHeader`, including a
test asserting specifically that the statistics commands fall in 100–103.
The probe now names the refused requests, reports their errnos, and
`..._numbers_correct` is true only when none were refused. `AuditPipe`
gained `ioctl_errors`, distinguishing `ENOTTY` — no such command, so our
number is wrong — from any other errno, which means the command exists
and our use of it is wrong.

**Family.** §52, a check narrower than the claim it licenses. The
generalisation: an aggregate boolean over a set of probes must be the
conjunction, and the set's failures must be enumerable from the same
record that carries the boolean.

### KF-118 — "absent from the SDK" concluded from one search path

**Round.** REF-MAC runs 1 and 2, root cause of KF-114 and KF-117.

**What happened.** `bsm/audit_ioctl.h` is indeed absent from the macOS
SDK. The header is there under a different path:

    MacOSX.sdk/usr/include/security/audit/audit_ioctl.h

It was found by `find`ing the SDK for the filename rather than listing
the directory OpenBSM uses. On that one negative result rests a comment
block in `auditpipe.py` reading *"absent from the public macOS SDK, so
these are reconstructed from OpenBSM's command ordering"*, two wrong sets
of request numbers, and two live runs that could not read the drop
counter.

**Consequence.** Reconstruction from memory was adopted as the method
when quotation was available the whole time. Everything downstream
inherited a confidence level it did not need to have.

**Fix.** Constants quoted and compiler-checked, with the header path
recorded in both the source and the test. The probe's kernel sweep is
retained but reframed: it no longer *finds* the numbers, it checks the
header against the kernel actually running, which is a separate and
weaker-but-real claim.

**Family.** The artificial dead end AGENTS.md warns about, arriving
inside a dependency rather than at one. The generalisation: before
recording a capability or artifact as unavailable, state the search
performed; "not at the path I expected" and "not on this machine" are
different findings, and only the second licenses a workaround.

### KF-119 — a sensor on a dead stream attested completeness

**Round.** REF-MAC run 3,
`docs/evidence/v2-tel-01-refmac-probe-run3-no-inserts.json`.

**What happened.** Run 3 was the first with auditing genuinely enabled
and every ioctl answering. The kernel's counters for the pipe read
`inserts 0, reads 0, drops 0, truncates 0`. The sensor reported
`attests_completeness: true`, `trustworthy_absence: true`, and an empty
blind spot — having read zero records, on a pipe the kernel had never
submitted one to, while twenty-two processes it was built to observe
connected to a listener in front of it.

**Why.** `health()` started from `attests = True` and withdrew it for two
reasons only: counters unreadable, or counters reporting loss. Both guard
against *losing* events. Nothing guarded against never having been able
to see any. Rounds 1 and 2 were protected by accident — the wrong ioctl
numbers made loss unmeasurable — so fixing the numbers is what exposed
it.

**Why this is the worst of the series.** It is the exact failure the
honest-degradation rule exists to prevent, arriving through the gap the
rule left. A mis-preselected, misconfigured or silently disabled sensor
looks like this from the inside: healthy, complete, nothing to report.

**The test double hid it.** The conformance harness hardcoded
`inserts=1`, so it could only model a live stream. The first state the
real kernel produced was one the double could not reach.

**Fix.** `AuditPipeStats.stream_is_live` (`inserts` known and positive);
`health()` withholds the attestation until it holds, with a blind spot
that says the sensor has not demonstrated it would observe an event. The
harness takes `inserts` as a parameter, and four tests cover the dead
stream, an unreadable insert counter, the 0/1 boundary from both sides,
and precedence against measured loss. A quiet host therefore does not
attest completeness either; the property can only withhold.

**Family.** KF-56 — a predicate that cannot reach one outcome — in the
attestation path. The generalisation: an attestation of completeness
needs a positive control as well as an absence of measured loss, and a
test double must be able to reach every state the real component can
report, starting with all-zeros.

### KF-120 — the kernel's event-to-class table is empty without auditd

**Round.** REF-MAC run 3. **Status: CONFIRMED by run 4** (`docs/evidence/v2-tel-01-refmac-probe-run4-class-table.json`): all 11 events read class 0 before, `A_SETCLASS` succeeded and read back, and the pipe's insert count went from 0 to 14. Written as a hypothesis below; the text is kept as it was.

**Observation.** Condition `AUC_AUDITING`, trail attached, pipe
preselection accepted for `pc,nt`, and the probe's own audit session
carries mask `0xffffffff/0xffffffff` (measured with `getaudit_addr`, so
per-process preselection is ruled out). Zero records inserted.

**Hypothesis.** Preselection tests whether an event's *class* is in a
mask. The kernel's event-to-class table is loaded from
`/etc/security/audit_event` by `auditd` using `A_SETCLASS`; `auditd`
cannot run on this host (KF-112). If the table is empty every event is
class 0 and matches no mask however permissive.

**What would refute it.** `A_GETCLASS` returning the expected classes at
start; or records still absent after the table is loaded. The probe now
reads the table before changing it, sets only entries that differ from
the system's own files, re-reads each, restores them on exit, and
compares trail growth against pipe inserts to say which side of the pipe
a remaining fault is on.

**If confirmed,** loading the table is part of the adapter's job on
macOS, belongs with the broker's privileged setup under ADR-062, and an
adapter that omits it reads nothing while passing every other check.

### KF-121 — "ruled out by measurement", measured from the wrong vantage

**Round.** REF-MAC runs 3 and 4.

**What happened.** After run 3, `getaudit_addr` was called from an
unprivileged shell and returned mask `0xffffffff/0xffffffff`. On that
reading KF-120 and `CURRENT_STATE.md` stated that per-process
preselection was *ruled out by measurement*. Run 4 made the same call as
root, in the same audit session (asid 100014), and got `0/0`.

**What is and is not known.** The two readings differ by caller
privilege. Which one the kernel preselects with has not been measured.
The statement that preselection was ruled out is withdrawn. It did not
change the outcome of run 4 only because the class-table hypothesis
happened to be right as well.

**Fix.** Run 5 reads the mask with `A_GETPINFO` for the probe and its
parent, sets it for the probe's pid only, re-reads both, asks a child
what it inherited, and reports whether the change reached beyond the one
process. The mask is restored on exit.

**Run 5 result.** As root the probe's mask read `0/0`; `A_SETPMASK` on
its own pid set `0x180/0x180`; a child reported `0x180/0x180`; the
parent stayed `0/0`. Inserts rose from 14 (run 4) to 141. So the mask
is per-process, inherited, and does govern selection. Why the
unprivileged call returns `0xffffffff` in the same session is still
unexplained and nothing is built on it.

**Family.** §52. The generalisation: a measurement licenses a claim only
about the subject it was taken on, under the privilege it was taken
with. "The same call" from another process is another measurement.

### KF-122 — records the parser refused did not withdraw the attestation

**Round.** REF-MAC run 4.

**What happened.** Four records reached the reader. One decoded; three
were refused. The sensor reported `attests_completeness: true` with an
empty blind spot. `trustworthy_absence` was false only because the base
class folds decode errors into `lossy`, so the two fields disagreed and
nothing explained why.

**Why.** `health()` consulted the kernel's counters, and the kernel had
truthfully dropped nothing. What the parser dropped was not consulted.
This is KF-119's shape one layer up, found one run later.

**Second defect, same place.** The count was all the run recorded. Not
the reason, not the event, nothing — so three refusals out of four could
not be diagnosed, and a fix was started for an assumed cause (unknown
token ids) before being reverted as unmeasured.

**Fix.** Decode errors withdraw the attestation and name themselves in
the blind spot. The reader keeps up to 16 failures with the reason, the
size available and the 18-byte header only; the record body is
deliberately excluded, because an undecodable record may be anyone's
exec arguments. Tests cover the withdrawal, its negative control, the
exclusion of the body, and the bound.

**Open, deliberately.** A malformed record still ends its whole read
buffer, so one refusal can hide valid records behind it and is counted
once. Changing that touches the no-resynchronisation rule at the trust
boundary and is not decided until run 5 shows what the refused records
actually are.

**Family.** KF-56 / KF-119. The generalisation: every stage between the
kernel and the finding that can discard an event must be able to
withdraw the attestation, not only the stage that owns a counter.

### KF-123 — the health report of a degraded pipe raised instead of reporting

**Found by.** The first suite rotation under ADR-063, not by a live run.

**What happened.** `AuditPipeStats.loss_is_measurable` tested the drop
counter alone. `known_loss` needs the truncate counter as well and raises
when it is missing. A pipe that answered one ioctl and refused the other
was therefore declared measurable, and `health()` then raised
`ValueError` from inside the health report.

**Consequence.** The state in which the sensor most needs to say
"degraded" was the state in which asking it crashed. Whether that
surfaced as a dead agent loop or a swallowed exception depends on the
caller; neither is a health report.

**Why the old suite missed it.** Its double set drops and truncates
together from one flag, so the mixed state was unreachable — KF-119's
cause again. The replacement enumerates every combination of running,
inserts, drops, truncates and decode errors (256 states) against an
oracle written from the requirement, and the first run failed here.

**Fix.** `loss_is_measurable` requires both counters.

**Family.** KF-56 / KF-119: a double that cannot reach a state the real
component can. The generalisation: where a health predicate depends on
several independently failing inputs, the test is the product of their
states, not a sample of it.

### KF-124 — HYPOTHESIS: connect failures are numbered in BSM errnos, and the outcome table is keyed on Darwin's

**Status: CONFIRMED by REF-MAC run 6.** A connect to a closed port
carried status 146; 22 non-blocking connects carried 150. Every outcome
in that run read `other_error`. The table is now keyed on BSM numbers,
each row checked against the measurement, Apple's header and libbsm.
`ENETUNREACH` is left unmapped: header says 128, libbsm does not
recognise 128, and it has not been measured. The old test used Darwin's
numbers too, so it agreed with the code and with nothing else; it was
deleted. Original text follows.

**Observation.** The sensor maps a connect record's return status to an
outcome with a table keyed on Darwin errno values: 61 refused, 60 timed
out, 65 and 51 unreachable, 35 and 36 pending. Apple's libbsm, asked
directly on this host, converts those to different numbers before
writing a return token: 61→146, 60→145, 65→148, 36→150, 35→11. In BSM's
numbering 61 is `ENODATA`.

**If the kernel writes BSM numbering,** every refused, timed-out or
unreachable connect is reported as `OTHER_ERROR`, and a record carrying
BSM 61 would be reported as refused. Scanning — which is what failed
connects look like — would lose its most specific signal.

**Why no test showed it.** The only failing-connect fixture carries
status 13, and 1 and 13 are identical in both numberings. The fixture is
named "refused", and the old suite asserted only that the outcome was
*not established*, which any error satisfies.

**What is not known.** Which numbering the kernel's own writer uses. No
offline fixture can settle that. Run 5 connects to a closed loopback
port and reports the raw status in the record. The table is not changed
until that is read.

**Family.** §52, and KF-107's exactly: a field whose encoding differs
between Apple's userland writer and what was assumed, with a fixture
that happens not to discriminate.

### KF-125 — one unknown token discarded every record read with it

**Round.** REF-MAC run 5,
`docs/evidence/v2-tel-01-refmac-probe-run5-data-token.json`.

**What happened.** The kernel inserted 141 records and one `read`
returned them all. The third was an `AUE_EXECVE` carrying token `0x21`,
`AUT_DATA`, which the parser did not implement. The reader's rule was to
end the buffer at any refusal, so two records were reported and about
138 were lost, every connect among them. 0 of 21 workload pids appeared.

**What was right.** The sensor counted the refusal, withdrew its
attestation and said why. The reason and header kept since KF-122 are
what identified the token; without them this would have been a third
round of guessing.

**Two causes, fixed separately.**

1. *The token.* `AUT_DATA` is now decoded from Apple's layout, with one
   libbsm-generated fixture per unit type and an exec record carrying
   one. Its payload is skipped, never kept.
2. *The blast radius.* ADR-064: a refused record whose trailer confirms
   its header is stepped over.

**Not established.** That the device stream now decodes. Other tokens
the parser does not know may be in those 138 records; run 6 reports each
refusal's reason.

**Family.** KF-102: an adapter that handles the records it was written
against and loses the rest while looking alive. The generalisation: the
cost of one unparseable unit must be bounded to that unit wherever its
extent can be established independently of its content.

### KF-126 — the mutation tool reported a perfect score for a selection that ran no tests

**What happened.** `tools/mutate.py` was invoked with four test paths
held in one unquoted shell variable. zsh does not split such a variable,
so pytest received a single nonexistent path, collected nothing and
exited non-zero. The tool treats a non-zero exit as "mutant killed". It
reported `records.py` 93 of 93 and `auditpipe.py` 38 of 38 — including
two mutants documented as unkillable, which is what gave it away.

**This was the second time.** Earlier in V2-TEL-01 a failing test
produced the same false perfect score and was caught by eye. It was
recorded in a session note and not fixed in the tool.

**Consequence if believed.** Every survivor in two security-critical
modules would have been recorded as killed, on the strength of a run
that executed nothing.

**Fix.** `check_baseline` runs the selection on unmutated source and
refuses with `BASELINE FAILED` unless it exits 0; "no tests ran" is a
failure. `tests/tools/test_mutate_baseline.py` covers a failing
selection, an empty one, several paths in one argument, a mixed
selection, and that a refused run leaves the module and the lock
untouched. The tool had no tests of its own before this.

**What the honest re-run showed.** Five parser mutants were surviving
that an earlier "74 of 77, all survivors named" figure did not include,
because the code they sit in was added after that measurement: an
unused property, now deleted, and the IPv4/IPv6 derivation for the
extended socket token, which no test carried through to an observation.
An IPv6 fixture for that token was generated with libbsm and both are
now asserted.

**Family.** §55, and the rule the tool exists to enforce turned on
itself: a check that cannot fail has not measured anything. The
generalisation: any tool that infers "detected" from a failure must
first prove the thing it runs succeeds undisturbed.

### KF-107 — resolved: the IPv6 port in `AUT_SOCKINET128` arrives byte-reversed, from the kernel too

**Resolved by.** REF-MAC run 6,
`docs/evidence/v2-tel-01-refmac-probe-run6-attributed.json`.

**Measurement.** A listener on port 61227 was reported as 11247, which
is 61227 with its two bytes exchanged. The kernel's writer has the same
property as libbsm's. IPv4 through `AUT_SOCKINET32` in the same run
named the real listener port and is unaffected.

**What was done while it was unknown, and why it was right.** The parser
read the port big-endian like every other, the fixture recorded both
readings and asserted neither, and a test forbade special-casing the
token. Matching libbsm then would have been a guess that happened to be
correct; it would have been recorded as verified on the strength of a
library the adapter does not read from.

**Fix.** The parser reads this one port reversed, with the measurement
cited at the line. The fixture now asserts 443 and keeps the big-endian
reading for the record. The tests that guarded the dispute are replaced
by tests that compare the parser's assumption with the run 6 artifact,
and that confirm the reversal is confined to this token.

**Not re-measured.** The corrected parser has not yet read an IPv6
connect record from the device.

### KF-127 — descriptors a caller attaches to a request stayed open in the privileged broker

**What happened.** The broker read requests with `recv`. On Darwin that
does not discard `SCM_RIGHTS` attached to the data: the kernel installs
every attached descriptor in the receiving process, and a receiver that
supplied no control buffer is never told their numbers, so it cannot
close them. They outlive the connection.

**How it was found.** Not by looking for it. ADR-065 stated that the
broker "reads with `recv`, so rights a caller attaches are discarded by
the kernel", and a test was written to confirm it. The test failed.

**Measurement** (Darwin 27.2, arm64, same process on both ends so the
receiver's table could be counted):

| receive | sent | open in receiver afterwards | reported to receiver |
|---|---|---|---|
| `recv` | 8 | 8 | 0 |
| `recvmsg`, no control buffer | 8 | 8 | 0 |
| `recvmsg`, room for 2 | 8 | 8 | 1 control message, `MSG_CTRUNC` |
| `recvmsg`, room for 1024 | 254 | 254 | 254 |

One message carries at most 254 descriptors here; 255 is `EINVAL`. A
read does not span two messages that each carry rights. Rights unread
when the connection closes are disposed of by the kernel.

**Consequence.** The caller is the component the design assumes may be
compromised. It could attach 254 descriptors per request until the
broker's table was full. A broker that cannot open a file cannot run
the enforcement backend, so it cannot *release or expire* a restriction
— the temporary restriction becomes permanent, which is the specific
failure the broker's ordering rules exist to prevent. **Pre-existing**:
the broker has read this way since it was written.

**Fix.** Every read on the broker socket, by either side, uses
`recvmsg` with room for 1024 descriptors, collects everything that
arrives and closes it. The broker accepts none and refuses a request
that carried any. `MSG_CTRUNC` is a refusal.

**Tests.** `tests/response/test_descriptor_transport.py`
(`TestTheBrokerTakesNoDescriptors`), including a control that performs
a plain `recv` and asserts the 8 descriptors *do* leak on this kernel,
and one that asks the running kernel for its per-message limit and
fails if the room offered no longer exceeds it.
`tests/response/test_telemetry_grant.py::test_a_caller_pushing_descriptors_at_the_broker`
drives 200 such requests at a real broker server and compares its
descriptor table before and after.

**Linux, measured afterwards (2026-12-26, REF-VM: Ubuntu, kernel
6.8.0-147, arm64, Python 3.12.3).** The defect does not exist there.

| receive | sent | open in receiver afterwards | reported to receiver |
|---|---|---|---|
| `recv` | 8 | **0** | 0 |
| `recvmsg`, no control buffer | 8 | **0** | 0, `MSG_CTRUNC` set |
| `recvmsg`, room for 2 | 8 | 2 | 2, `MSG_CTRUNC` set |
| `recvmsg`, room for 1024 | 253 | 253 | 253 |

On Linux the kernel installs only the descriptors there is room to
report and closes the rest; the most one message carries is 253
(254 is `EINVAL`). So on Linux the broker as originally written was
never exposed, and the external review was right that single-request
exhaustion there was an unsupported inference: it is now **refuted for
Linux**, and remains unmeasured against the broker's real limit on
Darwin.

**The fix was then wrong for Linux in a smaller way.** Offering room
for 1024 on every platform means that on Linux the kernel *does* install
up to 253 descriptors in the broker for the instant before they are
closed. Under the unit's `LimitNOFILE=256` that transiently fills the
table, where the original `recv` installed none. The room offered is
therefore now chosen per platform: none beyond what is expected on
Linux, where the kernel discards the excess and flags it; 1024 on
Darwin and on any platform not yet measured, where being able to close
what arrives matters more.

**Both platforms, with the product's reader, on real kernels.**
`development/infra/lab/descriptor_transport_check.py` runs the
product's `ipc` module unprivileged and was run on both
(`docs/evidence/kf-127-descriptor-transport-darwin.json`,
`...-linux-refvm.json`). With the receiving process limited to 256
descriptors, as the Linux unit limits the broker, 200 consecutive
requests each carrying the most descriptors a message can hold:

| | Darwin 27.2 | Linux 6.8 |
|---|---|---|
| requests accepted | 0 of 200 | 0 of 200 |
| how each was refused | the kernel failed the read with `EMFILE` | `MSG_CTRUNC`, nothing installed |
| descriptors left open after any request | 0 | 0 |
| could the process still open a pipe after each | yes, 200 of 200 | yes, 200 of 200 |
| control buffer the reader offers when expecting none | 4108 bytes | 0 bytes |

This also answers the review's question for Darwin. A single request
carrying 254 descriptors does **not** fill a 256-descriptor table
there: the kernel refuses the read outright when they will not fit.
So "single-request exhaustion" is refuted on both platforms. What the
original code was exposed to on Darwin was accumulation — smaller
attachments that do fit, request after request, none of them ever
closed. That is what the first table in this entry shows and what the
fix removes.

**Lesson recorded.** The same sentence — "the kernel discards rights
the receiver did not ask for" — is true on one supported platform and
false on another. A cross-platform product cannot carry a kernel
behaviour from one target to the next; each is measured.

**Family.** A statement about kernel behaviour written into a design
document from memory. The same family as KF-118 (ioctl numbers) and
KF-121 (preselection "ruled out"): each was a confident sentence, each
was wrong on the device. Generalisation: a sentence in an ADR of the
form "the kernel does X" is a `HYPOTHESIS` until a test demonstrates X
on the platform, and the ADR must say so.

### KF-128 — a boolean passed the schema-version check

**What happened.** The broker compared `message.get("schema_version")
!= SCHEMA_VERSION`. `True == 1` in Python and JSON `true` decodes to
`True`, so `"schema_version": true` was accepted as version 1 on every
message type.

**How it was found.** A parametrised test of bad versions included
`True` and was *skipping* that case, by its own `==` comparison with the
real version. Removing the skip made it fail.

**Consequence.** None today: the message is otherwise validated
identically. Recorded because a version check that accepts a value of
the wrong type will be extended one day by someone who trusts it.

**Fix.** `_is_current_schema`: `type(value) is int and value ==
SCHEMA_VERSION`. Applied to the broker's three message types and to the
client's check of a grant.

**Tests.** `TestTheSchemaVersionIsAnInteger`, twelve cases across the
three message types; one on the client side.

**Family.** A test that excuses the input it should be testing. The
skip was written to avoid a false failure and hid a true one.

### KF-129 — 72 passing tests left 65 of 224 mutants of the provisioning logic alive

**What happened.** The first suite for `audit_provisioning.py` passed
on its first run. Mutation testing then showed 159 mutants killed and
65 surviving. Among the survivors: every individual restore-failure
report, every check inside `verify()` (the method the broker uses to
stop issuing descriptors), the owner check on the state directory, the
bound on the restore record's size, and the guard that stops upkeep
touching the kernel before provisioning.

**Why they survived.** Three patterns. (1) A later check produced the
same exception, so deleting the earlier one changed only the message —
and the test matched on a word the *test's own temporary path*
contained (`symlink`). (2) Boundaries asserted on one side only.
(3) Failure paths exercised only in bulk, where "some failure was
reported" was all that was asserted.

**Fix.** Tests added for each: one refusal per restore step, with the
exact failure text and a check that the remaining steps still ran;
`verify()` broken one property at a time with the exact answer
expected; both sides of every boundary; messages matched on text a path
cannot supply. Redundant guards that no behaviour depended on were
removed from the code rather than excused. The re-measurement is in
`CURRENT_STATE.md`.

**Family.** §55 again: passing is not evidence. Generalisation adopted
for this task: a new security-relevant module is not reported as tested
until its mutation result is, and the survivor count is reported beside
the test count every time.

### KF-130 — a mutant that made a test hang crashed the mutation tool and hid every mutant after it

**What happened.** Mutating `ipc.py` removed the size guard in
`write_message`. `test_the_writer_refuses_to_send_an_oversized_message`
then really sent the oversized message into a socket pair nobody reads,
with no timeout set, and blocked for ever. `tools/mutate.py` ran the
selection with a 600-second limit and did not catch `TimeoutExpired`:
the tool exited with a traceback after 5 of roughly 50 mutants, having
restored the module but reported nothing about the other 45.

Earlier the same day a different mutant (deleting the end-of-stream
check in the reader) spun at 90% CPU; it was killed by hand so the run
could continue, which was the same defect showing itself and should
have been treated as one then.

**Consequence.** A partial result that reads as a complete one if only
the last lines are looked at. Not the false perfect score of KF-126,
but the same shape: the tool's output did not mean what it appeared to.

**Fix.** `TimeoutExpired` is caught; the mutant is recorded under
`hung`, printed as `HUNG`, counted in `mutations_applied` and listed
apart from kills, and the run continues. The per-mutant limit is 180
seconds (`ANNULON_MUTANT_TIMEOUT`). A hang is reported apart because it
is a weak detection: nothing was asserted. The two tests that could
hang were given deadlines — the writer test a socket timeout, the
end-of-stream test a thread with a join limit — so those mutants are
now killed by an assertion.

**Test.** `tests/tools/test_mutate_baseline.py::test_a_mutant_that_hangs_the_tests_is_recorded_and_the_run_goes_on`
builds a module whose mutant turns a loop endless and requires the hang
to be named, the mutants after it still to be judged, the module
restored and the lock released.

**Family.** KF-126. A tool that infers a result from how a subprocess
ended must handle every way a subprocess can end.

### KF-131 — stopping the broker from its signal handler could deadlock and leave kernel auditing on

**Introduced and removed the same day; never committed.** Recorded
because the reasoning is the kind that recurs.

**What happened.** ADR-065 made `BrokerServer.stop()` restore the
telemetry stream, which takes the broker's lock. The CLI called
`stop()` from its SIGTERM handler. A Python signal handler runs on the
main thread, between bytecodes of whatever that thread was doing — and
the main thread is the one that serves requests and holds that lock
while deciding one. A SIGTERM arriving mid-request would have had the
handler wait for a lock held by the frame it had interrupted. The
broker would never exit and auditing would stay enabled until a kill
and a restart.

**How it was found.** By rereading the change for what mutation testing
cannot see, not by a test. Before ADR-065 the same handler was merely
slow in that situation (a five-second join), which is why the pattern
had looked safe.

**Fix.** `BrokerServer.request_stop()` only sets the stop flag and is
what the handler calls. The teardown runs in the CLI's `finally`, on
the main thread, after the request in progress has returned.

**Tests.** `TestLifecycle::test_a_stop_request_ends_serving_without_touching_the_lock`
holds the broker's lock, requests a stop and requires serving to end
without the stream being torn down. `test_the_real_broker_process_exits_cleanly_on_sigterm`
runs the CLI as a separate process on Darwin as an unprivileged user,
asks it for kernel telemetry it cannot have, and requires exit status 0
on SIGTERM with nothing left behind.

**Not tested.** A SIGTERM delivered at the exact moment a request holds
the lock, in a real process. The fix removes the lock from the handler
entirely, so there is nothing left to race; that argument is
`SUPPORTED_BY_STATIC_ANALYSIS`.

**Family.** Work done in a signal handler. Generalisation: a handler in
this codebase sets a flag and returns.

### External review, 2026-12-26 — seven findings, each checked against the code

A review supplied by the owner listed seven findings. All seven were
checked by reading the code they refer to and all seven are accurate.
Two were already recorded (the 37-of-54 enrichment failures, V2-REL-01;
the 25-of-4,000 overload result, SAFE-LOAD-01) and remain open. The
other five are KF-132 to KF-136.

### KF-132 — the Linux VM demonstration runs core and broker as root

**What is true.** `development/infra/lab/refvm_chain_verify.sh` is run
as root, starts `annulon.cli.broker` and `annulon.cli.agent` from the
same root shell, and writes a broker configuration whose `caller_uids`
is `{"0": "annulon-core"}`.

**Consequence.** That run demonstrates the chain — detect, request,
enforce, expire — on a real kernel. It demonstrates nothing about the
boundary between an unprivileged core and a privileged broker, because
there was no unprivileged core. The property AGENTS.md calls
load-bearing is, for the Linux deployment, shown by unit and IPC tests
and not by the deployment. `SAFE-FULLCHAIN-01` must not be cited as
evidence of privilege separation.

**Why it was built that way.** The Linux network tier reads tracefs,
which needs root. An unprivileged agent cannot open it. This is the
same structural problem ADR-062 decision 4 solved on macOS, and it was
never solved on Linux.

**Done now.** The script's evidence record states
`privilege_separation_exercised: false` and its verdict says what it
covers, so the artifact can no longer be read as more than it is.

**Not done.** The fix: a Linux telemetry stream behind the
`TelemetrySource` interface added by ADR-065, so the broker opens the
trace pipe and hands the core a read-only descriptor, and the VM run
starts the agent under its own uid. `NOT_IMPLEMENTED`.

### KF-133 — the service unit named an executable the package does not install

**What was true.** `infra/broker/annulon-core.service` ran
`/opt/annulon/bin/annulon-core`. `pyproject.toml` declares
`annulon-broker`, `annulon-agent` and `annulon-install`. There is no
`annulon-core` executable; the unit could not have started.

**Consequence.** The hardened unit — the artifact that carries
`User=annulon-core`, `NoNewPrivileges` and the capability bounding set
— had never been started as written. Every run used `python -m`.

**Fix.** `ExecStart` now names `annulon-agent`. A test requires every
`ExecStart` in `infra/broker/*.service` to name a declared entry point.

**Not verified.** That the unit starts under systemd on a real host.
`NOT_RUN`.

**Also noted while reading the units, and corrected after review.**
`annulon-broker.service` sets `LimitNOFILE=256`. I first wrote here
that, with KF-127 unfixed, one request carrying 254 descriptors "would
have filled the broker's table". That joined two observations from
different platforms: the leak was measured on Darwin, the limit belongs
to the Linux unit, and Linux documents that rights not received are
closed. Single-request exhaustion is therefore a `HYPOTHESIS` on both:
on Darwin the broker's effective descriptor limit was not measured, and
on Linux the leak itself was not. What is `VERIFIED` is narrower —
on Darwin 27.2 a plain `recv` leaves attached descriptors open in the
receiver, and the fix closes them.

### KF-134 — a probe that produced no output was recorded as BLOCKED

**What was true.** In `refvm_chain_verify.sh` the prober's result was
`echo "${out:-BLOCKED}"`. Any failure to run — `setpriv` or `python3`
missing, the four-second `timeout` firing, a crash — yielded no output
and was reported as `BLOCKED`, which is exactly the answer the
containment step expects. The script also had no verdict and no
meaningful exit status: it exited with the status of a trailing `tail`.

**Consequence.** The enforcement experiment could report containment
because its instrument broke. AGENTS.md: "an experiment that cannot fail
has not measured anything." The baseline `OPEN` reading is a partial
control — it shows the prober worked once — but not for the later
readings.

**Fix.** The prober now reports `OPEN`, `TIMEOUT`, `REFUSED`,
`UNREACHABLE`, `ERROR_<errno>` or `PROBE_ERROR`. The backend installs a
drop rule, so containment must show as `TIMEOUT`; `REFUSED` is a
service outage and is no longer mistaken for it. The bystander's `OPEN`
reading at the same moment is the control that the service was up. The evidence
record carries a computed verdict — `VERIFIED` only for the exact
expected pattern, `INCONCLUSIVE` if any probe did not answer, otherwise
`REFUTED` — and the script's exit status is that verdict.

**Verified in REF-VM the same day** (Ubuntu, kernel 6.8.0-147, arm64;
`docs/evidence/v2-rel-01-refvm-agent-chain-rerun-2026-12-26.json`).
The corrected script ran end to end: baseline `OPEN`/`OPEN`, contained
workload `TIMEOUT`, bystander `OPEN` at the same moment, recovered
`OPEN`, no probe errors, verdict `VERIFIED` — and the record states
that the verdict covers the containment chain only. The prober's
separate answers were then exercised as controls on the same kernel:

| condition | prober reported |
|---|---|
| listening port | `OPEN` |
| closed port | `REFUSED` |
| unroutable address (TEST-NET-3) | `TIMEOUT` |
| the prober's own command unavailable | `PROBE_ERROR` |

The third row is why `TIMEOUT` alone is not evidence of containment:
an unroutable destination looks the same. The bystander reading `OPEN`
against the same address and port at the same moment is what rules
that out, and the verdict requires it.

**Still not run:** the `REFUTED` and `INCONCLUSIVE` branches of the
verdict have not been produced by a real failing run; they are
`SUPPORTED_BY_STATIC_ANALYSIS`.

**Standing of the earlier evidence.**
`docs/evidence/v2-rel-01-refvm-agent-chain.json` records `OPEN`/`OPEN`
at baseline, `OPEN` for the bystander during containment and `OPEN`
after recovery — four readings the defect cannot produce. The one
reading it could have forged is the contained workload's `BLOCKED`. The
same artifact records the broker applying four actions and the journal
reaching `applied` and `released`, which is consistent with a real
block but is the product's own account, not an independent one. The
script also printed the rule listing to the console; that was not saved
in the artifact. So that single reading is *probably* real and is not
independently established by what was kept.

### KF-136 — a restriction's expiry exists only in the broker

**What is true.** The nftables backend writes the expiry time into the
rule's comment (`x=<epoch>`). Nothing in the kernel acts on it. The
broker's sweeper removes the rule. If the broker is stopped, crashes
and is not restarted, or is held down, a "temporary" restriction stays.

**What already limits it.** The unit has `Restart=on-failure`, and the
broker reconciles on start from its journal, so a crash followed by a
restart expires overdue rules. A broker that stays down does not.

**Consequence.** The design's claim is "narrow, reversible,
time-bounded". Time-bounded is conditional on the broker's liveness.
An attacker who can keep the broker down — KF-127 was one way — can
turn a restriction on a service into a lasting outage.

**Fixed for Linux nftables (ADR-066), verified on one profile.** Each
action's uid is an element with a lifetime in a set of its own; the
kernel removes it at the deadline. In REF-VM, with no Annulon process
alive, access returned after the deadline, and the previous mechanism —
run as the control — did not release. Evidence:
`docs/evidence/v2-exp-01-refvm-expiry-outage.json`.

**Still true.** Only that one kernel and architecture has been run. On
macOS and Windows there is no enforcement backend at all, so the
requirement has nothing to be met by yet.

**What the mutation pass on the backend then showed.** `nftables.py`
had 30 surviving mutants against its own test file, most of them in
code older than this change. Among them: the destination match and the
port match could each be deleted from a rule without a test failing —
a restriction broader than policy authorized — and `find` could return
*any* owned rule rather than the one for the action asked about. None
was a defect in the code; all were things the suite would not have
caught had someone introduced one. Tests were added; the backend is
now at 119 of 121, the two remaining being a redundant ownership check
behind `find` and a comparison whose two forms return the same value.

### KF-135 — the string `"false"` enabled containment proposals

**What was true.** `cli/agent.py` read `propose_containment` with
`bool(config.get(...))`. `bool("false")` is `True`. A configuration
holding the *string* `"false"` — what a templating tool, an environment
substitution or a hurried edit produces — started an agent that
proposed containment. The same coercion read `liveness_enabled` and
`process_table`, and `cli/broker.py` read `require_privilege` the same
way. Numbers were coerced too: `int(True)` would have been accepted as
a one-second containment, `"300"` as 300.

**Verified by the external review** on the installed baseline (commit
`c5b3dc9`), and reproduced here by reverting the fix: 16 of the new
tests fail against the original line.

**Consequence.** An operator who believed proposals were off could
have had them on. Of the four flags it is the one that fails toward
*action*; `require_privilege` failed toward the safe side by luck.

**Fix.** `annulon/cli/_config.py`: `flag`, `integer`, `number`. A value
of the wrong type — including `null` for a key that is present — is a
refusal to start that names the key and does not echo the value. Every
flag and every number in both entry points goes through them.

**Tests.** `development/tests/cli/test_strict_configuration.py`: 15
non-boolean values against each flag through the real `Agent`
constructor and `build_server`, with real booleans as the control; and
a guard over the syntax tree of every CLI module that fails if `bool`,
`int` or `float` is ever wrapped around a configuration lookup again —
the family, not the four instances.

**Not covered.** String-valued settings (`host_id`, paths) are still
passed through `str()`. A number where a path is expected becomes a
strange path, not a security decision; noted, not changed.


### KF-137 — the SDN host-hijack check is wired to the test double and not to the real controller adapter

**Reported by** the Codex review session on 2026-12-26 and confirmed
here by search: `SdnGuardApp.observe_probe_reply`
(`sdnguard/controller/app.py`) is called by tests that use
`FakeAdapter` and by nothing in `development/src`. The real OS-Ken
adapter never delivers a probe reply to it.

**Consequence.** The detection logic for a host claiming a new location
— send a probe to the old location, and treat a reply as evidence the
original host is still there — exists and is unit-tested, and cannot
fire on a real network. This is exactly what AGENTS.md forbids claiming
on: a capability shown only through a test double. The retained
OpenFlow run (`p6of01-20260920T081147Z`) recorded 6 host observations,
0 movements, 0 probes and 0 findings: it demonstrated visibility and
never exercised hijacking.

**Status.** `SDN_TOPOLOGY_DETECTION` is recorded as `REPORTED`; nothing
about host-location hijacking on a real datapath may be claimed.
`NOT_RUN` for real probe-reply correlation.

**Not done.** Wire the adapter's packet-in path to
`observe_probe_reply`, add it to the adapter conformance suite so the
fake and the real adapter are held to the same behaviour, and run a
legitimate move and a spoofed move on the existing OVS topology.

**A related caution.** A userspace network emulator was built the same
day (`development/infra/local/netlab`, uncommitted, another session's
work). It generates real protocol frames between simulated stacks. By
this project's own rule it is a development aid: a result obtained on
it is not evidence about a kernel, a switch or a host, and no
capability may be claimed on the strength of one.

### KF-138 — the macOS device verifier scored a crashed prober as a refusal

**Found** 2026-12-26, in the output of the first root run of
`infra/lab/refmac_broker_verify.py`, by reading the traceback printed
above twenty-one `VERIFIED` lines.

**What happened.** The role that asks the broker for a descriptor as an
unknown uid ran as `nobody`. The checkout sits under a home directory
that uid cannot traverse, so `from annulon.response.client import …`
raised `ModuleNotFoundError` and the role exited 1 with no result. The
verdict was `stranger.get("granted") is False or "error" in stranger`.
The crash satisfied the second half. The evidence file says so plainly:
`measurements.stranger = {"error": "role stranger produced no result",
"exit": 1}` beside `VERIFIED`.

**Family.** The same as review finding 06 (KF-134): the absence of an
answer read as the answer the author hoped for. I fixed that in the
Linux chain script and wrote the same mistake into the next verifier
the same day. A search of this verifier for the family found two more
shapes of it, neither of which fired in run 1: `!= "OK"` in two
verdicts (a missing key satisfies it), and "connections before the
descriptor are not reported", which would have passed if the five early
connections had never been made.

**A second defect the first hid.** Even with the import working, the
old role had gid `nobody` and the socket directory is `0750 root:<core
group>`. It would have been stopped by the filesystem, and the broker's
own authorization would still have gone unmeasured.

**Fix.** The role imports the client before dropping privilege; it runs
twice — inside the socket group, where only the broker can refuse, and
outside it, where the filesystem should — and records the raw
`connect` result separately from the broker's reason. The verdict is
`VERIFIED` only for `connect == OK`, `granted is False`, `reason ==
"unauthorized_caller"`; a grant is `REFUTED`; everything else is
`NOT_RUN`. A role that exits non-zero is an error whatever it printed.
`tests/response/test_device_verifier_verdicts.py` (23 tests) feeds the
verdict functions the recorded crash verbatim.

**Resolved by device run 2** (2026-12-26,
`docs/evidence/v2-tel-01-refmac-broker-verify.json`): inside the socket
group the stranger recorded `connect: OK, granted: false, reason:
unauthorized_caller`; outside it, `connect: EACCES`. Both are
`VERIFIED` on REF-MAC. What follows is the status as it stood between
the two runs.

**Status after run 1.** `an_unknown_uid_is_given_no_descriptor`: `NOT_RUN` on the
device. The broker's refusal of an unauthorized caller is
`SUPPORTED_BY_STATIC_ANALYSIS` (unit tests, mutation 87/0/1 hung). The
corrected role has not itself run as root: its first execution will be
the owner's re-run.

### KF-132 — resolution (2026-12-27)

Fixed by ADR-067. The broker owns the trace instance and hands the
core a read-only descriptor; the agent ran the full chain at uid 59001
with no capability (`docs/evidence/kf-132-refvm-separated-chain.json`,
`VERIFIED`, 14 answers). `refvm_chain_verify.sh`, which ran both as
root, is deleted and replaced by `refvm_separated_chain_verify.py`.
Scope: one kernel, one architecture, started by a lab script and not
by systemd. Building it exposed KF-139 to KF-142 below.

### KF-139 — the shipped broker and core units could not talk to each other

**What was true.** The broker's socket directory was created `0750
root:root` and the socket `0660 root:root`. The core unit runs as
`annulon-core`. That user cannot enter the directory. Nothing in the
broker's configuration could change the group. The macOS device
verifier had already recorded the same thing as a gap and worked around
it by hand.

**Why nobody saw it.** Every run started both processes as root.

**Fix.** `socket_group` in the broker's configuration (a group name or
gid). The directory and socket keep their modes and take that group.
It grants reach and nothing else: the broker still authorizes on the
peer's kernel-reported uid. The directory is handed over only if it is
a real directory, owned by the broker, and not world-writable.

**Evidence.** With the setting: a stranger *inside* the group reached
the socket and was refused by the broker (`unauthorized_caller`).
Without it (the control run): the core's uid got `EACCES` and the agent
exited. Offline: `test_socket_group.py`, 14 tests; mutation of the new
`ipc.py` code, 0 survivors.

**Not run.** As root on macOS.

### KF-140 — an unprivileged agent died on a traceback instead of saying what it lacked

**Found** by the first run of the new verifier, which asked whether
the pre-ADR-067 agent refuses cleanly when unprivileged. It did not:
`Path.is_dir()` raises on `EACCES` under Python 3.12 rather than
returning false, and `_locate_tracefs` let it through. The run is kept
as `kf-132-refvm-separated-chain-run1-refuted.json`.

**Fix.** A permission error while looking for tracefs is
`TracefsUnavailable` naming the uid and the paths; the agent command
adds which setting to change. Any other error is reported as itself.

### KF-141 — adopting a trace instance did not empty it

**What was wrong.** My first `TracefsTelemetry._write` opened without
`O_TRUNC` and wrote the value. For `trace`, the value is the empty
string, and a zero-byte write clears nothing: the kernel empties the
ring buffer on a *truncating open*. A broker killed with events in its
buffer would be followed by a broker that handed those events to the
core as current.

**How it was found.** By the model, not the kernel: the offline test
tree is ordinary files, where a non-truncating write of `512` over
`1408` leaves `5128`. The assertion on the buffer size failed, and the
same missing flag was the reason `trace` was not being cleared. The
first two kernel runs had passed, because neither restarted a broker
over a dirty buffer.

**Confirmed on the kernel both ways.** A crash-recovery stage was added
to the verifier (kill the broker, make five connections into the
unread buffer, start a new broker, read its descriptor as the core).
With the fix: none of the five pids appear. With the flag removed
again: all five appear and the verdict is `REFUTED`
(`kf-141-refvm-stale-buffer-control.json`).

**Family.** A write that "succeeds" and changes nothing. The
provisioning code reads back every `enable` it writes for this reason;
`trace` cannot be read back the same way, so the kernel run is its
check.

### KF-142 — the core's unit invited the operator to grant CAP_NET_ADMIN

`annulon-core.service` carried a commented line,
`AmbientCapabilities=CAP_NET_ADMIN`, "where the proc connector is
used". `CAP_NET_ADMIN` is also what changes packet filter rules: a
core holding it could apply or remove restrictions itself, and the
broker would be a formality — the exact property the file's first
comment says it protects. Measured on REF-VM, the connector needs no
capability (KF-99, and again in the ADR-067 probe). The line is
removed, the comment now says not to, and a test fails if a capability
grant reappears in the unit, commented or not.

### KF-143 — a replayed request id erased the broker's record of a live restriction

**Found** 2026-12-27 by the red team
(`infra/lab/redteam_compromised_core.py`), running as the core's own
uid against a real broker in a privileged container on Docker Desktop
(kernel 6.12.76-linuxkit). Not found by the 1,478 offline response
tests, none of which replayed the id of an action that was *live*.

**What happened.** The attacker applied one permitted restriction,
replayed its request id (denied, as it should be), then flooded. The
broker allowed 4 more against a limit of 4 active. Root, independently:
**5** drop rules in the kernel; the broker's status said **4** active
(`rt-01-docker-run3-refuted-kf143-with-states.json`).

**Root cause.** The journal keeps one latest record per action id. A
denial was journalled under the caller-supplied request id. For a
replay, that id names a live action, so the denial *replaced* its
record. From then on the broker did not count that restriction against
the limit, would not have expired it, would not reconcile it after a
restart, and answered a release with "no owned resource" while the rule
stood. Only ADR-066's kernel-held deadline still removed it; on the
backend before ADR-066 the restriction would have stayed until removed
by hand. A compromised core could repeat apply-and-replay to hold any
number of restrictions, bypassing `max_active_actions` (INV-014).

**Fix.** Two layers. The journal now refuses a second *first* record
under an id it holds (`ActionJournal.record`); later states go through
`transition`. The broker journals a denial whose id is taken under a
derived id (`<id>:dup-<n>`), with "duplicate of <id>" in the detail, so
the attempt is still recorded. The journal rule closes the family: any
path that reuses an id now fails loudly instead of overwriting.

**Evidence.** `tests/response/test_replay_does_not_erase_live_actions.py`,
9 tests, all failing on the previous code (checked by reverting it).
On the kernel: after the fix, 41 of 41 `VERIFIED`, kernel rules equal to
the broker's count (`rt-01-redteam-compromised-core-docker.json`); the
previous code run the same way, `REFUTED` on the limit and on the count
(`rt-01-docker-control-old-code.json`).

### KF-144 — a tracefs mount anyone can list exposes instance and event names

**Found** by the KF-132 verifier in a container where the harness
mounted tracefs itself, without `mode=700`: the core's uid could list
`/sys/kernel/tracing`, though it could not open the pipe, read stats,
write an enable or create an instance. Ubuntu mounts tracefs
`mode=700`; Docker Desktop's VM mounts it 755.

**What changed.** The mount is the host's to configure, so the broker
reports it: `status()["exposure"]` names the mode and says to mount with
`mode=700`. Not refused, because what leaks is names, not contents.
`kf-145-docker-own-pidns-run3-agent-refuses.json` records the run on the
755 mount, `kf-132-docker-host-pidns.json` the run on `mode=700`.

### KF-145 — in a nested PID namespace the sensor would attribute host pids to local processes

**Found** by running the KF-132 verifier in a container with its own PID
namespace. tracefs writes each event's pid in the kernel's initial
namespace. The container's probes were pids 41–45 to themselves; the
events the core read carried 24036 and up. A sensor resolving those
numbers locally names whatever local process shares the number. The run
contained nothing only because the liveness probe failed first
(`kf-145-docker-own-pidns-run1-refuted.json`). The sensor's own
description of the limitation ("PIDs are observed in the sensor's
namespace") was wrong.

**First fix, ineffective.** Read `NSpid` from `/proc/self/status`. The
repeat run started the agent in the exact configuration meant to be
refused: inside a container `/proc` is the container's, so `NSpid`
shows one pid (`…-run2-nspid-fix-ineffective.json`). Caught only
because the measurement was repeated.

**Fix.** The sensor refuses to start unless `/proc/self/ns/pid` has the
inode the kernel fixes for its initial namespace (`0xEFFFFFFC`).
Measured before relying on it: 4026533108 in a container's own
namespace, 4026531836 with `--pid=host`. The repeat run: the agent exits
naming the reason (`…-run3-agent-refuses.json`). 16 tests; removing the
check fails 4 of them.

### KF-137 — resolution (2026-12-27): the reply path is built, and three more defects were behind it

**Root cause, wider than reported.** Not only did the real adapter never
deliver a probe reply: the adapter *contract* had no inbound event for
one. `SecurityCore` covered switches, ports, host sightings and LLDP;
`observe_probe_reply` existed only on the controller and was reached only
by tests calling it directly. The real adapter would have turned the
victim's reply into an ordinary host sighting.

**Fix.** `ProbeReplyObserved` and `SecurityCore.on_probe_reply`. The OS-Ken
adapter recognises an ARP reply sent to the probe address
(`normalize.is_probe_reply`, shared with the tests) and emits it as a
reply, not a sighting. The controller matches it to the one outstanding
probe for that MAC, on the same connection generation, at the probed port.

**On a real switch** (REF-VM, Open vSwitch 3.3.9, OpenFlow 1.3, OS-Ken
4.2.2, the product's own launcher): `kf-137-ovs-hijack-detected.json` and
`…-run2.json`, both 11/11 `VERIFIED`. The victim's own capture shows the
probe arriving asking for its address and its reply leaving; the
controller journals the reply on the probed port; one hijack finding
names the impostor's port; nothing names the victim's; a legitimate move
raises nothing. Negative control, the pre-fix controller through the same
script: `kf-137-ovs-control-pre-fix-controller.json`, `REFUTED`.

Building it exposed KF-146, KF-147 and KF-148. With any one of them
present, the reply path alone would not have produced a correct finding.

### KF-146 — a second frame from the impostor cancelled the validation probe

**What happened.** On a move, the movement machine set `current` to the
new port, then probed the old one. A further frame at the new port took
the "same port: the host is where we thought" branch, cancelled the probe
and accepted the move. Any impostor sends more than one frame.
Reproduced through the controller: state `validating` → `learned`, probe
gone, the victim's reply no longer correlated, no finding.

**Tests that encoded it.** `test_benign_flap_back_to_the_original_port_cancels_validation`
re-observed the host at the *new* port (not the original, as its name
said) and asserted the cancel; `test_re_observation_at_the_current_port_clears_a_pending_probe`
asserted it directly. Both rewritten to the corrected behaviour with the
reason in their docstrings; this is the bug, not a requirement.

**Fix.** While validating, nothing but the probe's reply or deadline
settles the question. Frames are recorded as evidence once per port; the
location under question is not replaced. Evidence per host is now capped
at 32 lines (it was unbounded, and an attacker chooses how many frames
arrive).

### KF-147 — the probe asked for an address the impostor chose

**What happened.** The probe is an ARP request for the host's address at
its old port, and a host answers only for its own address. The address
was taken from the frame that triggered the move — the impostor's. On
OVS the victim received a probe asking for 10.10.0.4 and stayed silent
(`kf-137-ovs-baseline-before-fix.json`, independent capture). Two other
probes asked for no address at all: the move had been triggered by an
IPv6 frame.

**Fix.** The probe asks for the address the host held at its previous
location. With none known, it is not sent: resolved inconclusive, never
read as "the host left" (`probes_without_address`).

### KF-148 — after a correct detection, the victim's own port was accused

**Found** by the first real-switch run after KF-137/146/147 were fixed
(`kf-148-ovs-run-after-first-fix-refuted.json`): the first finding was
right, then the victim kept talking on its real port. The controller,
still believing the host was at the impostor's port, read that as a move
back, probed the impostor's port asking for the impostor's address
(which the host table had adopted from the spoofed frames), got the
impostor's answer, and raised a hijack finding naming **the victim's
port**. Enforcing, that is a quarantine of the victim. The pre-fix
controller, by a different route, did the same: its only finding named
the victim's port.

**Root causes.** (1) After a reply, `current` stayed the questioned port.
(2) Findings took their port from `current` rather than from the action
that raised them. (3) Any frame could change the address a future probe
would ask for.

**Fix.** A reply attests the host where it answered: that becomes
`current`, the questioned port becomes `suspect`, and the finding names
the action's port. While contested, frames at the suspect port are the
same incident (recorded once, no new probe) and frames at the attested
port do not clear it. The probe address lives in the movement state and
changes only on an uncontested sighting at the host's own port.

**Evidence.** 11/11 `VERIFIED` twice on OVS, with "no finding names the
victim's own port" as an explicit question; 2 probes instead of 4.

### KF-149 — incomplete ARP replies entered the evidence path

A reply missing the final byte still contained an opcode. The old
classifier accepted it and the installed adapter recorded a matched reply
and two findings in process. The adapter now requires a full Ethernet/IPv4
ARP layout, agreeing Ethernet and ARP addresses, and the probe's target
address. The core also matches the sender IP with the original request.
Unusable probe addresses immediately yield inconclusive evidence. Invalid
ARP replies addressed to the dedicated probe MAC cannot become sightings.

The parser also bounds IPv4 data by its declared length and withholds ICMP
fields on later fragments. See adapter/test_normalize.py and
adapter/test_probe_reply_path.py. VERIFIED with constructed messages on
OS-Ken 5.0.0. ARP has no authenticated request identifier. The switch
and its reports of ingress remain trust assumptions.

### KF-150 — a delayed timer extended the reply window

The manager accepted replies at and beyond the deadline until its next
expiry sweep. An explicit zero timeout also selected the default. Both
reply and expiry paths now apply the same monotonic boundary. Resolution
remains exactly once. Recent resolved IDs are evicted oldest first under
the existing capacity bound. This is local bookkeeping only.

VERIFIED by probes/test_manager.py and adapter/test_contract_and_controller.py
using a manual clock, including the 250 ms boundary and late timer cases.
Physical scheduling under load is NOT_RUN.

### KF-151 — stale connections and incomplete port lists supplied evidence

Events used the latest generation for a numeric switch ID even when the
old connection produced them. A superseded connection produced two
findings and could also remove its replacement. A multipart inventory
published its first part early. Invalid ingress port zero raised an exception.

OS-Ken now checks the connection object, waits for MAIN, matches a single
inventory transaction and applies intervening port changes before publishing.
Switch and port counts are bounded. Duplicate handshakes and late events
cannot republish a generation. VERIFIED in process with the installed
framework and a test send queue. A switch that never finishes its
inventory stays unavailable until disconnect. Pending connections use
capacity. New switch IDs are refused when history reaches the registry
limit. No physical switch or reconnect storm was tested.

### KF-152 — unavailable probes could be interpreted as silence

A down port still received PacketOut. A refused enqueue was called sent.
A probe survived a flap of either endpoint. A move between switches used
the generation of the claiming switch and could outlive its disappearance.
An unexpected send exception left the request eligible to expire.

Check the target switch's generation, current port availability and queue
acknowledgement. Invalidate only probes that depend on the lost endpoint.
Restore port availability on re-add. Disconnect cleanup runs even on a
resolution error and unexpected errors surface at the adapter boundary.
VERIFIED with installed adapter events, shared adapter contracts, simulated
time and injected errors. Queue acceptance cannot prove physical delivery.

### KF-153 — declared SDN installation could not run the controller timer

In a fresh Python 3.12 environment with os-ken 5.0.0, the process
instantiated the adapter and then failed to import eventlet. The listener
kept the failed process alive. The launcher now sleeps through OS-Ken's
own hub and sends timer events to the same application queue as Packet-In.
A close failure is logged and exits nonzero. The controller's final health
report includes adapter counters.

VERIFIED for local startup, timer delivery, report consistency, termination
and port release in adapter/test_controller_process.py with --loopback.
The test has no switch connected. Earlier OS-Ken versions are NOT_RUN.

### KF-154 — topology changes invalidated unrelated forwarding state

A cable down cleared every MAC entry. The session now removes entries
learned on the affected ports. Arrivals due on the same tick remain
visible to a link cut until individually consumed. VERIFIED in the
userspace engine by test_session.py for port-scoped eviction, same-tick
queue removal, interruption and recovery.

### KF-155 — event filtering left a hidden packet selected

The ARP-only browser view showed the ICMP packet for decision 22.
Selection now follows the visible subset, including when a filter has
no retained matches. VERIFIED by simulation.test.cjs and by changing
filters during a live three-router lab exchange.

### KF-156 — cleanup retried a write after the lab child exited

An unexpected process exit caused BrokenPipeError on flush and again
on close, leaving stdout open. Reap the child and close stdout before
disposing of the already-broken input stream. VERIFIED on macOS by
test_concurrent_steps_serialize_and_child_exit_is_final. Idle expiry,
explicit close and an over-budget response are separate test cases.

### KF-157 — an attack that silenced its victim also silenced the detector

Discovery reported a host using the gateway's MAC only if the gateway had
answered and so was known to own it. On REF-VM the forgery cut the gateway off,
it did not answer, and nothing was reported. Unit tests had both devices
answering. The check now also compares what a neighbour hears announced on one
port with where that address is learned. Family: a detector whose evidence comes
from the party under attack. VERIFIED on REF-VM, three runs, with the earlier
code REFUTED by the same check (docs/DISCOVERY.md).

### KF-158 — the newest host on the network was dropped from the map

snmpd caches its interface table, so a port attached seconds earlier had learned
addresses and no name. Discovery discarded addresses on ports it could not name,
without saying so. Such ports are now reported by bridge port number. Likewise
"no answer" and "an unreadable answer" are now separate lists. Family: a join
that silently drops rows it cannot match. VERIFIED on REF-VM and by unit test.

### KF-159 — asking for SHA-256 quietly produced MD5

macOS ships net-snmp 5.6.2.1, which does not know SHA-2. Told to use it, the tool
printed a configuration error, carried on with MD5, and authenticated. Measured
against an agent on localhost: the SHA-256 user failed, and an MD5 user with the
same secrets succeeded. Discovery discarded the message, so it would have sent
MD5-signed requests and reported only "no answer". Tools older than 5.8, or that
do not state a version, are now refused before any request. Family: a helper that
treats an unsupported security setting as a warning. VERIFIED on macOS with both
tools.

### KF-160 — a failed scan erased the last good map

A scan with no answers published an empty report over the previous one, which the
console rejects as invalid. The previous report is now kept and goes stale by its
own clock. VERIFIED on macOS from the command line and by unit test.

### KF-161 — a quiet computer was reported as gone

Repeated scans reported a host missing from three scans as silent. Switches and
routers forget any idle machine in minutes, so this was a false alarm for every idle
computer. It appeared on REF-VM for a server known only to the router and for two
computers with no known port. The first fix, exempting those, was not enough: the
same would have happened to every computer overnight. A host is now reported only
when its port is down. Two relatives were found by looking for the family. A router's
leftover entry could make an idle host look moved to the router, or hide that it was
unplugged. And a finding that several machines share a port was cleared when one
fell quiet. Family: absence from a cache read as absence from the world. VERIFIED on
REF-VM; controls `discovery-03-control-unwitnessed-silence.json` and
`discovery-03-control-idle-finding-cleared.json`.

### KF-162 — the mutation tool could judge one mutant by running another

Python reuses a compiled file when the source has the same size and the same time in
whole seconds. `<` to `<=` and `or` to `and` both add one character, so when the tests
took under a second the second mutant ran the first one's code. Noticed because a
mutant was killed in one run and survived the next. It can produce a false kill as
easily as a false survival. The tool now neither reads nor writes compiled files; its
regression test fails on the old tool. The six discovery modules were run again.
**Mutation results recorded earlier for other modules, where the tests run in about a
second or less, have not been, and are REPORTED until they are.** Family: a measuring
tool that reuses a previous measurement. VERIFIED on macOS by
`tests/tools/test_mutate_bytecode.py`.

### KF-163 — the console page sometimes loaded without its own scripts

The console answers one request at a time and left the queue of waiting connections at
Python's default of 5. A browser fetching the page's scripts together overflowed it, some
connections were reset, and the page stayed on "Reading local evidence". Measured on
macOS: 31 of 240 simultaneous requests reset, and 3 of 10 page loads stalled. With a queue
of 128: 0 of 240, and 0 of 30. It predates the change that found it. Family: a default
limit sized for one caller at a time. VERIFIED on macOS in Chrome; the regression test
fails with the old value.

### KF-164 — a flood of forged addresses would have blanked the map

The watcher tracks 8192 addresses and the console refuses a report of more than 1024
devices, so a flood would have turned the page to "invalid" while it was happening. Found by
comparing the two limits, not by a failing run. Version 2 reports list at most 1024 devices
and state how many are left out. Single-scan version 1 reports still have the problem.
Family: two components with different limits on the same data. VERIFIED by a unit test that
passes the watcher's report to the console's own reader.
