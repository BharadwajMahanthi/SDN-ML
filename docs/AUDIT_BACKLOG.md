# Audit backlog — unverified candidate findings

An adversarial audit on 2026-10-16 fanned seven readers across the
governance tooling, the privileged broker, the network evidence pipeline,
detection and attribution, the supply chain, the honesty of the project's
own claims, and input validation repo-wide. It produced **66 candidate
findings**.

**Almost none of them are verified.** Each finding was to be judged by three
independent readers instructed to refute it; the run exhausted its session
budget after 47 of 205 agents, so only the governance and supply-chain
dimensions completed that step. Everything below that is not marked
CONFIRMED or CLOSED is **one reader's unreviewed claim**, which is weaker
evidence than anything else in `docs/`. Several are probably wrong. They are
recorded because discarding them would lose real work, and because a finding
nobody wrote down is indistinguishable from a finding nobody had.

Status vocabulary is the project's own. A candidate here is `REPORTED` at
best, and becomes a KF only after it is reproduced by execution.

**Nothing in this file is a claim about the product.** It is a to-do list
for triage. Do not cite it as evidence of a defect or of an absence of one.

| # | severity | file:line | category | claim |
|---|---|---|---|---|
| 1 | **critical** | `development/src/annulon/detect/attribution.py:131` | attribution-correctness | **CLOSED (KF-65)** — The pid-reuse guard is unreachable in the delivery path: nothing ever supplies `expected_start_ticks` and `normalize.py` never captures `start_ticks` at event time, so `recorded` is always None and every live pid is unconditionally upgraded to CORRELATED with the current occupant's uid. |
| 2 | **critical** | `development/src/annulon/network/tracefs.py:491` | degraded-observation-reads-as-success | **CLOSED (KF-63)** — `attests_completeness` is computed from thread liveness, ring-buffer loss and reader error only — `self._unparsed` is excluded — so events lost to parse failure render as a complete, attested observation epoch with an empty `degraded_reasons`. |
| 3 | **critical** | `development/src/annulon/response/ipc.py:198` | availability-dos | **CLOSED (KF-62)** — The JSON depth limit is applied after json.loads has already recursed, so a deeply nested message raises RecursionError (not a ValueError/IpcError), which escapes read_message and the server's `except ipc.IpcError` at broker.py:541 and terminates the privileged broker's serve loop. |
| 4 | **high** | `development/infra/lab/refhost_release_validation.py:220` | check-cannot-fail | The REF-HOST release validation treats the substring "sensor_available" appearing in the agent self-check output as the pass condition, so a run where the sensor is unavailable still reports COMPLETE. | **CLOSED (KF-84)**
| 5 | **high** | `development/src/annulon/cli/agent.py:48` | claim-inflation | **CLOSED (KF-65)** — ADR-057's `ProcessTable` is absent from the shipped entry point — `annulon-agent` wires only the late-`/proc` `WorkloadResolver` and instantiates no process connector — while docs state the mechanism is in production and claim 40/40 attribution for it. |
| 6 | **high** | `development/src/annulon/detect/attribution.py:131` | confidence-inflation | **CLOSED (KF-65)** — The PID-reuse guard (`recorded != facts.start_ticks`) can never fire in the production pipeline because nothing ever populates `start_ticks`, so every still-alive pid is upgraded from PID_ONLY to CORRELATED with no reuse evidence whatsoever. |
| 7 | **high** | `development/src/annulon/detect/egress_policy.py:181` | degraded-observation-reads-as-clean | `DetectionResult.unattributable_violations` can never be incremented (`_violation` has no `return None` path), and unattributable egress violations are instead silently folded into `skipped_uncovered_workload`, so the detector's stated first refusal — "the observation still produces a finding, but the assessment says INCONCLUSIVE" — is not implemented. | **CLOSED (KF-88)**
| 8 | **high** | `development/src/annulon/detect/process_table.py:278` | misattribution | **CLOSED (KF-76)** — Confirmed by execution, and understated: lookup returned `attacker` at every moment from T0+8 to T0+12, including two seconds **before that process existed**. A multi-match is now refused as ambiguous rather than resolved toward the newest, with a non-overlapping lookup as the negative control. |
| 9 | **high** | `development/src/annulon/detect/process_table.py:310` | misattribution | **CLOSED (KF-77)** — Confirmed by execution: generation_mismatch incremented from 0 to 1 and the observation still came back CORRELATED with the new occupant's uid. lookup_detail now returns the reason and resolve refuses the /proc fallback for a known reuse boundary, while a genuinely unknown pid still falls back. |
| 10 | **high** | `development/src/annulon/network/normalize.py:148` | evidence-suppression | A NetworkContractError from the cosmetic `comm` field discards the entire observation (destination, pid and all) and records it only in `NormalizationStats`, which no health path reads, so the drop is invisible even in `unparsed_lines`. | **CLOSED (KF-86)**
| 11 | **high** | `development/src/annulon/network/normalize.py:217` | fabricated-field | `tgid=event.pid` asserts the thread-group id from a tracefs pid field that is actually the thread id, fabricating a process identity for any multithreaded workload. | **CLOSED (KF-87)**
| 12 | **high** | `development/src/annulon/response/policy.py:252` | authorization-bypass | **CLOSED (KF-64)** — The protected-destination check is skipped entirely when destination_cidr is None, so the broadest possible request (all egress) is allowed while every narrower request that names a protected address is denied. |
| 13 | **high** | `development/src/annulon/response/policy.py:200` | incomplete-fix | **CLOSED (KF-64)** — BrokerPolicy.load's fallback for protected_destinations lists only the two IPv4 entries, silently dropping the three IPv6 protections that the ProtectedScopes dataclass default carries, so a policy file that omits the key reintroduces KF-55. |
| 14 | **high** | `development/src/annulon/supply/manifest.py:256` | fail-open-authorization | **CLOSED (KF-58)** — The rollback-target restriction fails open: when no target is registered for the installed version, `expected is None` and any arbitrarily old genuinely-signed release is accepted under `--allow-rollback`, which is exactly the state `install()` leaves after a first install (state.rollback_to is None, so install.py:107 never registers anything). |
| 15 | **high** | `development/src/annulon/supply/manifest.py:284` | correctness | _compare() puts any non-numeric version segment ABOVE every numeric one, so a prerelease ranks as newer than its final release and the downgrade predicate is inverted in both directions. | **CLOSED (KF-85)**
| 16 | **high** | `development/tests/network/test_network_adversarial.py:431` | test-asserts-nothing | **CLOSED (KF-75)** — Confirmed by execution: all five parameters are double-escaped and contain no control byte, so both assertions were unreachable. The security property itself **holds** -- real newline, NUL, tab, CR, ESC and U+202E are all refused -- so this was a test defect, not a product vulnerability. Parameters de-escaped, three cases added, negative control added. |
| 17 | **high** | `docs/ASSURANCE_CASE.md:215` | claim-inflation | **CLOSED (KF-82)** — Confirmed: all six substitutions are recorded in v2-rel-02-signed-install.json, which has **no environment key at all**, so they cannot be attributed to any profile; the REF-HOST harness implements exactly one of the six. A3 restated; SIGNED_INSTALL_UPDATE_ROLLBACK now claims REF-HOST only. The artifact was deliberately not retro-labelled. |
| 18 | **high** | `docs/ASSURANCE_CASE.md:54` | claim-inflation | **CLOSED (KF-80)** — Confirmed: v2-safe-04-unauthorized.json records `Linux 6.12.76-linuxkit` / aarch64 -- REF-DEV -- and the cited REF-HOST artifact has `authorization: {outcome: applied, reasons: []}`, a positive control with **zero denial cases**. The load-bearing A1 claim asserted 13 actions defeated on a profile where none was attempted. Scope restated; running the denial suite on REF-HOST is the outstanding evidence. |
| 19 | **high** | `docs/ASSURANCE_CASE.md:58` | claim-inflation | **CLOSED (KF-81)** — Confirmed by enumerating the artifact: 8 cases exist, the table listed 13, and the prose two paragraphs below already said 'all eight'. Now 14 rows, each carrying an `evidence` column reading `physical, REF-DEV (<case>)` or `tests only`; 'stale or future-dated' split, since one row spanning two attacks read as physical evidence for both. |
| 20 | **high** | `docs/CURRENT_STATE.md:1009` | claim-inflation | **CLOSED (KF-83)** — Confirmed: three of five rows claimed REF-HOST closure on REF-DEV or unattributable evidence -- the attribution gap (also already contradicted by KF-65), IPv6 containment, and five of six substitution refusals. An 'on which profile' column added and the three rows restated. |
| 21 | **high** | `docs/capabilities.json:50` | profile-mismatch | **CLOSED (KF-78)** — Confirmed and much wider than stated: **8 of 10** SUPPORTED capabilities claimed a profile no cited artifact recorded, four of them REF-HOST on REF-DEV evidence. Root cause is that artifacts record their platform in five different shapes, so no checker could be written without reading all fifteen. check_capability_profiles now derives the profile from each artifact; SUPPORTED went 10 to 8 with no software change (ADR-060). |
| 22 | **high** | `tools/context_policy.py:143` | path-screening-bypass | **CLOSED (KF-69)** — Confirmed by execution: eight of twelve case-variant probes bypassed the boundary (`SECRETS/ca.key`, `lab.PEM`, `ID_RSA`, `.SSH/id`, `datasets/PRIVATE/a`, `PATENT/a.md`). On macOS's default case-insensitive APFS each opens the file the policy refuses. Both sides now casefolded. |
| 23 | **high** | `tools/memory_store.py:323` | type-coercion | **CLOSED (KF-74)** — Confirmed by execution in an isolated store: the bad line is appended, then rebuild_index raises, then **every later checkpoint is permanently refused** while validate() returns []. Fixed in three layers -- refuse before the append, tolerate existing damage, and report it as MALFORMED_RECORD_FIELD. |
| 24 | **high** | `tools/verify_all.py:368` | correctness | **CLOSED (KF-61)** — check_main_tip_gated returns WARN (not FAIL) both when there is no gate record for main and when the record names a different commit, so verify_all exits 0 for an ungated tip -- contradicting AGENTS.md:229, docs/DECISIONS.md:1119 and docs/CURRENT_STATE.md:1029, which all state it fails. |
| 25 | **high** | `tools/verify_all.py:379` | correctness | **CLOSED (KF-57)** — check_main_tip_gated trusts the record's stored `merge_eligible` boolean instead of re-deriving eligibility from the per-check statuses, and never checks schema_version or the `branch` field -- verify_all does not import merge_gate at all, so Gate.evaluate's re-derivation is bypassed. |
| 26 | **high** | `tools/verify_all.py:335` | gate-bypass | **CLOSED (KF-79)** — Confirmed by execution with a negative control: prose evidence naming no file returned OK, a non-existent bare filename returned OK, and the same file written with a `docs/` prefix returned FAIL. Every second item of every comma list in capabilities.json was a bare filename and therefore unchecked. |
| 27 | **high** | `tools/verify_all.py:164` | degraded-check-reads-as-pass | **CLOSED (KF-73)** — Confirmed by execution: a planted `API_SECRET = "wJalr...EXAMPLEKEY"` produced one finding, of the discarded kind, and the check returned OK. The rule is admitted; its two over-firing causes are fixed as KF-71 and KF-72; false positives went 26 to 0. |
| 28 | medium | `development/infra/lab/refhost_release_validation.py:166` | circular-evidence | The REF-HOST validation extracts the unverified wheel with `python -m zipfile -e` and then runs the installer out of that extraction (PYTHONPATH=.../bootstrap, line 170), so the verifier under test is supplied by the artifact under test — a harness that cannot fail for a malicious artifact, and a direct contradiction of its own docstring (line 12, "verified ... before anything is unpacked") and ADR-058 (docs/DECISIONS.md:1082). |
| 29 | medium | `development/infra/local/fullchain_experiment.py:103` | profile-mismatch | detect_profile is the only measured-profile code in the repository, so every other evidence artifact records no profile at all and capabilities.json assigns profiles by hand -- the condition KF-52's fix was supposed to remove. |
| 30 | medium | `development/src/annulon/cli/agent.py:44` | capability-not-in-delivery-path | The only production entry point instantiates `NetworkLivenessMonitor` but never calls `run()`, so no liveness probe is ever fired in the delivery path and `status()` is permanently NEVER_PROBED. |
| 31 | medium | `development/src/annulon/detect/process_table.py:148` | clock-skew | The table timestamps generations with wall-clock `datetime.now()` while observations are timestamped from a boot time cached once plus an ftrace timestamp, so any drift above the 2-second tolerance makes every lookup miss and silently diverts resolution to the unchecked `/proc` fallback. |
| 32 | medium | `development/src/annulon/detect/process_table.py:300` | crash | `resolve` copies the raw `/proc/<pid>/comm` string into a `ProcessRef`, whose `_COMM` validator rejects anything outside printable ASCII, so an unprivileged process can make attribution raise and silently discard an entire observation batch. |
| 33 | medium | `development/src/annulon/network/normalize.py:228` | false-flow | `_from_state` hard-codes `Direction.OUTBOUND` for the TCP_ESTABLISHED and ex-ESTABLISHED branches, so every inbound connection is recorded as an outbound flow from this host to the remote peer. |
| 34 | medium | `development/src/annulon/network/normalize.py:123` | silent-degradation | `_read_boot_time` silently falls back to `datetime.now()` when /proc/stat has no readable `btime`, fabricating every `observed_at` as now+uptime with no flag, counter or health field to say the timeline is unreconstructed. |
| 35 | medium | `development/src/annulon/response/broker.py:191` | audit-evasion | Target.service_name is never length-bounded, so an oversized value makes the DENIED journal record exceed the journal's 16 KiB per-record cap, and _journal_safely swallows the JournalError, leaving a refused privileged request with no durable audit record. |
| 36 | medium | `development/src/annulon/response/broker.py:259` | error-handling | _release calls self._enforcer.release() without catching EnforcementError, so a release that the backend refuses is answered as MALFORMED_REQUEST and leaves the journal entry in its OS-holding state with no ROLLBACK_REQUIRED transition. |
| 37 | medium | `development/src/annulon/response/contract.py:356` | type-coercion | `destination_cidr=destination or None` coerces an empty-string CIDR to None, silently widening a privileged action from one address to the whole host instead of refusing a malformed value. |
| 38 | medium | `development/src/annulon/response/nftables.py:488` | false-containment-claim | _port_match hardcodes `protocol: "tcp"`, so a port-scoped containment restricts only TCP, while coverage_for ignores the port entirely and the broker reports only address-family coverage. |
| 39 | medium | `development/src/annulon/response/policy.py:119` | config-validation | BrokerPolicy.load never parses protected_destinations entries and covers_destination's try/except guards only the requested CIDR, so one unparseable protected entry turns every scoped request into a broker fault while unscoped requests stay allowed. |
| 40 | medium | `development/src/annulon/supply/install.py:128` | toctou | install() is verify-by-path then use-by-path: the artifact is hashed inside verify_manifest and then re-opened by pip from the same path, with no copy to a private directory, no fd pinning and no re-check, so the verified bytes and the installed bytes need not be the same file. |
| 41 | medium | `development/src/annulon/supply/install.py:142` | claim-inflation | The signed `rollback_to` field is parsed and never enforced: install() records `rollback_to=state.version` (whatever happened to be installed before) instead of `result.manifest.rollback_to`, so the enforced rollback target is local history, not the version the release signed. |
| 42 | medium | `development/src/annulon/supply/install.py:110` | missing-binding | `package` is a signed manifest field that nothing ever compares: install() never checks that the manifest describes annulon, and InstallState records no package, so version state is keyed globally across every artifact the signing key touches. |
| 43 | medium | `development/src/annulon/supply/install.py:51` | fail-open-authorization | **CLOSED (KF-60)** — InstallState.load() maps every unreadable or foreign-shaped state file to an empty state ("No state is a first install, not a failure"), silently disabling the only downgrade control, and the resulting report is byte-identical to a genuine first install. |
| 44 | medium | `docs/ASSURANCE_CASE.md:115` | claim-inflation | Four rows of the A2 "physically attempted, and defeated" table correspond to no key in any evidence artifact and no case in the liveness harness, and one of them is listed elsewhere as explicitly not supported. |
| 45 | medium | `docs/ASSURANCE_CASE.md:185` | unsupported-measurement | Two of the four mutation-testing figures cited as the assurance case's falsifiability evidence appear nowhere else in the repository, and a third contradicts the number recorded in KNOWN_FAILURES. |
| 46 | medium | `docs/CURRENT_STATE.md:71` | doc-contradiction | The "What does NOT exist yet" section of the document every session is required to read states that components which are shipped and tested do not exist. |
| 47 | medium | `docs/CURRENT_STATE.md:178` | stale-claim | **CLOSED (fixed this session)** — The standing OWNER_ACTION_REQUIRED blocker claims publishing is blocked and that the published repository contains no Annulon work, but origin/main already points at the current HEAD. |
| 48 | medium | `docs/capabilities.json:104` | profile-mismatch | SDN_TOPOLOGY_DETECTION is recorded as demonstrated on REF-DEV and "not re-validated on REF-HOST", but CURRENT_STATE records the OVS/OpenFlow verification as having run on Ubuntu 24.04.4 / kernel 7.0.0-1012-aws -- the REF-HOST platform. |
| 49 | medium | `tools/merge_gate.py:222` | correctness | check_checkpoint matches any journal record whose task_id equals the argument anywhere in the whole journal, ignoring the record's `base_commit` and recency, so the memory checkpoint does not bind the task id to the commit being gated -- yet ADR-059 (docs/DECISIONS.md:1138) relies on it as the sole task-identity verification now that branch_matches_task abstains to NOT_APPLICABLE on main. |
| 50 | medium | `tools/redact.py:180` | under-redaction | **CLOSED (KF-70)** — Confirmed by execution: the canonical AWS example written with dots instead of slashes passed through completely unredacted, as did a dotted four-word passphrase assigned to a `password` variable (spelled out in KNOWN_FAILURES, which is allowlisted for exactly this reason -- writing the literal here made the repaired check fail on this very file, which is the clearest evidence it works). Segments are now each tested with `_IDENTIFIERISH` plus an entropy backstop. |
| 51 | medium | `tools/redact.py:204` | over-redaction | **CLOSED (KF-71)** — Confirmed by execution: "The auth: boundary is the load-bearing property" was a HIGH finding, so the memory store refused the record. Exempt now when the value is a short word and the sentence continues; `password: hunter2` still masked, with the residual YAML risk stated. |
| 52 | medium | `tools/safe_exec.py:83` | false-claim-in-code | The comment claims the echoed command line is redacted so a credential like `mysql -pSECRET` cannot leak, but _SECRET_NAME's `(?<![A-Za-z0-9])` lookbehind can never match a short-flag-glued value, so the credential is echoed verbatim with 'redaction: none'. |
| 53 | medium | `tools/safe_exec.py:35` | path-screening-bypass | screen_arguments only screens arguments that exist as filesystem paths, so git revision syntax reaches a blocked path's content through an allowed command. |
| 54 | medium | `tools/verify_all.py:238` | degraded-check-reads-as-pass | check_key_material inspects only the first 8192 bytes of each tracked file, so private key material past that offset is invisible to the check whose stated purpose is that it 'cannot afford a filter'. |
| 55 | low | `development/src/annulon/network/normalize.py:306` | width-assumption | The unsigned-to-signed fold for a connect() return hard-codes a 64-bit width (`value >= 1 << 63`), so on a 32-bit kernel no errno is ever folded and EINPROGRESS is classified OTHER_ERROR. |
| 56 | low | `development/src/annulon/response/broker.py:160` | type-coercion | The envelope schema-version check uses a bare `!=` against the integer 1, so `true` and `1.0` pass as schema version 1 -- the exact bool-as-int defect that contract._require_int was written to eliminate. |
| 57 | low | `development/src/annulon/response/from_finding.py:164` | scope-inflation | _destination parses the destination evidence attribute with rpartition(":"), so a value carrying an address without a port fails to parse and is silently skipped, widening the proposal from one host to all egress. |
| 58 | low | `development/src/annulon/response/nftables.py:472` | canonicalization-asymmetry | _destination_match does not unmap a v4-mapped IPv6 CIDR although policy.covers_destination does, so the two layers disagree about what ::ffff:A.B.C.D means and the installed rule matches no real traffic while the broker reports it as applied. |
| 59 | low | `development/src/annulon/response/policy.py:258` | off-by-one | The rate limit uses `>` against a count of only the prior requests, so max_requests_per_minute+1 requests are permitted per minute, and the boundary test asserts the off-by-one as correct. |
| 60 | low | `development/src/annulon/supply/install.py:170` | error-handling | main() returns the exit status of verification, not of installation: `return 0 if report.get("verified") else 1` reports success when the manifest verified but pip failed and nothing was installed. |
| 61 | low | `development/src/annulon/supply/install.py:11` | claim-inflation | The module's crash-safety claim is false: `pip install --upgrade --target` overwrites the target tree in place, so the state file's "previous version" is not what is on disk after a crash mid-unpack, and no post-install integrity check exists to detect the mixed tree. |
| 62 | low | `development/src/sdnguard/v2/mapping.py:50` | dead-reference | Code and docs cite four ADR numbers that are not defined anywhere in docs/DECISIONS.md, so the decisions the code says it implements cannot be read. |
| 63 | low | `development/tests/adapter/test_contract_and_controller.py:43` | test-double-claim | The adapter contract suite runs only against FakeAdapter; the real OsKenAdapter never runs it, yet SDN_TOPOLOGY_DETECTION is SUPPORTED without recording that gap as a limitation. |
| 64 | low | `docs/ACCEPTANCE_CRITERIA.md:56` | doc-contradiction | ACCEPTANCE_CRITERIA says "A3 is explicitly out of claim" while ASSURANCE_CASE adds a claim named A3, so the two canonical documents state opposite things about A3's status. |
| 65 | low | `docs/ASSURANCE_CASE.md:190` | stale-claim | The defect-history argument states a failure count that does not match KNOWN_FAILURES.md. |
| 66 | low | `tests/tools/test_validation_anchors.py:66` | claim-inflation | The only test mapped to invariant 19 ('A whole-token validation regex never admits a trailing newline') scans re.compile call sites exclusively, so an inline re.match with the exact KF-43 pattern, and any start-anchored pattern with no end anchor, are invisible to it. |

## Closed since this file was written

Twelve of the 66 are now closed as KF-56 through KF-65, each reproduced
by execution with a negative control before being fixed. The three
`critical` candidates listed below as the first things to reproduce have
all been reproduced: two were real and are fixed (KF-62, KF-63), and the
third was real in a way the finder understated — the pid-reuse guard is
not merely unreachable, the capability built on it was claimed SUPPORTED
from a harness the shipped agent does not resemble (KF-65).

That is three for three on the criticals, which is a reason to take the
unverified remainder seriously rather than a reason to trust it: these
were the three the audit rated highest, and no verifier reviewed any of
them.

## Found outside this file

KF-66, KF-67 and KF-68 are not in the table. `check_cloud` had no tests
at all, and this audit did not look at it; the three defects in its
fourteen lines were found while answering an unrelated question about AWS
credits. One region of eighteen was queried, a failed query was read as a
count of zero, and the credential check inspected the one profile that
was healthy while account-root keys sat in the machine's default chain.

The lesson for the rest of this table is about coverage of the audit, not
of the code: an audit that produced 66 candidates produced none here,
because the function is short, looks obvious, and has no tests to read.

KF-72 is likewise not in the table. It was found while fixing row 27 and
is the reason row 27 existed: `\s+` as an assignment separator crossed
newlines, so Python's bare `pass` statement read as an assignment taking
the next line's first token as its value. That noise is what the row-27
filter was suppressing.

## Triage of 2026-12-04

Four rows closed: 22, 27, 50, 51, as KF-69, KF-73, KF-70 and KF-71. All
four were real, each reproduced by execution with a negative control
before any fix. Two were each other's cause — the `assigned_secret` rule
over-fired on prose (51), so the committed-secrets check discarded every
finding the rule produced (27), which made it blind to the commonest
committed-credential shape.

**Running score on reproduction: 7 of 7.** Three criticals and four of
the tools-layer rows have now been checked, and every one was a real
defect. Two were understated by the finder rather than overstated: row 27
described a check that "can never fail" and the more precise statement is
that suppressing a noisy rule removed it while leaving its name in the
code; row 22 described a bypass and the more precise statement is that
the gateway served the protected files, on the project's own Tier 1
platform.

That remains a reason to take the unverified remainder seriously, not a
reason to trust it. 43 rows are still one reader's unreviewed claim.

### Second pass, same day

Four more closed: 23, 16, 8, 9 as KF-74, KF-75, KF-76 and KF-77. **Running
score on reproduction: 11 of 11.** Two were understated by the finder
(rows 8 and 23), one was overstated in severity class but exactly right as
written (row 16 is a vacuous test, and the property it fails to test
nevertheless holds), and KF-72 was found as a side effect.

Nothing triaged so far has turned out to be a false alarm. That is now a
strong enough pattern to say the remaining rows deserve the same
treatment, while remaining true that **none of them is evidence until
reproduced** — the value of this file is the reproduction, not the claim.

### Third pass: the claim-inflation cluster

Rows 17, 18, 19, 20, 21 and 26 closed as KF-80, KF-82, KF-81, KF-83,
KF-78 and KF-79. **Running score on reproduction: 17 of 17.**

These six were one defect wearing five faces: nothing bound a profile
claim to an artifact recording that platform, so every document was free
to say REF-HOST about a REF-DEV run, and three did — including the A1
denial table, which is the load-bearing claim of the assurance case.
ADR-060 records the structural fix, and `SUPPORTED` capabilities went
10 → 8 with no change to the software.

Two findings were understated by the finder. Row 21 named two
capabilities; eight were affected. Row 18 described a scope error; the
cited REF-HOST artifact contains no denial case at all, so the figure
being promoted was not a weaker measurement but an absent one.

Worth recording about method: three of the six corrections turned out to
be **missing citations rather than false claims** — the REF-HOST evidence
for `NETWORK_TELEMETRY_TRACEFS` and `NETWORK_SENSOR_LIVENESS` existed and
was simply not cited. Reading the evidence before editing the claim is
what separated those from the two that genuinely had none.

**Not yet triaged: 33 rows.** The highs among them are 4, 7, 10,
11, 15, 17, 18, 19, 20, 21 and 26. Rows 10, 11 and 7 concern network
normalisation and egress assessment, which is where the delivery path
already lost a capability claim (KF-65), and rows 17 to 21
are claim-inflation in `ASSURANCE_CASE.md` and `capabilities.json`, which
can be checked by reading the cited artifacts without running anything.

## Triage order

66 candidates: 3 critical, 24 high, 27 medium, 12 low; 5 already closed.

The three `critical` candidates are the ones to reproduce first,
because each alleges the same failure the project most guards against — an
observation or a guard that is absent while reading as present:

1. `attribution.py` — the pid-reuse guard may be unreachable because nothing
   populates `start_ticks`, which would mean confidence is upgraded from
   PID_ONLY to CORRELATED without evidence. This bears directly on
   `ATTRIBUTION_*` capability claims.
2. `tracefs.py` — `attests_completeness` may exclude `_unparsed`, which would
   let events lost to parse failure render as a complete, attested
   observation. This is the A2 claim's core.
3. `ipc.py` — the JSON depth limit may be applied after `json.loads` has
   already recursed, making `RecursionError` escape as an unhandled error.

Each needs an executed reproduction with a negative control before it is
written up, and each may turn out to be a misreading. Record the outcome
either way: a candidate disproven by execution is worth as much as one
confirmed, and is the cheaper of the two to lose track of.

## Fourth pass: the last of the `high` rows (2026-12-05)

Rows 4, 7, 10, 11 and 15. **All five real**, which takes the running
reproduction score to **22 of 22**. Four further defects were found while
fixing them — KF-89 to KF-92 — three of those by mutation-testing the modules
that had just changed.

**No `high` rows remain open.** 31 of 66 rows are closed; the 35 still open
are 23 `medium` and 12 `low`.

Recorded in `docs/KNOWN_FAILURES.md` as KF-84…KF-92.

### What the five had in common

Nothing, structurally — unlike the previous pass, where five findings turned
out to be one defect wearing five faces. These were five separate mistakes in
four modules. What they shared was a direction: **every one of them made the
system look better than it was.** A validation that could not fail. A
downgrade refusal that did not refuse. A connection erased by its own label.
A process identity asserted rather than read. A counter that said "nothing
went unattributed" because it could not say otherwise.

### The two worth knowing about

**KF-86 is an evasion primitive, not a parsing bug.** `comm` is documented in
the contract as "useful for humans, never an identity", and a process sets its
own with `prctl(PR_SET_NAME)` — arbitrary bytes. The normaliser passed those
bytes to `ProcessRef`, whose contract refuses non-printable ASCII, and caught
the error by discarding the entire observation: destination, port and pid
along with the name. Measured against the same connection to
`203.0.113.9:443`, `comm="curl"` produced an observation and
`comm="evil\x01proc"` produced none. Rename yourself and your outbound
connections never reach the egress detector. The drop was counted in
`NormalizationStats.unusable_fields`, which `Agent.turn()` did not report, and
`trustworthy_absence` — derived from ring-buffer loss, not from normalisation
drops — stayed `true` throughout.

**KF-85 needs no forgery.** `_compare` sorted every non-numeric version
segment above every number, so the project's own signed `1.0.0-rc1` replayed
over an installed `1.0.0` was not a downgrade at all. The refusal exists for
exactly that attack — "an attacker who cannot forge a signature can still
serve an older signed release" — and the comparison it rested on was inverted.

### Mutation testing earned its place in this pass

Three of the nine defects came from it, after the suite was green:

| module | before | after |
|---|---|---|
| `supply/manifest.py` | 56 killed, 12 survived | 69 killed, 1 survived |
| `detect/egress_policy.py` | 28 killed, 11 survived | 38 killed, 1 survived |
| `network/normalize.py` | 47 killed, 5 survived | 48 killed, 4 survived |

The remaining five survivors are **equivalent mutants, named individually**
in KF-89 and KF-92 — four shielded by the `Endpoint` contract rejecting
exactly what the guard rejects, one a `>`/`>=` on a branch reached only when
the operands already differ. None is averaged into a score.

Two findings came specifically from *writing the per-guard tests*, which is
the argument for writing them that way: KF-90 (`schema_version: true` parsing
as version 1, because `True == 1`) surfaced as a failing parametrised case,
and KF-91's `remote is None` guard turned out to be unreachable from the test
written for it — a `CONNECT_RESULT` is filtered one guard earlier, so the
assertion passed while the guard was never executed. The surviving mutation
is what exposed that.

### Three method notes

**A fix is new code and inherits none of the assurance of what it replaced.**
KF-92 is a guard added by the KF-86 fix, untested by the KF-86 tests. Every
one of this pass's second-half defects was in, or exposed by, code written
earlier in the same pass.

**A requirement was nearly lowered, and an existing test caught it.** The
first KF-85 fix zero-padded release tuples, making `1.0` and `1.0.0` equal —
which would have let `1.0` be served over an installed `1.0.0` without the
refusal firing. `test_versions_compare_numerically_not_as_text` already
asserted `_compare("1.0.0", "1.0") == 1` and was right. The padding was
removed and the *new* test was corrected to match the stricter existing
contract, not the other way round.

**Two auditor framings were wrong in detail while right in substance.** Row 7
said unattributable violations were "silently folded into
`skipped_uncovered_workload`" — the fold is real, but it happens before
`_violation` is ever called, so the mechanism is the conflated `_rule_for`
return rather than the dead counter the row pointed at. Row 15 said the
predicate was "inverted in both directions", which is exactly right, and
understated the reach: it applies to any version the grammar accepts, which
includes `1.0.0a` and `2.0.0+build`.

### Exact next action

No `high` rows remain. The 23 `medium` rows are the next free work; rows 24,
25, 27 and 43 are the ones touching gate and installer correctness and should
go first. Reproduce each by execution with a negative control before any fix,
per ADR-049, and mutation-test every module that changes.

The highest-value outstanding work in the project is still not in this file:
**one REF-HOST run of the unauthorized-request denial suite.** A1 rests on
eight denials that have only ever executed on REF-DEV.
