# COASP COVERAGE — how the offensive-AI curriculum maps onto Annulon

**Source.** The owner's copy of EC-Council's *Certified Offensive AI
Security Professional* courseware (10 modules, 1002 pages) in
`~/Downloads/COASP-Tools/`. The book is the owner's licensed material; it
is not copied into this repository, and nothing below quotes it beyond
module and section titles.

**How it was read, stated exactly.** The text was extracted locally. For
every module the learning objectives and the titles of its defensive
sections were read; the defensive sections of modules 7 and 10 were read
in part. **The remaining body text — most of the 1002 pages — has not
been read line by line**, and the lab tools shipped beside the book have
not been opened or run. This document is therefore a map of *topics*
against the product, sufficient to show where the gaps are. It is not a
claim that every practice in the book has been checked.

**Why the mapping is not one-to-one.** The book teaches how to attack
systems that *are* AI: models, LLM applications, agents, training
pipelines. Annulon today contains no model and no LLM; `AI_TOOL_AUTHORIZATION`
is `NOT_IMPLEMENTED` and AI work is deliberately held behind the Ubuntu
release blockers. So the book bears on this project in three different
ways, and each row below says which:

- **A — applies now, to the product.** A principle the book teaches for
  AI systems that Annulon applies to itself.
- **B — applies now, to how the product is built.** Annulon is developed
  with LLM agents. The development pipeline is an agentic AI system and
  is a legitimate target.
- **C — a requirement on future work.** Becomes binding the day a model
  or an LLM enters the product, or when the owner's goal of defending
  deployments against AI-driven attackers is implemented.

Statuses use the vocabulary of AGENTS.md §4.

## Module by module

| # | Module | Bears on Annulon as | What exists | Status | Gap |
|---|---|---|---|---|---|
| 1 | Methodology; defensive foundations (defense in depth, zero trust, least privilege / least agency, continuous monitoring, human oversight, secure by design, incident management) | **A** | The broker boundary: the core holds no privilege and can ask for two narrow, time-bounded things (ADR-046, ADR-048). Peer identity from the kernel, never the payload. | `VERIFIED` on REF-VM for containment; see `CURRENT_STATE.md` | Human-oversight path for containment decisions is not designed. ADR-049 names MITRE ATLAS and OWASP as requirement sources, and `PADMAVYUH_ARCHITECTURE_V2.md` cites three individual OWASP LLM risks (LLM01, LLM06, LLM08) as design references. There is no ATLAS technique-level mapping, and no table tying each threat to a control and a test, which is how the book organises its material. |
| 2 | Reconnaissance and OSINT exposure (leaked keys, prompts, configs; hardening repositories and dashboards; rate limiting endpoints) | **B**, and **A** for secrets | `tools/redact.py`, blocked paths in `context_policy.yaml`, secrets check in `verify_all.py`. KF-35 (three committed CA private keys) and KF-19 (cloud root keys) are this module's subject matter and are recorded as compromised. | `SUPPORTED_BY_STATIC_ANALYSIS` | KF-35 keys are still in published history (owner decision pending). The pre-commit secrets scan sees only tracked files (recorded 2026-12-26). No exposure review of the public repository as an attacker would do it. |
| 3 | Vulnerability scanning and fuzzing; monitoring behaviour under test | **A** | Seeded fuzz of the broker's message parser and of the BSM record parser; golden fixtures from the platform's own library; mutation testing of ALLOW/DENY predicates. | `VERIFIED` offline | No coverage-guided fuzzer; no fuzzing of the SDN adapter's wire inputs. |
| 4 | Prompt injection and LLM application attacks; secure LLM application design | **B** now, **C** later | Development: retrieved text is treated as data, not instructions (`RESEARCH_LEDGER.md`); gateway tools bound what a hosted model sees. | `SUPPORTED_BY_STATIC_ANALYSIS` (process rule, not mechanism) | **C1 below.** Host telemetry is attacker-written text. |
| 5 | Adversarial ML and model privacy (evasion, extraction, inference; robustness) | **C** | Nothing: detection is deterministic policy, not a model. | `NOT_IMPLEMENTED` | **C2 below.** |
| 6 | Data and training pipeline attacks (poisoning, backdoors; secure MLOps) | **C** | Nothing: there is no training pipeline. | `NOT_IMPLEMENTED` | **C3 below.** |
| 7 | Agentic AI: excessive agency, model-to-model attacks, resource exhaustion, least-privilege tools, capability scoping, runtime quotas | **A** and **B** | See the table that follows — this is the module Annulon's design matches most closely. | mixed | Inter-agent integrity between the two development agents is a convention (claims, checkpoints), not a mechanism. |
| 8 | AI infrastructure and supply chain (provenance, configuration baselines, SBOM/MBOM, workload isolation) | **A** | `annulon/supply`: signed manifest, verified install, update, rollback (`SIGNED_INSTALL_UPDATE_ROLLBACK`). | `SUPPORTED` | No SBOM is generated. No dependency pinning with hashes is verified at install. No documented configuration baseline for a host running the broker. |
| 9 | Security testing, evaluation, assurance and reporting | **A** | ADR-049 doctrine; assurance classes reported individually with `NOT_RUN` stated; mutation survivors named, never averaged; suite rotation (ADR-063). | `VERIFIED` (process) | No written test plan per capability in the form the module describes (scope, entry and exit criteria, residual-risk sign-off). |
| 10 | Incident response and forensics (AI-specific incidents, logs and telemetry as evidence, chain of custody) | **A** | Evidence layer; append-only action journal written before the OS is touched; preserved probe artifacts in `docs/evidence`. | `SUPPORTED_BY_STATIC_ANALYSIS` | **Chain of custody is weak.** Evidence artifacts are not hashed at acquisition, the journal is not hash-chained, storage is not immutable, and access to evidence is not recorded. No incident playbooks. |

## Module 7 against the broker, practice by practice

The book's least-privilege and runtime controls for *agents* are stated
for LLM agents calling tools. Annulon applies the same shape to its own
core: the core is treated as a component that may be compromised or
simply wrong, and the broker is the tool boundary.

| Practice (module 7) | In Annulon | Evidence |
|---|---|---|
| Action-specific authorization, constrained parameters | Two action types; typed, versioned request; unknown fields rejected | `tests/response/test_action_contract.py`, `test_authorization*.py` |
| Time-bound grants, revoked regardless of task state | Every restriction carries a TTL; expiry runs in the broker, so killing the core cannot make it permanent | `test_broker_lifecycle.py` |
| Context-aware enforcement | Policy names permitted targets, protected uids and destinations; host and boot identity bound into the request | `test_authorization_boundaries.py` |
| Non-transitive privilege | The right to request containment does not confer the right to read telemetry — separate lists (ADR-065) | `test_telemetry_grant.py` |
| Quotas | Per-caller request rate; cap on active actions; per-caller cap on descriptor grants; bounded message size, depth and backlog | `test_broker_fuzz.py`, `test_telemetry_grant.py` |
| Identity from the platform, not the message | Peer credentials from the kernel; an identity claimed in a payload is ignored | `test_broker_ipc.py`, `test_compromised_core.py` |
| Resource exhaustion by the less-trusted side | Descriptors a caller attaches are received and closed (KF-127, found 2026-12-26) | `test_descriptor_transport.py` |
| Task-scoped permissions, revoked on completion | **Not present.** A caller's rights are static configuration, not per task | gap |
| Heuristics for abnormal request patterns | **Not present.** Limits are fixed ceilings; nothing looks at the *pattern* of requests | gap |

## Requirements this places on future work

Recorded now so they are not rediscovered late.

- **C1 — telemetry is untrusted input to any model.** Process arguments,
  paths and hostnames in audit records are chosen by whoever runs the
  process. If an LLM is ever given findings or raw events to triage, an
  attacker can write instructions into `argv`. Any such component must
  treat event text as data, must hold no tools, and must not be able to
  cause a containment request by its own output alone. This is the
  module 4 indirect-injection pattern applied to a security agent.
- **C2 — a learned detector is an evasion target.** If detection ever
  moves from policy to a model, its threat model must include evasion,
  probing of its decision boundary through the product's own responses,
  and extraction. A robustness evaluation is an entry criterion, not a
  follow-up.
- **C3 — a host's own telemetry is not clean training data.** Training
  on data collected from a host an attacker may already control is the
  module 6 poisoning scenario. Provenance of any training set must be
  recorded, and a baseline learned on a host must not be trusted to
  describe that host as benign.
- **C4 — AI-driven attackers.** The owner's goal includes defending
  deployments against AI-assisted attacks. The book describes what such
  attackers do to *AI* targets; what distinguishes them on an ordinary
  host (speed, breadth, adaptive retries) is a detection question this
  project has not studied. `NOT_IMPLEMENTED`, and no design exists.
  What published reports say about such attackers was checked on
  2026-12-26 (`RESEARCH_LEDGER.md` R-012 to R-014) and five untested
  design hypotheses drawn from it are in `RESEARCH_LOG.md`.

## Gaps, in the order they would be worth closing

1. Chain of custody for evidence: hash at acquisition, hash-chained
   journal, recorded access. Needed for the paper's evidence to be
   defensible, and independent of every other gap.
2. A threat → control → test table keyed on MITRE ATLAS techniques and
   the full OWASP LLM Top 10, for the parts of the system they apply to (the development
   pipeline today; the product when C1–C3 arrive).
3. SBOM generation and hash-pinned dependencies in the install path.
4. Per-capability test plans with stated exit criteria.
5. C1 written into `docs/invariants.json` before any model work starts.

None of these is implemented by this document. Each is `NOT_IMPLEMENTED`
until it has its own evidence.
