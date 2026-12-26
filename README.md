# Annulon

A local-first security agent for servers and workstations, built in Python.
Linux distributions, Windows and macOS are each a deployment target in their
own right, and each is measured and reported separately. **Most of what exists
today runs on Linux**; see "Where each platform stands" below before reading
anything else as a cross-platform claim.

**Status: engineering prototype.** Not production-ready, not independently
reviewed, and every claim below is scoped to what has actually been measured.
See `docs/CURRENT_STATE.md` for what is verified and what is not.

## What exists today

```
real Linux process
  -> netlink proc connector          kernel-pushed, no polling
  -> /proc enrichment                detail only, never discovery
  -> Annulon event                   domain-neutral envelope
  -> Evidence -> Finding -> Assessment
```

Physically evidenced on Ubuntu 24.04 with a passing negative control: the same
scenario with the sensor disabled produces zero events and zero findings.

The response boundary: a privileged broker authorizes typed, time-bounded
egress restrictions and applies them with nftables. Restriction and recovery
were measured on Ubuntu x86_64 (EC2) and on Ubuntu and LinuxKit arm64, with
unauthorized-caller controls. Those runs establish the chain on those hosts.
Privilege separation was then exercised on one of them: on the arm64
Ubuntu VM the same chain ran with the agent under a uid holding no
capability, reading kernel telemetry through one read-only descriptor the
broker handed it (ADR-067). That uid was refused by the kernel when it
reached for tracing or the packet filter itself. The shipped systemd units
have not been started as units.

## Where each platform stands

One safety requirement is common to all three: a detector may request a
narrow, reversible action, and an independently authorized component decides
whether to apply it. Each platform must show, with its own evidence, sensing,
caller identity, authorization, traffic effect and recovery.

| | Sensing | Caller identity | Enforcement and recovery |
|---|---|---|---|
| **Linux** | process and connect telemetry measured; 37 of 54 process starts lacked live enrichment; 25 of 4,000 attempts seen under forced overload (loss was reported) | `SO_PEERCRED`, tested; an unprivileged core and a root broker run as separate uids on one arm64 VM | nftables, measured on the hosts above; the deadline is held by the kernel and was shown to expire with no Annulon process running, on one arm64 VM (ADR-066) |
| **macOS** | kernel audit stream through the broker, measured on one idle Mac (Darwin 27.2, arm64): 300 of 300 short-lived loopback processes attributed in each of two runs, host audit state restored after a stop and after a kill; not measured under load or on any other macOS version | `LOCAL_PEERCRED`, tested | none: no packet-filter backend exists |
| **Windows** | none: ETW is a named candidate with no implementation | none | none |

No comparison with other tools has been measured. `docs/CURRENT_STATE.md`,
`docs/capabilities.json` and `docs/KNOWN_FAILURES.md` are the record.

## Design commitments

The project is built around a small number of properties that are enforced by
tests rather than by convention:

- **A component may request an action; it may not authorize one.** There is no
  field in which a caller can claim permission, and no command string anywhere
  in the contract.
- **Severity and confidence are separate.** A finding may be catastrophic and
  barely supported, or certain and trivial. No single risk score exists.
- **Missing evidence is not negative evidence.** An unanswered probe is
  recorded as absence, never as proof that something did not happen.
- **Corroboration is checked by lineage.** Three detectors reading one event
  are one observation seen three ways, and the record says so.
- **A sensor must declare what it cannot see.** Measured: `/proc` polling
  missed 500 of 500 short-lived processes while reporting zero loss.
- **Nothing stays verified.** `tools/verify_all.py` re-checks every standing
  invariant; its first run found a defect in a shipped, tested module.

## Layout

```
development/src/annulon      the platform
development/src/sdnguard     SDN/OpenFlow integration, one optional pack
development/infra            reproducible Linux/OVS lab and experiments
development/tests            their tests
tools/                       context firewall, project memory, merge gate
docs/                        architecture, decisions, known failures, evidence
```

## Working on it

```bash
python -m pytest                      # the full suite
python tools/verify_all.py            # every standing invariant
python tools/merge_gate.py run --task <ID>
```

`AGENTS.md` is the canonical instruction file, shared by every agent and
human working here.

## Origin

Annulon began as an analysis of a Floodlight/TopoGuard SDN research prototype.
The concepts were recovered and reimplemented; the original Java tree is
preserved at the `archive/java-topoguard-research` tag and is no longer part
of the product. `docs/LEGACY_CAPABILITY_MAP.md` and
`docs/LEGACY_SECURITY_MODEL.md` record what was learned from it and why
specific behaviours were rejected.

## Licence

See `LICENSE`.
