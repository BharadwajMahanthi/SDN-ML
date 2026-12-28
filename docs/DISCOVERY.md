# Network discovery

28 December 2026 · DISCOVERY-01 · ADR-072 layers 1 and 2 · read-only

Give it one switch address, a list of networks it may touch, and a read-only
SNMPv3 user. It returns the switches, routers, cables and hosts it found, and
separately what it was told but could not confirm.

```sh
python -m annulon.discovery.crawl --config discovery.json \
    --out model.json --site-report site.json
```

`discovery.json` must be yours with mode 0600:

```json
{"source": "head office", "scope": ["10.50.0.0/24"], "seeds": ["10.50.0.2"],
 "user": "discovery", "auth_secret": "16+ random characters",
 "priv_secret": "a different 16+ random characters"}
```

It needs net-snmp's `snmpbulkwalk` 5.8 or later and refuses anything older
(KF-159). macOS ships 5.6.2, so on a Mac use `brew install net-snmp`. It is found
there without changing PATH.

`site.json` is the version 1 report that Netlab's console reads (ADR-073). For the
operator's console, publish to `~/.annulon/site.json`. The file is replaced in one
step, is readable by its owner only, and is left alone when a scan finds nothing,
so the last map expires by its own clock. One command is one scan. Nothing repeats
it yet, and a report is valid for 300 seconds.

## What it believes

| Statement | Needed |
|---|---|
| this is a switch | it authenticated, and has learned addresses on a bridge with two or more ports |
| this is a router | it authenticated, and forwards IPv4 between two or more attached networks |
| these two ports are cabled together | both devices authenticated and each reports the other's port |
| this host is on that port | a switch learned its address there, on a port that is not a confirmed cable |
| anything only announced over LLDP | nothing: recorded as a claim, never as a role or a cable |

LLDP has no authentication, so any host can announce that it is a switch, or
that it is *the* core switch. A device that does not authenticate stays
"unknown", even if it is genuine.

## Findings

| Kind | Meaning |
|---|---|
| `unverified_infrastructure_claim` | announces switch or router, has not authenticated |
| `neighbour_claim_contradicted` | announces itself as a known device that does not report that cable |
| `infrastructure_mac_on_unconfirmed_port`, `announced_address_learned_elsewhere` | a switch's or gateway's address is in use on another port |
| `several_stations_on_one_port` | unmanaged switch, hypervisor, or forged addresses |
| `station_seen_on_several_ports`, `address_held_by_several_macs` | moved, or duplicated |
| `address_answers_as_another_device` | something relays our queries to a real device |
| `duplicate_chassis_id` | two devices announce one identity |

These are observations with innocent explanations, not verdicts, and nothing
acts on them.

## Evidence

VERIFIED on REF-VM (Ubuntu 24.04 aarch64, kernel 6.8.0-155) by
`development/infra/lab/refvm_discovery_verify.py`: one router, a core switch,
five floor switches, twelve hosts and one switch outside the allowlist, each a
network namespace with kernel bridging or forwarding and its own lldpd and
snmpd. Three runs, 14 of 14 checks each (`discovery-01-refvm-run1..3.json`).

- From one seed address: 7 of 7 devices, 6 of 6 cables, 12 of 12 hosts on the
  right port, nothing invented. One scan took 0.8 to 1.3 s.
- The switch outside the allowlist received 0 SNMP datagrams, counted by its
  own kernel. Once allowed, it was found and received 29. So the zero is
  not an artefact of it being unreachable.
- A wrong secret finds nothing. Cutting floor 5's cable removes only floor 5.
- A host announcing itself as a switch, a host impersonating the core, and a
  host using the gateway's address were each reported, and none of them
  changed the confirmed cables of devices that were still answering.

111 unit tests. Mutation testing over the four modules leaves four survivors:
in `snmp.py` two on a check that a later one repeats and one on the exact size
limit, and in `crawl.py` the `__main__` guard. The first pass left 70, mostly in
table decoding and configuration loading, which now have their own tests.

`discovery/snmp.py` starts `snmpbulkwalk`, so it is named in the two guards that
list which modules may start a program. The owner approved that on 28 December
2026, for this tool only; a unit test holds it to one tool and one call site.

### What the lab found that the unit tests had not

1. **KF-157.** Forging the gateway's MAC silenced the gateway, and the check
   needed the gateway to answer. Control: `discovery-01-control-forged-mac-missed.json`.
2. **KF-158.** A host on a port plugged in seconds earlier was dropped, because
   the agent had not named the port yet. Control:
   `discovery-01-control-unnamed-port-dropped.json`.
3. A lab fault, not a product one: a Linux bridge adopts the lowest MAC among
   its ports, so plugging in a host changed a switch's own address and one run
   lost floor 3. Confirmed by a probe with and without a pinned address, then
   pinned. Control: `discovery-01-control-unpinned-bridge-mac.json`. The first
   successful run had passed by chance. The attackers now always hold the
   lowest addresses.

## Limits

- **No physical switch and no vendor agent has been queried.** NOT_RUN. net-snmp
  has no bridge table on this platform, so the lab serves the kernel's real
  forwarding table through its own shim.
- Agents that keep a separate forwarding table per VLAN (Q-BRIDGE-MIB, or Cisco's
  per-VLAN contexts) are not read. On such a switch, hosts would be missing.
- IPv4 management only. No wireless, stacks, link aggregation or CDP.
- Reciprocity proves that both devices heard each other, not that a cable runs
  between them. Two hosts relaying LLDP between two access ports can fabricate
  a cable; a unit test records this.
- A stolen read-only credential lets its holder answer as a device.
- Whoever answers at an in-scope address can record a signed request and guess
  the secret offline, hence the 16 character minimum. Use random secrets.
- A forged gateway address can cut the gateway off, and discovery with it.
  Discovery reports that; it does not prevent it.
- Each scan stands alone. Noticing *change* between scans is not built, nor is
  continuous monitoring, rehearsal or any response.
- The site report has no field for findings or claims, so the console does not
  show them yet. They are in `model.json`.

## Task record · 28 December 2026

ADR-072's "nothing below is built" no longer holds for its layers 1 and 2.

**Before building.** Netlab at fea4a20 was given a five-floor office through its
Python API. 30 hosts across VLANs worked, and an uplink cut failed as it should.
35 hosts (limit 32), a second core switch (switch-only loop) and a host using a
victim's address (duplicate IPv4 address) were refused, so the simulator could
not represent that attack.

**Problems, in order.**

1. Forged gateway address not reported, 13 of 14 checks (KF-157).
2. Still not reported after that fix. A probe showed the kernel and the SNMP
   answer were right and the product had dropped the row (KF-158).
3. 14 of 14, then a repeat failed four checks with floor 3 lost: the lab's bridge
   address fault described above.
4. Mutation testing left 70 survivors (7 model, 2 scope, 13 snmp, 48 crawl), then
   4 after tests for table decoding and configuration were added.
5. Two guards refused a module that starts a process. Killing the child by hand
   was removed so that only starting one needed approval.

**NOT_RUN.** Physical switches, vendor agents, per-VLAN tables, load, soak, and
fuzzing of the SNMP parser.

**Next.** One real managed switch, then comparing successive scans, then a
findings field in the site report.
