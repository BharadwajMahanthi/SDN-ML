# Packet Tracer and Annulon Netlab

27 December 2026 · public course review and native baseline at 281c2a6

## What makes the teaching workflow effective

The public [two-hour beginner course](https://www.netacad.com/courses/getting-started-cisco-packet-tracer?courseLang=en-US)
covers getting the tool running and creating a network. It offers an assessment.
I read the public curriculum, without enrolling or running a Cisco binary.
The broader capabilities below come from separate Cisco documentation.
The [Packet Tracer FAQ, pp. 3–7](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf#page=5)
describes a modeled subset of IOS and networking protocols. A result in that
environment alone cannot establish production behavior.

The strongest feature is the short distance from an action to its explanation.
A learner can build a network, make one change, send a packet, stop at a
device, inspect the decision and change the configuration again. A failure
must be just as inspectable as a success.

| Workflow and Cisco source | Annulon at the reviewed commit | What to add and how to judge it |
|---|---|---|
| Physical and logical workspaces (ITN 1.0.5, pp. 1–2) | Drag hosts and switches, connect links, edit latency and rate. One tree. | Stable numbered ports, cable types and device profiles. Reject an incompatible connection before it reaches the engine. Keep an inventory and the logical graph in sync. |
| Device terminals (ITN 2.3.8, pp. 1–3) | Per-node configuration, host IPv4, link state, counters and MACs. A fresh process owns each traffic experiment. | Make terminal commands and visual forms change one model. Distinguish saved, candidate and applied state. Compare running and startup configuration after a restart. Add command completion and context help. |
| [Simulation and PDU inspection](https://contenthub.netacad.com/legacy/I2PT/1.1/en/course/files/3.1.1.3%20Packet%20Tracer%20-%20Explore%20Network%20Functionality%20Using%20PDUs.pdf#page=2) | Endpoint PCAPs, exact packet bytes, per-link totals and CLI link taps. | Log each forwarding or discard decision as it happens. Step through recorded events with the actual port, VLAN, packet and reason. Distinguish replay from a live event. |
| [Switching and routing](https://www.cisco.com/c/en/us/support/docs/lan-switching/inter-vlan-routing/41260-189.html) | A MAC table per switch, one broadcast domain, no routed path. | First prove access VLANs, tagged trunks and per-VLAN learning. Then test IPv4 gateways and routing with return-path failures. Only permit loops once spanning tree is implemented. |
| [Protocol coverage](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf#page=5) | ARP, IPv4, ICMP, UDP and TCP experiments. Offline decoding of IPv6 is separate from generating it. | Add DHCP and DNS, IPv6 and neighbor discovery, policy controls and static routes, then OSPF and other dynamic protocols. Verify lease renewal, failed lookups, routing changes and converged paths. |
| [Tutored activities](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf#page=3) | Presets and a fixed recovery demo. | Provide goals, hints, reset and repeatable before/after tests. Grade reachability and isolation using measured outcomes. A timeout alone must never earn an isolation pass. |
| [Controller lessons](https://prelogin-authoring.netacad.com/sites/default/files/cisco-packet-tracer-faq.pdf#page=7) and [industrial devices](https://www.netacad.com/authoring-resources/courses/ff9e491c-49be-4734-803e-a79e6e83dab1/aa1a518a-2766-4ee5-ae06-0533e065406d/en-US/assets/Industrial%20Networking%20Essentials%20and%20Cisco%20Packet%20Tracer%209.0.0_en-US_1746661669445.pdf#page=20) | SDN protection is a separate product pack. The lab has no controller adapter. | Prioritize a read-only controller view after core path evidence. Industrial, wireless and multiuser labs need independent scope and device conformance tests. |

The two Cisco Networking Academy *Introduction to Networks* (ITN)
lab references above identify the exercises *Logical and Physical Mode
Exploration* and *Navigate the IOS Using a Terminal Client for Console
Connectivity – Physical Mode*.

## What to prove first

* **Reachability.** Two hosts in the same VLAN across two switches exchange
  ARP and ICMP. A trunk tap must contain the VLAN ID and host taps must be untagged.
* **Isolation.** Remove one VLAN from one end of the trunk. Record a specific
  rejection at that port, no delivery and continued traffic on another VLAN.
  Restoring the single setting must restore delivery.
* **Routing.** Use different IPv4 subnets. Verify gateway resolution,
  rewritten Ethernet addresses and a decremented IP TTL. Remove a gateway
  and distinguish a source with no route from a switch discard.
* **Operational evidence.** A local interface observation must name the
  observation point and tell the operator about lost or truncated records.
  No host capture or host inventory should be injected into an isolated lab.
  A real-time simulation clock says nothing about a physical interface.

## Native baseline

**VERIFIED** in a macOS arm64 copy built with
`cargo build --release --locked --offline` (exit 0). The commands below use
the built executable. Outputs are measured in virtual milliseconds.

| Arguments | Exit | Observation |
|---|---|---|
| `--topo tree,2,2 --run "h1 ping h4" --run stats` | 0 | 17 ms, 4 host frames. Each other host link admitted 1 broadcast. |
| `--topo linear,2 --run "h1 ping h2" --capture baseline.pcap --tap s1-s2` and `--inspect <baseline.pcap` | 0 | 13 ms, 284 bytes including PCAP framing. 2 ARP + 2 ICMP = 4 frames. |
| `--topo single,2 --address h2=10.0.1.2/24 --run "h1 ping h2" --run stats` | 1 | 2,000 ms timeout, 0 host frames and 0 link drops. Calling this an isolation success would have been wrong. |
| `--topo single,2 --run "show vlan brief"` | 1 | Unknown command. |

**NOT_RUN** for a comparative usability study, physical Cisco equipment,
Cisco course completion or performance comparison. The goal is reproducible
evidence for specific workflows. No overall superiority claim follows.

## First delivery after the baseline

**VERIFIED** on this Mac in the isolated native build. In the GUI select
VLAN isolation, send a ping from h1 to h4, then select Routed VLANs
and run the same endpoints. Check the SVI configuration on s1 with
`show ip route`. Select Link s2-s1 to inspect the tagged packets.

| Change | Observed outcome | Evidence to inspect |
|---|---|---|
| Gateways configured on hosts, IP routing off | Timeout after 2,000 virtual ms | Two host ARP frames. No gateway reply. |
| Enable routing with two VLAN interfaces on s1 | Echo reply in 13 virtual ms | 38 decisions. Five trunk frames. Request on VLAN 20 had TTL 63 and 60 captured bytes. |
| Allow only VLAN 10 at s2 | Timeout, one ingress drop | Event 19 of 19 recorded s2 rejecting VLAN 20 at 4 virtual ms. |
| Undo the single trunk change | Echo reply in 13 virtual ms with zero drops | Four host transmissions. Request TTL 64 and length 56. The 4-byte length difference is the 802.1Q tag. |

The independent command-line regression uses four hosts on a shared trunk.
It removes VLAN 10 at one end, requires VLAN 20 to still pass, restores
VLAN 10 and requires both pings to succeed. The console integration test
compares two deterministic reruns, matching the ICMP payload and verifying
the MAC rewrite, tag and TTL change. These are narrow, repeatable properties.

The optional Ethernet observer lists the Mac adapter but macOS denied
BPF access. **BLOCKED** for physical observation on this account.
No successful physical capture or device coverage claim follows. The browser
received an explicit unavailable state. No access controls were changed.

**Next decision.** Preserve per-device state between commands, expose stable
ports and support operator-controlled forward and return routes between
two routed switches. After that, measure the time it takes an operator to
locate a fault with and without decision replay. Use the same device count,
fault and success criteria. The current review does not establish relative
usability against Packet Tracer.
