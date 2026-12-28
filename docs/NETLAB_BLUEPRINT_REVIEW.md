# Netlab compared with the Packet Tracer blueprint

28 December 2026 · Baseline a93a585 and NETLAB-SESSION · macOS arm64 · local userspace lab

**Step through pauses a running exchange.** Change a cable before
forwarding, inspect the current tables, continue and send again.
**Run once** retains the original post-run replay. See the
[walkthrough and Python example](../development/infra/local/console/README.md#step-through-a-running-network).

## Reading the reference

The supplied PDF contains 44 pages. Pages 39–40 describe eight proposed
phases and suggested checks. Page 44 qualifies the design as an independent
proposal. The pasted text gives the corresponding plan in sections 21–22.
Neither the Windows and macOS test totals nor the revision in the PDF
filename could be corroborated in its text or this checkout. The file
remains private and untracked.

Cisco describes [a simplified network model](https://tutorials.ptnetacad.net/help/default/intro.htm)
and documents [manual simulation advances and the event list](https://tutorials.ptnetacad.net/help/default/mode_simulation.htm).
That establishes a user-facing behavior. The proposed class names,
storage layout and scheduler in the blueprint are implementation suggestions.
The [Mininet overview](https://mininet.org/overview/) describes Linux
processes and namespaces. Netlab provides programmable hosts with userspace
network stacks. There is no arbitrary per-host OS process, namespace or
shell in a Netlab session.

## What works and what remains

| Phase | Evidence on this revision | Remaining work |
|---|---|---|
| 1. Topology | VERIFIED in automated tests for numbered ports, independent configuration, recabling and reopening saved settings. | A hardware catalog with replaceable modules, cable compatibility and physical constraints was NOT_RUN. |
| 2. Ethernet | VERIFIED in the Rust lab. Two hosts, one switch, VLAN 10. ICMP delivered in 9 virtual ms with two learned addresses. Changing only the second access VLAN to 20 caused a 2,000 virtual ms timeout and zero frames admitted on that host link. | This tests a forwarding path. It does not establish full Ethernet timing or hardware fidelity. |
| 3. Routing and configuration | VERIFIED for two routed LANs. All 30 ordered pairs replied. The selected cross-site ICMP exchange took 23 virtual ms, timed out at 2,000 virtual ms during a transit outage, then recovered in 23 virtual ms. Automated tests cover return paths, longest-prefix selection over three routers and per-device startup settings. | The terminal has a documented command subset. Vendor firmware and full IOS compatibility were NOT_RUN. |
| 4. Enterprise switching | VERIFIED for VLAN isolation and trunk allowance in the lab tests. The topology validator refuses switch-only loops. | A refusal cannot demonstrate [spanning tree convergence](https://tutorials.ptnetacad.net/help/default/model_layer2.htm), redundant links or link aggregation. |
| 5. Simulation controls | VERIFIED on this Mac. Step pauses at individual decisions, including several within a millisecond. Live link changes, tables, display filters, bounded capture and repeated exchanges share a session. | One command runs at a time. Selecting history cannot roll back device state. |
| 6. Network services | VERIFIED for a DNS A question to one host, a response naming another and HTTP/1.1 GET to that address. Missing name, unavailable DNS and interrupted HTTP return path are tested. | No DHCP lease, recursive DNS or general HTTP server. |
| 7. Advanced networks | Static IPv4 paths have measured results. The inspector can decode additional protocol headers. | NOT_RUN for dynamic convergence, IPv6 routing, wireless and QoS. Decoding a header alone does not demonstrate forwarding. |
| 8. Expansion | Projects can be transferred as JSON. | NOT_RUN for multiuser sessions, physical workspace, grading or IoT. |

## Reproduce the measurements

Run from the repository root with the local Rust, Python and Node toolchains.
No VM, live interface, privileged command or external endpoint is needed.

```sh
cargo build --release --locked --manifest-path development/infra/local/netlab/Cargo.toml
cargo test --locked --manifest-path development/infra/local/netlab/Cargo.toml
python3 -B -m unittest discover -s development/infra/local/console -q
node --test development/infra/local/console/*.test.cjs
python3 -B development/infra/local/console/build_campus.py --hosts-per-site 3
PYTHONPATH=development/infra/local/console python3 -B - <<'PY'
from annulon_netlab import Network
for other in (10, 20):
    net = Network()
    sw = net.add_switch("s1")
    for name, num, vlan in [("left", 1, 10), ("right", 2, other)]:
        host = net.add_host(name)
        net.add_link(host, sw, port2=num, vlan=vlan)
    result = net.ping("left", "right", capture=True)
    print(other, result["output"])
    assert result["ok"] == (other == 10)
    assert not result["metrics"]["truncated"]
PY
```

Six hosts give 6 × 5 = 30 ordered pairs excluding self. There are
2 × 3 × 3 = 18 inter-site directions and 2 × 3 × 2 = 12 same-site
directions. Virtual milliseconds are simulation time. These results
provide no measurement of physical network latency or host containment.

## Session acceptance exercise

The [engine](../development/infra/local/netlab/src/session.rs) suspends
the same forwarding code used by a normal experiment. Each Python
context, native CLI or browser session owns its own engine. The CLI and
Python tests assert the ordered decisions for the two-host schedule.

1. Build two hosts and a switch without loading a preset. Start an echo
   request. Pause after the first address-resolution request. Confirm
   that virtual time, learned entries and outstanding timers stay fixed.
2. Hide ARP in the display. Advance through the reply and inspect the
   learned address and the packet bytes. The filter must leave execution
   and the final outcome unchanged.
3. Repeat with the destination port disabled during the pause. Require a
   recorded drop or timeout and no invented reply. Resume, restore the
   port and issue a second request in the same session.
4. Run the same schedule from the CLI and compare ordered decisions and
   outcomes with the GUI. Keep lab evidence distinct from host observations
   and from the broker's authority to change a real machine.

## Results and remaining work

On the three-router browser design, h1 queried h2.test through two
switches and three routers. With the r1-r2 propagation delay changed to
4 virtual ms while paused, the measured DNS and HTTP intervals were 38
and 58 virtual ms. The filter showed 24 DNS decisions out of 120.
The browser run at default delay measured 26 and 43 virtual ms, with
10 frames at the r2-r3 tap. See NETLAB-SESSION in RESEARCH_LOG for
commands, adverse controls and scope. These observations cover different
designs from the CLI two-host schedule. An exhaustive cross-UI trace
comparison is NOT_RUN.

Next measure DHCP assignment, renewal, expiry and server loss using the
same session clock. Other gaps include redundant switching, dynamic routing,
multiple concurrent workloads and native verification on Windows and Linux.

## Hands-on comparison on macOS · 2026-12-28

Built and configured an eight-device topology in Packet Tracer 9.2.0.
The endpoints were a PC and server on one LAN, a laptop and server on
the other. Each LAN used a 2960-24TT and a 2911. Both routers had a
static route through a /30 transit network. Rebuilt the same addresses
and adjacencies in the local Python API and loaded the JSON with the
studio reader. See NETLAB-PT-REVIEW in RESEARCH_LOG for the port mapping
and packet sequence.

| Workflow | Observed in Packet Tracer | Annulon scope |
|---|---|---|
| Wiring and boot | The router cables initially showed red at both ends. | New router ports in the toolbar start disabled. The numbered faceplate uses the same per-port configuration as the terminal. No IOS boot sequence or module hot-plug model. |
| Configuration | Config emitted commands. Link and line state changed after activation. | Config runs the lab parser. CLI, physical jacks, static routes, VLANs and startup restore share state. The CLI implements a subset. |
| Endpoints | The PC, laptop and servers provided device-specific tools. | Hosts have IP settings, terminal, ping and HTTP. GPU servers also expose per-card replica planning. No guest OS or model execution. |
| Delivery | Seven Simple PDUs included three failures and four successes. | Four directions delivered before and after a cut, and timed out during it. Fresh Netlab trials did not reproduce the initial failures. |
| Site | The logical workspace represented the devices placed there. | A separate read-only site projection consumes reported roles, links and service counts. A single report cannot establish complete physical coverage. |

### Hardware data boundaries

[Catalog and source keys](../development/infra/local/console/components.json)
cover 64 reference profiles. The inputs include
[NVIDIA workstation specifications](https://www.nvidia.com/en-us/products/workstations/professional-desktop-gpus/),
[GeForce FE dimensions](https://www.nvidia.com/en-us/geforce/graphics-cards/40-series/rtx-4090/),
[AMD Radeon PRO](https://www.amd.com/en/products/graphics/workstations/radeon-pro/w7800.html),
[Intel Arc](https://www.intel.com/content/www/us/en/products/sku/241598/intel-arc-b580-graphics/specifications.html),
[AMD Instinct](https://www.amd.com/content/dam/amd/en/documents/instinct-business-docs/product-briefs/instinct-mi210-brochure.pdf)
and [Advantech board dimensions, p. 43](https://advcloudfiles.advantech.com/ecatalog/2024/04160922.pdf#page=43).
Specific board variants can differ. Fit is conditional on the chassis
assumptions documented in the [console guide](../development/infra/local/console/README.md#device-and-workload-planning).
Full component qualification and a complete list of production GPUs remain open.

### 28 December · device console and discovery follow-up

Cisco Networking Academy, exercise 2.5.5, *Configure Initial Switch Settings*,
informed the user EXEC, privileged EXEC, configuration and startup
workflow. The Annulon implementation shares one parser across Config
and CLI. A saved port description and administrative state can be
checked against the virtual jack, the device console and the result of
repeating a test. The terminal implements a subset of commands. There
is no IOS firmware, full hardware emulation or Packet Tracer file import.

Live network distinguishes workstation evidence from reported device
links. A collector report never creates a lab device or enables a
configuration command against a live system. Measurements and remaining
coverage limits are in the NETLAB-LIVE entry in RESEARCH_LOG.md.

### 28 December · NETLAB-SITE research handoff to DISCOVERY-03

Claude's DISCOVERY-02 record at 44b5d8e confirmed that the managed
publisher has no configured switch here. The expected site file was
absent. In an aggregate macOS check at 19:00 local, network_snapshot
returned 46 TCP + 9 UDP = 55 connected sockets and 27 peer addresses.
arp -an returned zero rows. ndp -an yielded 16 parsed rows, 15 local
and one incomplete. No usable remote neighbor binding was dropped by
the projection in that sample. A second read compared the IPv4 default
next hop from numeric netstat to the local DHCP router and server
identifier options. Both matched. No socket peer matched the adapter's
IPv4 subnet in that read. This provides a real router observation even
when the cache contains no other devices.

Retain the managed handoff path. Publish separate workstation evidence
in the same v1 format under an owner-private local subdirectory. Do not
infer switch ports, physical links, identity, or reachability from a
route or binding. The workstation report must age out if collection fails.

VERIFIED on macOS using the console's publish-local and the live web
view with --local-report. The owner-only file at ~/.annulon/local/site.json
contained one host and one router address, mode 0600, zero port links.
Publication advanced from 19:04:54 to 19:04:59, a five-second interval.
Pausing at the 19:05:55 report produced Stale at expiry, then Resume
displayed the 19:06:05 report. The managed file remained absent.
One lint run rejected two dict constructors. Changed these to literals.
python3 -B -m unittest discover -s console -q ran 71 tests and node --test
console/*.test.cjs ran 42 in development/infra/local. Both exited 0.
The tests cover writer exclusion, expiry, symlink rejection and
preservation of the previous file. Full network visibility, physical
switch telemetry and native Linux and Windows collection remain NOT_RUN.
