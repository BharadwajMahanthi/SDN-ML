# Netlab compared with the Packet Tracer blueprint

28 December 2026 · Annulon a93a585 · macOS arm64 · local userspace lab

**The two connectivity milestones work in the configurations tested.**
The largest difference a user will notice is what happens when they press
Pause. In Netlab the experiment has ended by the time Replay opens. The
user can inspect what happened, but cannot interrupt a packet in transit,
inspect the current tables, change a port and continue the same run.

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

## What works and what remains

| Phase | Evidence on this revision | Remaining work |
|---|---|---|
| 1. Topology | VERIFIED in automated tests for numbered ports, independent configuration, recabling and reopening saved settings. | A hardware catalog with replaceable modules, cable compatibility and physical constraints was NOT_RUN. |
| 2. Ethernet | VERIFIED in the Rust lab. Two hosts, one switch, VLAN 10. ICMP delivered in 9 virtual ms with two learned addresses. Changing only the second access VLAN to 20 caused a 2,000 virtual ms timeout and zero frames admitted on that host link. | This tests a forwarding path. It does not establish full Ethernet timing or hardware fidelity. |
| 3. Routing and configuration | VERIFIED for two routed LANs. All 30 ordered pairs replied. The selected cross-site ICMP exchange took 23 virtual ms, timed out at 2,000 virtual ms during a transit outage, then recovered in 23 virtual ms. Automated tests cover return paths, longest-prefix selection over three routers and per-device startup settings. | The terminal has a documented command subset. Vendor firmware and full IOS compatibility were NOT_RUN. |
| 4. Enterprise switching | VERIFIED for VLAN isolation and trunk allowance in the lab tests. The topology validator refuses switch-only loops. | A refusal cannot demonstrate [spanning tree convergence](https://tutorials.ptnetacad.net/help/default/model_layer2.htm), redundant links or link aggregation. |
| 5. Simulation controls | SUPPORTED_BY_STATIC_ANALYSIS. The Rust engine advances virtual time. The UI steps through recorded events. | A retained interactive session, pause during execution and exact per-event continuation are missing. |
| 6. Network services | The engine has TCP and UDP traffic experiments. The web security tool reviews actual loopback HTTP responses separately. | NOT_RUN for an end-to-end simulated address lease, DNS lookup and HTTP transaction. |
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

## Next acceptance test

Keep one native session alive across GUI, CLI and Python commands.
Start from [Fabric::step](../development/infra/local/netlab/src/fabric.rs)
and the [existing experiment API](../development/infra/local/console/annulon_netlab.py).
A step currently handles all due frames and polls all hosts in a
millisecond. An individual forwarding decision needs its own stopping
point if the UI promises one event per click.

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
