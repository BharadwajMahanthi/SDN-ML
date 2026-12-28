# Annulon Netlab

Run an isolated Ethernet network in one native process on macOS, Windows
or Linux. Each host has its own [smoltcp](https://docs.rs/smoltcp/0.14.0/smoltcp/)
IPv4 stack, Ethernet port, ARP cache and sockets. A learning switch learns
source addresses, floods unknown destinations and forwards known unicast to
the learned port. Links carry the actual bytes produced by the stacks.
Only the lab can receive these frames.

[Upstream Mininet](https://mininet.org/overview/) runs applications on the
Linux kernel using namespaces. This independent Rust tool supports a subset
of those workflows. It has no host shell, arbitrary program execution,
external network adapter, OpenFlow/OVS integration, host takeover scenario
or kernel enforcement. Its results describe userspace networking only.

## Start a session

Use a terminal in this directory. Building from source requires Rust 1.91+
with Cargo and the platform linker. The release executable runs directly
without Cargo, drivers, administrator rights, Docker, WSL or a VM.

```text
cargo run --release --locked -- --topo linear,4 --run demo --run stats --capture session.pcap
```

Alternatively, launch the built binary from its own folder. On macOS or
Linux use `./annulon-netlab`. In PowerShell use `.\annulon-netlab.exe`.
Both accept the same options after the executable name.

```text
h1 --- s1 ----- s2 ----- s3 ----- s4 --- h4
                |        |
                h2       h3
```

The demo verifies an ICMP reply, UDP delivery and a 65,536-byte TCP transfer
between the first and last hosts. It lowers the destination link, requires
a missing reply **and** a drop on that link, restores the link and requires
a new reply. The demo reports failure if any of those conditions is absent.

For an interactive session on the network above, use a fresh filename.

```text
cargo run --release --locked -- --topo linear,4 --capture middle.pcap --tap s2-s3
```

At the prompt try these commands. Enter `exit` to finish the capture.

```text
net
pingall
h1 ping h4
delay s2 s3 5
rate s2 s3 10
h1 tcp h4 65536
link s2 s3 down
h1 ping h4
h1 udp h2
link s2 s3 up
h1 ping h4
stats
exit
```

## Studio and device configuration

The [operator console](../console/README.md) provides a visual editor,
configuration consoles and a built-in packet inspector. The native CLI
accepts repeatable host addresses and a transport destination port.

```text
annulon-netlab --topo single,2 --address h1=192.0.2.1/24 --address h2=192.0.2.2/24 --service-port 65535 --run "h1 udp h2" --run forwarding --run stats
```

IPv4 assignments must be unique unicast host addresses. Initial prefixes are
applied before traffic starts. The service port applies to TCP and UDP and
must be in 1–65535. The default remains 8080. The forwarding command prints
learned switch, MAC and peer triples, with an additional VLAN field outside
VLAN 1. Different subnets require explicit gateways and routed interfaces.

## Switching and connected IPv4 routing

The [Packet Tracer workflow review](PACKET_TRACER_REVIEW.md) explains which
problems the following experiment addresses. Run from the netlab directory.

```sh
cargo run --release --locked -- --topo linear,2 --address h1=10.0.10.2/24 --address h2=10.0.20.2/24 --access h1=10 --access h2=20 --trunk s1-s2=10,20 --trunk s2-s1=10,20 --svi s1.10=10.0.10.1/24 --svi s1.20=10.0.20.1/24 --gateway h1=10.0.10.1 --gateway h2=10.0.20.1 --trace --run "show vlan brief" --run "show ip route" --run "h1 ping h2" --run forwarding --run stats
```

* An unconfigured port carries untagged VLAN 1. `--access` identifies the
  switch port by its attached host. VLANs 1 through 4094 are assignable.
  MAC learning is scoped to each switch and VLAN. Flooding excludes ports
  outside the VLAN. A skipped flood port is not itself a packet drop.
* `--trunk` names the local switch first. Each endpoint has an independent
  list of up to 64 VLANs. Every allowed VLAN on a trunk carries a real
  802.1Q header. Access ports remove the tag on egress. A receiving switch
  rejects an unexpected or disallowed tag before learning the source.
  Link counters describe admission onto the wire. A frame admitted there
  can still be rejected at the receiving port.
* Each `--svi` enables one connected IPv4 network on a switch. Up to 64
  interfaces are allowed overall. The gateway resolves next hops with ARP,
  changes the Ethernet addresses, decrements TTL and recalculates the IP
  checksum. Only one initial packet is queued per unresolved destination.
  Router interfaces support ICMP echo. Switch SVIs only forward.
  Router ARP entries age after 30 virtual seconds. There is no dynamic
  routing, ICMP error generation, spanning tree or automatic failover.
* `--trace` emits the first 384 forwarding events and marks truncation.
  These events describe decisions with virtual time, node, peer and VLAN.
  A VLAN value of zero means unavailable. The UI replays the recorded
  sequence. It cannot rewind the running stack. The optional observer
  has its own process, dependencies and permission boundary.

For a negative control, change only `s2-s1=10,20` to `s2-s1=10`. Expect
an ingress denial at s2 for VLAN 20. Restore it before testing recovery.

The standalone option `--inspect` reads a PCAP or PCAPNG stream from
standard input, returns frame metadata and literal captured bytes in JSON
and never opens an interface. Limits are 2 MiB and 4,096 frames. The
console README describes block support, offline exports and data handling.

## Two router example

From the Netlab directory with a release build, run the following.

```sh
target/release/annulon-netlab --topo links,h1-r1,r1-r2,r2-h2 \
  --port r1-h1=1 --port r1-r2=7 --port r2-r1=4 --port r2-h2=1 \
  --address h1=10.0.1.2/24 --address h2=10.0.2.2/24 \
  --gateway h1=10.0.1.1 --gateway h2=10.0.2.1 \
  --interface r1.1=10.0.1.1/24 --interface r1.7=10.0.12.1/30 \
  --interface r2.4=10.0.12.2/30 --interface r2.1=10.0.2.1/24 \
  --route r1=10.0.2.0/24,10.0.12.2 --route r2=10.0.1.0/24,10.0.12.1 \
  --trace --run 'show interfaces' --run 'show ip route' --run pingall
```

Each directional `--port device-peer=number` binds a local endpoint.
Host eth0 is 0, switch ports are 1–63 and routed ports are 1–8. The CLI
allocates omitted bindings in peer order after reserving explicit choices.
Use `--access s1-r1=10` for an untagged router facing a VLAN 10 switch port.
A router never bridges its interfaces. For up to 128 static entries across
the design the engine picks the longest matching prefix, with connected
routes preferred on a tie. The next hop must be on a local subnet.
Use `0.0.0.0/0` for a default. A route needs an actual ARP response.
Remove the r2 route to observe a missing return path. Use
`--tap r1-r2 --capture transit.pcap` with a new filename to inspect the
transit link. Runs use the native userspace engine on a virtual clock.

For a one-cable test with no hosts, run the following from this directory.

```sh
target/release/annulon-netlab --topo links,r1-r2 \
  --port r1-r2=8 --port r2-r1=3 \
  --interface r1.8=10.0.12.1/30 --interface r2.3=10.0.12.2/30 \
  --trace --run 'show interfaces' --run 'r2 ping 10.0.12.1'
```

Ping targets must be a lab host name or an IPv4 address assigned to a
different lab host or attached router interface. Use a router address
to select the exact destination. A router sources a request on its
egress port and replies from the address queried. A reply needs a route
back to the source. A down interface cannot answer through another port.
Select a link tap to capture router-only traffic.

## Design an experiment

| Option or command | Effect |
| --- | --- |
| `--topo single,4` | Default. Attach four hosts to one switch. |
| `--topo linear,4` | Chain four switches, each with one host. |
| `--topo tree,2,2` | Two levels with fanout two and four hosts. |
| `--topo links,h1-s1,h2-s1,s1-s2,h3-s2` | Define a connected topology. Router cycles are allowed. Switch-only cycles are rejected. |
| `--tunnel r1-r2` | Pair WireGuard peers on this directly attached router link. Repeat for different links. |
| `--delay 2` | Set one-way propagation delay on every link in virtual ms. |
| `nodes`, `net`, `links`, `stats` | Inspect addresses, topology and per-link counters. |
| `pingall` | Send a separate echo request for every ordered pair of distinct hosts. |
| `r1 ping h2`, `h1 ping 10.0.12.2` | Check reachability from a router or host to an assigned endpoint. |
| `h1 tcp h2 1024` | Verify the received byte sequence and TCP shutdown. Default 64 KiB, maximum 1 MiB. |
| `h1 udp h2` | Verify one datagram, source endpoint and payload. |
| `h1 http h2` | Send GET / over TCP and verify the complete HTTP/1.1 response. |
| `h1 dns h2 h3.test` | Query h2 over UDP 53 for the IPv4 address of h3. Omit the name for h2.test. |
| `h1 web h2 h3.test` | Resolve at h2, then perform HTTP at the returned lab address. |
| `link h1 s1 down` or `up` | Going down discards queued frames on this link and removes MAC entries learned on its ports. |
| `delay h1 s1 3` | Set one-way propagation delay from 1 to 10 virtual ms. |
| `rate h1 s1 5` | Limit each direction to 1–1000 Mbps. Use `rate h1 s1 unlimited` to remove the limit. |

Names range from h1 to h32, s1 to s32 and r1 to r32, up to 64 nodes total.
A topology requires at least two hosts or routers in total. TCP, UDP,
DNS, HTTP, Web, `pingall` and `demo` require at least two hosts.
Names resolve within the topology only. A script can repeat `--run` or send
commands through standard input. Each command completes before the next
one starts. Time advances during traffic. Link serialization uses Ethernet
frame length, excludes physical-layer overhead and rounds arrival up to a
millisecond. The maximum simulated wait is 2 seconds for ICMP and UDP and
30 seconds for TCP. Virtual time says nothing about physical throughput.

### Interactive decisions

Start `annulon-netlab --session --topo single,3`. Enter each line separately.

```text
start h1 ping h2
step
status
link h2 s1 down
resume
link h2 s1 up
h1 web h2 h3.test
show arp
advance 30000
quit
```

Each response ends with an `@session` JSON line. The phase is ready,
paused or complete. Only complete has a Boolean delivered result.
A paused decision identifies its peers, reason, virtual time and any
available frame. Status, link settings and show commands leave the
clock stopped. One step can expose another event at that same time.
Only one exchange runs at a time. EOF and quit release it. Read the
delivery field for each outcome, including timeouts and negative DNS
answers. A normal session exit indicates protocol completion.

Use `--capture new.pcap` for a local file on normal exit. The Python
and console adapters can instead request `--buffer`, optionally with
`--tap s1-h1`. Their read-only `pcap` command on a pipe emits an
`@pcap N` line followed by exactly N binary bytes, then the usual
snapshot. Zero means no recorded frames. Check recording.skipped for
omissions after 4,096 frames or 2 MiB. No buffer goes to a system interface.

For ordinary scripted runs, traffic timeouts cause a nonzero exit after capture finalization.
The expected interruption inside `demo` is handled by its own checks.
Malformed scripts and stack or I/O errors stop the session. In a terminal
a typo is recoverable and an intentional timeout is shown at the prompt.

## Programmable topology and WireGuard

See [the Python API and GUI](../console/README.md#programmable-networks)
and [an editable two-site program](../console/build_campus.py). The same
native validator checks the connected design, with at most 63 links.
Adding a routed alternate path requires explicit static routes. The lab
has no routing daemon.

To inspect a VPN boundary, add `--tunnel r1-r2` to the two-router example.
Capture on `--tap r1-r2` and compare with `--tap s1-r1` in a separate run
with a new output file. The lab uses [BoringTun](https://docs.rs/boringtun/0.7.1/boringtun/noise/struct.Tunn.html)
to carry IPv4 inside WireGuard datagrams on a virtual Ethernet link.
Numbered ports on both ends need IPv4 addresses. Peer identities are
ephemeral, generated at startup and replaced after link down. The link
still carries visible ARP. Serialization includes outer packet lengths.
The virtual underlay allows the encapsulation overhead above the host's
1,500-byte IP MTU. There is no physical MTU discovery, long-lived tunnel
timer service, persistent identity or host route change. Fresh random
identities make these protected captures bytewise different across runs.

## Inspect the packets

Open the completed file in the built-in **Packets** workspace. In an optional Wireshark comparison use the display filter
`arp || icmp || udp || tcp`. With the default capture point, the demo
shows three echo requests and two replies. On the destination link the
dropped request never enters the link, so that tap sees two of each.

* `--capture FILE.pcap` records each host transmission once, before any drop.
  By default, recording no frames is an error. With `--capture-if-traffic`
  a quiet capture point is reported without a file, and the traffic
  verdict still decides the exit status. The GUI uses this option.
* `--tap s1-s2` selects both directions of one link at admission, after the
  link-up check and before serialization. A later disconnect can still
  discard a queued frame. Multiple hops count separately in link statistics.
* PCAP timestamps start at virtual time zero. Use relative time in Wireshark.
* Use a new filename in an existing, private directory. Files are limited
  to 64 MiB. The writer publishes a nonempty capture at normal completion
  without replacing an existing path. Forced termination can leave a temporary
  file. Keep capture bytes local and out of version control.

## Verify a build

```text
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The CI matrix exercises native macOS, Windows and Linux builds. Tests cover
topology validation, host isolation, link failure and recovery, scripted
input, byte delivery, packet decoding, capture limits and file collisions.
A successful cross-build alone leaves native execution unverified.

## Experiment record, 2026-12-26

Scope is the standalone lab. The deployment agent, privileged broker and
SDN controller do not load this crate. No Annulon detection or containment
claim follows from this experiment.

* **VERIFIED on macOS arm64.** With the initial minimal stack features,
  `--topo tree,2,2 --run pingall` returned 0 of 12 replies and exited 1.
  Four hosts have 4 × 3 directed pairs. TCP and UDP worked in the separate
  linear demo. Both workflow regressions failed before enabling
  [smoltcp echo replies](https://docs.rs/smoltcp/0.14.0/src/smoltcp/iface/interface/ipv4.rs.html).
  After the change the tree returned 12 of 12 replies.
* **VERIFIED on macOS arm64.** The release command above with
  `--topo linear,4 --run demo --run stats` and a new capture exited 0.
  The host capture had 63 frames and 69,982 bytes. The h4 link admitted
  62 frames and dropped one. The virtual elapsed time was 21 ms for the
  first ping + 6 ms for UDP + 50 ms for 65,536 TCP bytes + 2,000 ms for
  the outage + 11 ms for recovery = 2,088 ms. Capture tests separately
  read back the protocol counts on a three-switch chain.
* **VERIFIED build only.** Cargo 1.100.1 built local arm64 macOS and
  cross-compiled Intel macOS, x64 Windows GNU and x64 Linux GNU executables.
  The installed toolchain initially lacked the Windows standard library
  (E0463). A one-off build used the local Rust library sources with
  `-Zbuild-std=std,panic_abort` and cargo-zigbuild for GNU targets.
  The Windows MSVC target also passed `cargo check --all-targets` with
  those library sources. Normal native builds use the stable commands above.
* **NOT_RUN** on Windows, Intel macOS and Linux. Native runner results,
  interactive GUI inspection in Wireshark, physical networking, live host
  compromise, long-duration load and the repository-wide gate remain
  outside the measured results.
