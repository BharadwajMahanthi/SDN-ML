# Annulon operator console

Start in the project root with Python 3.11 or newer on macOS, Windows or Linux.
Use a regular, non-admin account. The web server uses Python’s standard library. The studio and packet reader use the project’s Rust binary.

```sh
python3 development/infra/local/console serve
```

Open the printed loopback URL. On Windows use `py -3` instead of `python3`.
Stop with Ctrl+C. Use `--port` to choose a fixed local port. The GUI separates
recorded verifier evidence, the capability registry, optional agent reports
and interactive Netlab experiments. It cannot administer the broker or
modify a firewall, and never starts the privileged device verifiers.

## Getting around

Netlab opens first. **Jump to** (Cmd+K on macOS or Ctrl+K on Windows
and Linux) finds any workspace. Type a page name, use the arrow keys,
and press Enter. Escape closes the dialog. Narrow screens show **Pages**.
The lab uses the full window. Use the workspace switcher to open the
live network, file inspector or security evidence. Other pages include a sidebar. Status counts
on the Capabilities and Evidence runs pages filter the underlying records.
Select the same count again to clear that filter.

Tab to a device on the canvas and press Enter to focus its terminal.
On an attached link, Enter focuses the delay field. Use **Tab** to enter
the packet table and **Up** or **Down** to inspect successive filtered rows.
The selected frame's captured bytes and printable ASCII appear below it.
Page transitions follow the operating system's reduced-motion preference.

## Command line

```sh
python3 development/infra/local/console status
python3 development/infra/local/console capabilities
python3 development/infra/local/console show kf-132-refvm-separated-chain
python3 development/infra/local/console --json show v2-tel-01-refmac-broker-verify
python3 development/infra/local/console agent agent.jsonl
python3 development/infra/local/console serve --report agent.jsonl
```

The CLI and website use the same projections. `status` exits nonzero when
an expected recording is unavailable or rejected. A valid negative control
still appears as refuted or inconclusive. The exit status reports whether
the evidence could be read. Always inspect the individual verdicts.
The JSON export contains selected fields, the source filename and SHA-256.
The digest identifies the bytes read. It cannot authenticate their author.

The optional report must be an existing, regular file of newline-terminated
`annulon-agent` stdout records. Keep stderr separate. Agent reports refresh
every five seconds while visible. The tail is limited to the latest 60
complete turns in 256 KiB. A partially written line is deferred. A malformed
complete turn makes that window unavailable. Dropped normalization counts are
cumulative. Degraded liveness can include unknown loss. No freshness or
running-process claim is inferred from a saved file.

## Topology studio

Build the native release once from a trusted checkout. To enable both the
isolated studio and the separate read-only local network view, run

```sh
cargo build --release --locked --manifest-path development/infra/local/netlab/Cargo.toml
python3 development/infra/local/console serve --enable-lab --enable-network
```

The default **Two routers** design is ready to run. For a new design,
choose **Blank**. Click Host, Switch or Router for automatic placement, or drag
one from the toolbar onto the diagram. Then choose
**Link** and the two devices. Pick a numbered interface at each end and
click **Connect ports**. Occupied ports show their peer and cannot be reused.
The cable ends are independent. Removing a cable frees both numbers and
leaves local port configuration on the device. Older files without port
numbers get the first available number in design order. Drag to arrange. Select a link for availability,
one-way delay in virtual ms or rate in Mbps. Select a node for its terminal.
Save and reopen a local topology JSON file to retain the design, including
the assigned addresses and disabled interfaces. A browser reload starts fresh.
Undo and redo step through design edits. Imported devices with overlapping
hit targets move to free positions. The label toggle hides addresses and
ordinary link labels. Dense designs can omit labels to avoid collisions.
Use the inventory or device console to check the underlying values.
Each run starts a new native lab. The design is reused, while MAC learning,
sockets, counters and packet history belong to the individual run.

A design supports 64 devices total and at most 32 of each type. Connect
at least two endpoints (hosts or routers). Each host has one eth0 attachment
to a router or switch. Two routers can test a cable without any hosts.
Keep a single tree. Routers use Gi0/1–8 and switches Gi0/1–63.
IPv4 starts at 10.0.0.N/24 for hN. If that
address is assigned already, a new host takes the first free lab address.
Names must be unique. Device IDs are reserved for their own devices. Different subnets require routing. The graph labels after
a run count admitted frames on each link, including flooded traffic. Time
is virtual. Test outcomes come from the Netlab process.

### Test a routed path

In **Two routers**, click h1 and enter `ping 10.0.2.2`. Select the
r1–r2 cable and **Capture on this link** to inspect the transit packets
on the next run. To test the return path, select r2 and enter each line.

```text
show ip interface brief
show ip route
write memory
configure terminal
no ip route 10.0.1.0/24
end
```

Ping again from h1. Check **Replay** for the no-route event at r2.
Enter `show startup-config`, then `reload` on r2 and repeat the ping.
To configure that transit interface and route manually, use the following.

```text
configure terminal
interface Gi0/4
ip address 10.0.12.2 255.255.255.252
no shutdown
exit
ip route 10.0.1.0 255.255.255.0 10.0.12.1
end
copy running-config startup-config
```

The r1 end is Gi0/7 with 10.0.12.1/30. Its route to 10.0.2.0/24
uses 10.0.12.2. Interfaces also accept CIDR notation. A default route uses
`ip route 0.0.0.0/0 next-hop`. The CLI shows the configured table.
The native engine validates addressing and next hops when a run starts.
Hosts and routers can ping an attached router interface by IPv4 address,
or a host by name or IP. Use an address for a router so the test has
an unambiguous destination. Only assigned lab addresses are accepted.
TCP, UDP, the recovery demo and **Ping every pair** require two hosts.

**Save config** or `write memory` copies just this device's running settings
to startup in the project. `reload` restores that device. Cable availability,
delay and rate are shared project settings. Use **Save topology** to
download both running and startup configurations for all devices, then
**Open topology** to restore the project. Files are limited to 512 KiB.
The experiment API keeps its 16 KiB request bound. Session logs, packet
data and test results stay out of project files.

### Three routers

Choose **Three routers**. The path is h1 → s1 → r1 → r2 → r3 → s2 → h2.
The edge routers have default routes to r2. The middle router has static
routes to both LANs. Try the following in order.

1. In **Traffic**, choose **Link r2-r3** for capture. On r1 enter
   `ping 10.0.12.2` to check its direct neighbor, then `ping 10.0.2.1`
   to check r3 through r2. Only the second ping crosses the selected tap.
2. On h1 enter `ping 10.0.2.2`. Look at **Replay** and **Packets**.
3. On r2 enter `write memory`, `conf t`, `no ip route 10.0.1.0/24`
   and `end`. Repeat the h1 ping. Replay should show a return path failure
   at r2. Enter `reload` on r2, then run **Ping every pair** in **Traffic**.
4. To keep this lab, save each device's startup settings as needed,
   then choose **Save topology**. Reopen the JSON with **Open topology**.

### Node consoles

Select a node to open its console in the tools panel. Each node keeps its own prompt,
interface selection and recent commands in the current tab. Use **Expand**
for longer output. Enter `help`.
The command set is deliberately limited to lab devices. No host shell, vendor
firmware, SSH or arbitrary command execution is available.

On h1 in the Tree layout try the following, one line at a time.

```text
configure terminal
hostname edgehost
interface eth0
ip address 10.0.0.11/24
end
show running-config
udp h4 65535
```

On s2 use `show mac address-table` to see the last run’s learned addresses.
Enter `configure terminal`, `interface h1` and `shutdown`. Run `ping h4` on
h1 and inspect its timeout. In the s2 console enter `no shutdown` and repeat.
The two port ends have independent administrative states. A separately
disconnected link must also be restored. `delay 5` and `rate 10` change the
shared link properties. `show counters` displays measured link counts after
a run. `show interfaces` lists attached port names. Host TCP and UDP commands
accept an optional destination port from 1 through 65535, default 8080 in
a fresh design. The selector retains the last chosen port.

### VLANs, gateways and forwarding replay

Choose **VLAN isolation** and ping h4 from h1. Select **Routed VLANs**
to compare the same devices with routing enabled. Select the switch link
to set the allowed VLANs at each end. A blank value means untagged VLAN 1.
A switch port connected to a host or router has an access VLAN. Configurations are saved in topology
JSON. The following commands configure the same fields on the switch.

```text
configure terminal
interface h1
switchport access vlan 10
exit
interface s2
switchport trunk allowed vlan 10,20
exit
interface vlan 10
ip address 10.0.10.1/24
exit
ip routing
end
show vlan brief
show interfaces trunk
show ip route
```

Use `ip default-gateway 10.0.10.1` on a lab host in that subnet in
configuration mode. Provision each subnet separately and set both ends of
a trunk. These commands cover connected routes on multilayer switches.
The command language is a lab subset. No Cisco firmware is loaded.

Click **Ping**, then a source and destination. For a destination router
with multiple addresses, choose the intended port and IP under **To**.
Use **Traffic** for
other experiments and **Output** for the native process report. Select
a link and **Capture on this link** to choose it for the next run.
Escape cancels an unfinished connection or ping. At narrower widths the
tools move below the canvas. The packet table stacks addresses on small
screens, with fewer bytes on each line of the hex view.

After an experiment **Replay** shows the recorded virtual time, the
device, its peer, the VLAN and the decision. Use the arrow buttons,
slider or select any decision in the list. Play and pause step through the
recording at a reading pace. They do not control a running process.
The first explicit fault is selected after failure.
Normal VLAN flood exclusions are separate from ingress denials.
A timeout alone does not identify the cause. See the
[comparison and controls](../netlab/PACKET_TRACER_REVIEW.md).

### Built-in packets

**Capture frames** defaults to host transmissions before link drops.
In a router-only lab it defaults to the first link. For router-to-router
traffic, select a transit link. A quiet tap reports zero frames and
offers no PCAP. The traffic outcome is reported independently.
Choose a link as the capture point to inspect admitted frames, including
802.1Q trunk tags and the post-routing IPv4 TTL. Each
completed capture has a PCAP download. The lab's **Packets** tab shows
the latest decoded capture. The separate **Packets** workspace opens a user-selected
PCAP or PCAPNG on this workstation. With `--enable-lab` the browser sends
the bytes over loopback to a bounded native decoder. No filename, shell command,
third-party packet analyzer or network interface is passed to the decoder.
The service keeps the input in memory and does not log packet content.
A separate **inspect** command creates a private self-contained HTML file.

```sh
python3 development/infra/local/console inspect example.pcap review.html
```

The GUI and offline report support 2 MiB and 4,096 frames per file. PCAPNG
requires enhanced packet blocks. Ethernet and raw IP support basic header
dissection, including ARP, IPv4, IPv6, ICMP, ICMPv6, UDP and TCP. Unknown
or malformed frames retain their captured bytes. Original length is shown
separately. Encrypted data remains encrypted. This view does not record live
host payloads. Handle captures and exported HTML as sensitive data.

### Live network

`--enable-network` separately allows passive OS snapshots on `#network`.
For one local snapshot run `python3 development/infra/local/console network`.
The CLI prints actual addresses and exits nonzero on a collection warning.
Only use on a trusted single-user device. Masking obscures IPs on the screen.
Other processes on the workstation can still query the loopback service.
No scans, packet injection, remote name lookups or changes to interfaces occur.

* macOS uses ifconfig, lsof, arp and ndp. Visibility follows the caller’s permissions.
* Linux uses iproute2 (ip and ss). Windows uses the built-in PowerShell NetTCPIP
  cmdlets. Windows UDP peers are unavailable and produce a warning.
* The displayed relationships join local interface addresses to non-loopback
  established TCP connections, connected UDP peers where available, and cached
  neighbors. A remote address can represent many devices or services. Neighbor
  bindings can be stale. No cabling, device identity or network-wide coverage
  is inferred. A single snapshot may miss short connections.
* While visible, the page requests another sample three seconds after each
  read. **Pause** freezes the display. **Apply** highlights exact comma- or
  space-separated IPs, numeric ports, TCP or UDP. Other rows remain visible.
  Each source is bounded. More than 512 rows per category triggers a warning.

### Optional local Ethernet samples

The standalone observer uses the system capture provider with promiscuous
mode disabled. It does not request additional privileges. It requires a
supported local libpcap provider and OS capture permission. Windows builds
require the Npcap SDK and a compatible installed driver. No Wireshark
installation is required. The default Netlab build has no such dependency.
The observer does not send or replay traffic. From the project root run

```sh
cargo build --release --locked --features live --manifest-path development/infra/local/netlab/Cargo.toml
development/infra/local/netlab/target/release/annulon-observe --list
python3 development/infra/local/console observe ADAPTER
python3 development/infra/local/console serve --enable-network --enable-lab --observe-interface ADAPTER
```

Replace ADAPTER with the name of an authorized interface from the list.
On Windows append .exe to the observer name. Live network offers one sample
per click on the server-selected adapter. The browser cannot select another
interface. Each run stops after two seconds or 512 frames. Only Ethernet
framing is supported. The requested snapshot length is 18 bytes, enough
for the Ethernet header plus one tag. Output contains a read-time offset,
wire length, EtherType and VLAN where available. No address or payload
bytes are returned. Provider counters depend on OS support. Zero counters
do not establish complete coverage. A provider error is shown separately
from a successful empty sample. Use only on a trusted single-user machine.
The live samples are independent of the offline inspector and lab.

## Access and evidence

The loopback server checks the Host header, origin and a console request
header. Keep it off shared machines. Never expose it through a proxy. The
browser cannot set filesystem paths or execute shell commands. The evidence
view omits raw logs, process identifiers and finding identifiers.

The recording list in `evidence.py` and the check names in `questions.json`
describe the reviewed verifier formats. A new question set requires review.
The Mac run 1 correction in KF-138 is applied explicitly. The reader checks
record shape, selected measurements and agreement with the declared profile.
It does not re-execute all kernel checks. No profile is invented for a file
that omits one. Raw artifact verdicts remain separate from product claims.

## Current checks

```sh
python3 -B -m unittest discover -s development/infra/local/console
node --test development/infra/local/console/terminal.test.cjs
cargo test --locked --manifest-path development/infra/local/netlab/Cargo.toml
```

The console’s integration test exercises the native release if installed.
Node is needed only for the terminal tests.

## Regression record · 2026-12-27

```sh
python3 -B -m unittest discover -s development/infra/local/console -v
```

**VERIFIED on macOS arm64 in a separate copy.** An incomplete copy of the Mac
report and another with the wrong profile both retained a positive result
before validation was added. A second set of negative checks found four more
accepted inconsistencies in copied evidence. These covered a missed process,
a blocked bystander, failure to recover and absent privilege separation.
All six now fail closed. The original files were left unchanged. HTTP checks
use a real loopback server and include denied cross-origin and unknown-preset
requests. The ten local tests passed after the fixes. The tree demo recorded
63 host frames and one drop on h4, with a successful ping after reconnection.

**NOT_RUN** on native Windows and Linux. The JSONL parser tests use test
fixtures. A live agent feed and systemd operation require separate evidence.

## Studio checks · 2026-12-27

**VERIFIED** in the macOS arm64 browser and native process. With the Tree
layout and capture enabled, opening h1 via the keyboard and entering
`ping h4` yielded two ARP and two ICMP frames, zero link drops and 17
virtual ms. Pressing Down on the first packet selected the second ARP
frame and changed the byte view. With `udp h4 65535` the last of three
frames was UDP with a captured length of 56 bytes. On s1, `show mac
address-table` associated the source and destination with s2 and s3.
These are the results of a particular run, not expected wall-clock times.

To repeat the navigation checks, open **Jump to**, search for Packets,
press Enter and verify that the local file picker is available. In
**Capabilities** select a status count, compare it with the visible record
count, then clear it. Check Netlab at narrow, tablet and desktop widths.
The zoom controls must not cover host names or addresses. The status labels
must remain readable when colors are unavailable.

**NOT_RUN** on Windows, Intel Mac and Linux hardware for this revision.
The automated tests cover command handling, authorization, input validation
and the native binary. Visual layout and keyboard navigation were exercised
manually. A full accessibility audit is outstanding.
