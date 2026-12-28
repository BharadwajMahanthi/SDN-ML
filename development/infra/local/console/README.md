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
and press Enter. Escape closes the dialog. Netlab keeps the workspace
sidebar on desktop, uses icons at tablet widths and opens a **Menu**
drawer on small screens. Status counts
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

The studio opens **Blank**. Choose **Write Python**, load a saved project,
or start with a selectable design like **Two routers**. Click a host, laptop,
server, GPU server, switch or router for automatic placement, or drag
one from the toolbar onto the diagram. Then choose
**Link** and the two devices. Pick a numbered interface at each end and
click **Connect ports**. Occupied ports show their peer and cannot be reused.
The cable ends are independent. Removing a cable frees both numbers and
leaves local port configuration on the device. Older files without port
numbers get the first available number in design order. Drag to arrange. Select a link for availability,
one-way delay in virtual ms or rate in Mbps. Select a node and open **CLI**
for its terminal. Router ports on newly placed devices start disabled.
Open **Physical**, choose a numbered port and use **Enable** in **Config**
or `no shutdown` after selecting the interface in the CLI. Assigning an
address does not enable the interface. Saved designs, presets and Python
declarations keep their configured link state.

The **Device library** accepts clicks and drag placement. Reopen it from the
four squares beside zoom. R2, R4 and R8 provide two, four and eight routed
ports. S8, S16, S24 and S48 provide the indicated number of switch ports.
These are simulated Ethernet chassis, without vendor firmware. The generic
toolbar devices retain their original limits. Use **Physical → Network
chassis** or `net.equip(edge, chassis="s24")` in a Python design. A smaller
chassis must accommodate the cables and configuration, including startup.
Additional router ports start shut in the interactive editor.

On a GPU-capable device, apply the platform and PSU settings, then select
**Fits the current chassis and power budget**. Each candidate is checked
against the first empty bay using the same checks that run on installation.
The filter includes the power of all installed boards. Clear the filter
to inspect incompatible boards and see their specific installation errors.

On a switch, open **Config → VLAN interfaces** to assign or remove a VLAN
gateway and enable IP routing. Assign access or trunk VLANs on the physical
ports separately. **Expand device** shows a scrollable port list beside the
settings when space allows. Save startup configuration and export the topology
to keep it. The GUI uses the same lab commands as the terminal.

To check the layout, install Playwright in a test environment and run
`python check_layout.py webkit` or `python check_layout.py chrome` from this
directory with the selected browser installed. The check starts an ephemeral
loopback console with live network access disabled.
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
Connect all devices. Routed cycles are supported. A switch-only cycle is
rejected even if a cable is down. Routers use Gi0/1–8 and switches Gi0/1–63.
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
enable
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
TCP, UDP, HTTP, DNS, Web, the recovery demo and **Ping every pair** require two hosts.

**Save config** or `write memory` copies just this device's running settings
to startup in the project. `reload` restores that device. Cable availability,
delay and rate are shared project settings. Use **Save topology** to
download both running and startup configurations for all devices, then
**Open topology** to restore the project. Files are limited to 512 KiB.
The experiment API keeps its 16 KiB request bound. Session logs, packet
data and test results stay out of project files.

### Step through a running network

Use **Traffic → Step through** to keep one Rust process alive. **Run once**
still creates a fresh experiment with a read-only replay. The two buttons
use the same topology, addresses, services, tap and forwarding code.

1. Load **Three routers**, select **Web · DNS then HTTP** and enable capture
   on **Link r2-r3**. Start **Step through**. The first host has emitted
   an ARP decision. The transit tap should still be quiet.
2. **Step** advances one decision. Multiple decisions can share a virtual
   millisecond. **Play** repeats steps at the chosen display speed. Pause
   before changing a cable. **Finish** runs to completion without recording
   further decisions in the event list. Packet capture continues.
3. Click r2 and enter `show ip route`, `show arp` or `show counters`.
   **Tables** shows the current MAC and router or SVI neighbor entries.
   **Packet** shows the selected event, including frame bytes when present.
   The event list keeps the latest 384 decisions. Selecting history or
   filtering by protocol leaves the running devices unchanged.
4. Select the r2-r3 cable, disconnect it, then finish. A failed name
   lookup prevents the HTTP request. Reconnect and **Send again**.
   The timer, caches and counters carry over. Expand **Edit** to change
   propagation delay or rate for new frames. Rate zero removes the limit.
5. While paused or after completion, **PCAP** exports a snapshot at the
   chosen tap. The counter shows retained frames. The first 4,096 frames
   or 2 MiB, whichever comes first, are kept. The button reports subsequent
   omissions. No capture file is created for an empty tap. Use the Packets
   workspace to open an exported file.

Select **Design** to discard transient changes and edit device settings.
The session takes a snapshot of the design, including the service port.
Runtime terminals support queries and traffic. Save configuration in Design.
The server accepts up to four sessions with ten minutes of idle time each.
It refuses stale revisions. A page reload loses the connection. Sessions
use isolated userspace Ethernet and virtual clocks. They never start a
host shell, resolve a public name or change an OS interface.

### Application traffic

In a star with three or more hosts, enter `web h2 h3.test` on h1.
The DNS server h2 answers from the current host address table on UDP 53.
The client then uses the returned address to fetch / from h3. An assigned
host's name is its lab ID followed by .test, even if it has a display
alias. Missing records produce NXDOMAIN. Try `dns h2 absent.test`.
For HTTP without DNS use `http h3 8080`. Each command creates a bounded
service for that exchange. The client verifies the HTTP/1.1 status line,
headers and body over TCP. This covers one GET, IPv4 A records and a
single local zone. There is no general web server, TLS or recursive resolver.

### Three routers

Choose **Three routers**. The path is h1 → s1 → r1 → r2 → r3 → s2 → h2.
The edge routers have default routes to r2. The middle router has static
routes to both LANs. Try the following in order.

1. In **Traffic**, choose **Link r2-r3** for capture. On r1 enter
   `ping 10.0.12.2` to check its direct neighbor, then `ping 10.0.2.1`
   to check r3 through r2. Only the second ping crosses the selected tap.
2. On h1 enter `ping 10.0.2.2`. Look at **Replay** and **Packets**.
3. On r2 enter `enable`, `write memory`, `conf t`, `no ip route 10.0.1.0/24`
   and `end`. Repeat the h1 ping. Replay should show a return path failure
   at r2. Enter `reload` on r2, then run **Ping every pair** in **Traffic**.
4. To keep this lab, save each device's startup settings as needed,
   then choose **Save topology**. Reopen the JSON with **Open topology**.

### Device and workload planning

1. Open **Python topology → Five floors + GPU → Build network**. Click
   **inference** on floor 5 and open **Physical → Expand device**.
2. Filter for L40S. Drag it into bay 3 or choose the card then the bay.
   The power estimate becomes 894 W. Try a GeForce card in the remaining
   bay to see a cooling mismatch. Click an occupied bay to remove its board.
   Select a platform and PSU and press **Apply** before installing parts.
3. Use **Attributes** to change floor, rack and model budget. In **Desktop**
   check the plan alongside a ping or HTTP GET. A model changes the test
   direction to inbound from the selected client. A reply checks the virtual
   path. No inference, GPU code, runtime or model files are involved.
4. **Save config** stores the network startup state on a device. Save the
   project JSON to retain the topology, components, model plan and network
   configuration across browser reloads. Use `show inventory` and, on hosts,
   `show workload` in the device terminal to inspect the plan.

Host accepts compact, workstation and full tower chassis. Server and GPU
server support forced-air PCIe, and GPU server also supports SXM4 and SXM5
platforms. A laptop has no replaceable GPU here. Each bay has independent
space and power limits. SXM modules must match. Supply must cover base plus
board power and each published minimum system PSU where recorded. The
64 catalog profiles use nominal dimensions and board power for the specific
reference variants in [components.json](components.json). Each entry links
to `sources` via `source` and optionally `lengthSource`. A zero PSU field
means no additional minimum is modeled. The seven chassis are lab presets.
These checks omit CPU, chipset, PCIe lanes, connectors, cable bends,
transient load, drivers and vendor qualification.

For an unlisted PCIe variant, use **Custom PCIe board**, provide all
fields and select the board. Drag its labeled entry to an empty bay.
Installed custom designs become reusable on this project's other machines.
Each replica needs the entered GB including overhead on one board. Capacity
is the sum of the per-card whole replica counts. VRAM is never pooled.

Python uses the same catalog IDs and chassis limits. For example

```python
server = net.add_host("inference")
net.equip(server, profile="gpu", chassis="rack", cards=2, gpu="l4",
          floor="5", rack="C", model="Lab model", memory=16, replicas=2)
```

Each `equip` call replaces the device plan. Use the GUI for mixed PCIe
cards or custom variants. Other device profiles accept floor and rack too.

### Node consoles

Select a node and choose **CLI** in the tools panel. Each node keeps its own prompt,
interface selection and recent commands in the current tab. Use **Expand**
for longer output. Enter `help`.
The command set is deliberately limited to lab devices. No host shell, vendor
firmware, SSH or arbitrary command execution is available.

Router and switch consoles open at `>`. Use `enable` for privileged EXEC
(`#`), `configure terminal` for global configuration and `interface Gi0/7`
for interface mode. `exit` backs out one level, `end` leaves configuration
and `disable` returns to user EXEC. These are simulator modes only.
Panel changes show their equivalent commands. Hosts and programmatic
command sessions retain their direct configuration access.

On an interface, `description Floor 3 uplink` sets a label and
`no description` clears it. Use `show interfaces description` to see
administrative state, link state and labels. **Config** exports readable
running and startup text. **Save topology** persists the whole project.
`erase startup-config` requires `confirm` as the next command. It leaves
the running configuration intact. Use `cancel` to abandon the operation.

**Tests** shows the last 20 one-off requests including device pings.
**Repeat** uses the original endpoints and protocol on today's configuration.
Changing a cable or restoring startup lets you compare before and after.
Loading a project, undo/redo or removing a device clears this tab-local history.
Unavailable runs have no virtual time. Step-through sessions have their own trace.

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
Enter `enable`, `configure terminal`, `interface h1` and `shutdown`. Run `ping h4` on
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
enable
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

**Local network** works without a login, export or background publisher.
Run `python3 development/infra/local/console serve --enable-network` and
choose Live network. The `workstation` section of the network CLI shows
the same OS evidence. A default route needs a neighbor binding or matching
macOS DHCP option to be labeled as a router. An existing socket can also
put a peer in this view if it matches its own local address and interface
prefix. That is a logical match. A tunnel may have a matching prefix.
Socket peers outside these prefixes remain in the socket table.

When a gateway binding is unambiguous, **Seen earlier** shows up to 64
masked peer labels on that interface for five minutes after observation.
It lives only in the current tab. Leaving the view, hiding the tab, a
partial sample, a gap past the 15-second expiry or a changed binding clears
the history. A new binding at the same gateway address prompts a review.
No action is taken. The server compares bindings using a random key held
only for that server's lifetime. Hardware identifiers stay off the page.
Without a reliable binding the view shows only the current sample.

Addresses can repeat across interfaces or belong to the same device.
The router's full client count remains unknown. Quiet devices and devices
behind isolation can be invisible. Seeing a peer supplies no authority to
manage it and provides no evidence of protection on that peer.

* macOS uses ifconfig, lsof, netstat, arp, ndp and the local ipconfig lease. Visibility follows the caller’s permissions.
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
* Default gateways are next-hop addresses from local routes, including virtual
  and scoped routes. They do not establish which route a flow took. Select a
  peer to narrow the socket table, then **All sockets** to clear selection.

### Passive workstation publisher

For a local feed without a switch, run the following from the repository
root in two terminals. Use the same unprivileged account. The publisher
uses the discovery package's v1 exporter and atomic file writer.

```sh
PYTHONPATH=development/src python3 development/infra/local/console publish-local
python3 development/infra/local/console serve --enable-lab --enable-network --local-report
```

On Windows use `$env:PYTHONPATH = "development/src"` in PowerShell and
invoke the first command with `python`. The containing user profile must
have private access controls. The Windows publisher is unverified.

The first command replaces `~/.annulon/local/site.json` five seconds after
each collection. Use `--once` for one sample. Ctrl+C stops the publisher.
The file remains on disk and expires after 15 seconds. Unix directories
must be private to the account and published files use mode 0600.
Only one writer may run at a time. No boot or login job is created.
An incomplete host snapshot leaves the prior file in place to expire.
Run `python3 development/infra/local/console network --local-report`
to inspect both sources locally. CLI output contains addresses.

The local report includes the observing workstation, cached remote
address bindings, and default routers supported by a cache binding or
a matching local DHCP router option on macOS. It contains no socket
list, hardware addresses, credentials or inferred physical cables.
A binding can be old. Multiple addresses may correspond to one device.
The cache counters explain which entries were discarded. A zero count
means no usable remote bindings were returned in this read.

With `--local-report` on macOS, fresh observations can also show the primary
IPv4 gateway's IEEE registrant. The console compares the route, the published
gateway, the local `scutil` network signature and `ipconfig getsummary`
verification. Conflicting, changed or locally administered identifiers are
excluded from attribution. The MAC and service identifier stay out of the
report, API and logs. The registered organization may differ from the device
brand. This observation supplies neither a model nor a connected-client list.

From the repository root, install or refresh the optional public prefix index
with `PYTHONPATH=development/src python3 development/infra/local/console update-registry`.
This explicit operation downloads all three public IEEE CSV files over HTTPS
and replaces `~/.annulon/ieee-prefixes.json` after validation. The console
then performs longest-prefix matching offline and shows the download date.
No lookup sends a hardware identifier to IEEE. The workstation report format
is unchanged. Restart older console processes to load the new collectors.

Add `--site-report FILE` to the server for the independent managed feed.
The workstation publisher never writes that feed. Complete client
visibility requires corresponding evidence from the network equipment.

### Optional site report

Use `python3 development/infra/local/console site FILE` for an offline
projection. Exit 0 means a current report, 1 means stale, invalid or
unavailable. The CLI includes inventory labels. For the local web view
use `serve --enable-network --site-report FILE`. Point it at an authorized
collector's regular JSON file. The console reads that path at each network
refresh and masks site labels until you choose to show addresses and labels.
Publish a complete file via atomic replacement on the same filesystem.

The [discovery collector](../../../../docs/DISCOVERY.md) emits this format.
For a local file handoff on macOS or Linux, one suggested path is
`$HOME/.annulon/site.json` in an owner-only directory. No implicit file
search is performed. A missing file is retried on each authorized refresh.

```sh
python3 development/infra/local/console serve --enable-lab --enable-network --site-report "$HOME/.annulon/site.json"
python3 development/infra/local/console network --site-report "$HOME/.annulon/site.json"
```

Only reciprocal reports enter the diagram. Select a node or follow a port
to inspect other claims. **Recent changes** compares successive observations
within a visible session. Counts refer to added, missing and changed rows.
An incomplete host snapshot breaks host comparison. Site comparison needs
a newer report from the same source before the previous one expires.
Conflicting files at the same timestamp and older replacements are withheld.
The last 20 changes are held in the page. Resuming starts a new baseline.
Collector timestamps, source names and device identity are assertions from
the file. A stale snapshot stays marked stale. The console never schedules a
collector scan, takes switch credentials or draws links from remote sockets.

A report from the discovery watcher is version 2. It adds **Open warnings** and **What
changed**, taken from the collector and masked with the other labels. For such a report
the page no longer compares maps itself, because a quiet computer missing from one map
has not left. Version 2 requires `findings` (at most 100), `findings_total`, `changes`
(at most 50, each with `at` in Unix seconds) and `hosts_omitted`. Entries hold `kind`,
`subject`, `detail` and optionally the `device` they concern.

Version 1 accepts a source label, integer Unix seconds in `observed_at`,
`valid_for_s` from 1 to 3600, 1–1024 devices and at most 4096 directional
neighbor reports, all within 2 MiB. Each report names the reporting device,
its port, the peer and the peer's port. A schematic input follows. Its
timestamp is historical so the viewer will mark it stale.

```json
{
  "version": 1, "source": "inventory", "observed_at": 1700000000, "valid_for_s": 300,
  "devices": [
    {"id": "edge", "capabilities": ["bridge"], "floor": "5"},
    {"id": "compute", "capabilities": ["server", "gpu"], "rack": "C",
     "service": {"model": "model-a", "ready": 1, "desired": 2}}
  ],
  "neighbors": [["edge", "p2", "compute", "nic"], ["compute", "nic", "edge", "p2"]]
}
```

Supported capabilities are bridge, router, wlan, firewall, station, server
and gpu. An empty list means unknown. Floor, rack and service are optional.
Labels start with an ASCII letter or digit and can include spaces, dots,
underscores, colons, slashes and hyphens up to 64 characters. Avoid outer
whitespace. Current, reciprocal claims can still be incomplete or wrong.
One-sided links, unlisted peers and port conflicts remain explicit.
The file cannot issue lab commands or request a broker action.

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
On Windows append .exe to the observer name. Live network offers a single
sample or repeated samples on the server-selected adapter. Repeated samples
have gaps and show the latest window. Stop, pause, switching views or hiding
the tab prevents further reads after the current window. The browser cannot
select another interface. Each run stops after two seconds or 512 frames.
Only Ethernet framing is supported. The default prefix is 18 bytes, enough
for the Ethernet header plus one tag. Output contains a read-time offset,
wire length, EtherType and VLAN where available. No address or payload
bytes are returned. Provider counters depend on OS support. Zero counters
do not establish complete coverage. A provider error is shown separately
from a successful empty sample. Use only on a trusted single-user machine.
Add --transport to observe or serve for the IP protocol number and TCP
or UDP port numbers, where decodable. This explicitly increases the prefix
to 128 bytes, which may include some application data within the observer.
Neither raw bytes nor addresses are exported. Traffic involving an unknown
protocol is kept with its number where available. Short or fragmented
headers may be unresolved. This is independent of the file inspector and lab.

## Programmable networks

**Write Python** starts with an editable loop. Change the topology or clear
it. The browser accepts declarations, integer and string variables, simple
f-strings, VLAN lists and bounded range loops. It translates these into
data, validates the design in Rust and replaces the canvas in one undoable
edit. It never executes submitted Python. Limits are 8 KiB, 1,600 tokens,
512 expansion steps and three nested loops. Use **Download .py** for the
source. Review a downloaded program before running it locally. Canvas edits
and startup configs live in the saved JSON, separate from the source.

For the full Python language use the local API. After the Rust release
build, run from the project root with a new output filename

```sh
python3 development/infra/local/console/build_campus.py --hosts-per-site 3 --save campus.json
```

Open campus.json in Netlab. The program builds a pair of VLANs, numbered
ports and static routes, tests every ordered pair of hosts, then runs
baseline, outage and recovery checks. Increase the number of hosts up to
16 per site or edit the program. The graph supports 64 devices, 32 of any
one kind and 63 links. Add development/infra/local/console to PYTHONPATH
for scripts in other folders, or place your own script beside the example.

```python
from annulon_netlab import Network

net = Network()
sw = net.add_switch("access")
for i in range(1, 5):
    host = net.add_host(f"desk-{i}")
    net.add_link(host, sw, port2=i, vlan=20)
print(net.ping_all()["metrics"]["pairs"])
print(net.run("tcp", "desk-1", "desk-3", port=8443, tap=("access", "desk-3"))["output"])
net.save("desks.json")
```

In the browser enter only the declarations between Network() and print().
Use net.add_router(name), net.interface(device, port, ip_prefix) and
net.route(router, network_prefix, via). On switches the interface number is
the VLAN. net.add_link accepts port1, port2, vlan or trunk, delay in ms,
rate in Mbps, up and tunnel. net.set_link(left, right, up) changes the next
run. Each Network.run experiment creates a fresh engine. Use Network.session
or the native Rust CLI for commands sharing caches and counters. A tap selects one
wire. The result includes ok, output, and when available metrics, capture
and decode. Check errors and the trace truncation flag before drawing
conclusions. Keep captures local.

In a local Python program, continue the four-desk example above with

```python
with net.session(tap=("access", "desk-1")) as lab:
    first = lab.ping("desk-1", "desk-2", step=True)
    print(first["event"]["packet"]["protocol"])
    print(lab.step()["metrics"]["learned"])
    lab.set_link("access", "desk-2", False)
    print(lab.resume()["delivered"])
    lab.set_link("access", "desk-2", True)
    lab.set_delay("access", "desk-2", 4)
    lab.set_rate("access", "desk-2", 100)
    result = lab.run("web", "desk-1", "desk-2", query="h3.test")
    print(result["output"], result["recording"])
    raw_pcap = lab.pcap()
    print(lab.ping_all()["metrics"]["pairs"])
```

Use `status()` to inspect without advancing, `step()` until the phase is
complete, or `resume()` to run the remaining decisions. Between exchanges
use `advance(ms)` for 1–60,000 virtual milliseconds. Pass `capture=True`
for host transmissions or `tap=(left, right)` for admitted link frames.
`pcap()` returns bytes, empty for a quiet capture point. Inspect
`recording.skipped` in the result before interpreting coverage.
The browser's Python builder accepts topology declarations only.

### Lab tunnel and system VPN

Select a router cable and check **WireGuard tunnel**, or configure both ends
from one router's terminal. For the Two routers project select r1, enter

```text
enable
configure terminal
interface r2
wireguard link
show wireguard
```

Use **Save topology** for this paired cable setting. Device write memory
keeps local port and IP settings. Run h1 to h2 with the capture point set
to r1-r2, then repeat on the host link. The protected link shows underlay
ARP and WireGuard UDP/51820. The host link shows the inner protocol.
Use no wireguard link to remove protection on both ends. In Python set
tunnel=True on the direct router link. The tunnel needs addresses on both
ends and working routes. It does not change this workstation's routing.

**Live network** also shows counts from existing system VPN profiles.
From the project root use python3 development/infra/local/console vpn
followed by status or list. Only list displays the identifiers. To request
a real host network change use connect PROFILE or disconnect PROFILE with
the exact identifier from list. Use a normal local account. Confirm the
result with list. VPN management uses macOS scutil, NetworkManager on
Linux, or per-user Windows VPN profiles and rasdial, subject to local
permissions. Missing managers or uncertain state are reported. No host
profile, provider, credentials, exit service, DNS protection or kill
switch is provisioned. Manager state alone cannot verify routing.

### Web security

With --enable-lab, **Web security** follows the local console's application
responses. It compares the response policy with narrow checks mapped to
[ASVS 5.0.0](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md)
and lists [OWASP Top 10 2025](https://top10.owasp.org/2025/) code and test
references. Only a subset of A02 is measured. The other categories remain
NOT_RUN. A mismatch has separate impact and confidence fields. Confidence
applies to the header observation alone. Review polling, lower-level HTTP
parser errors and other applications are outside this measurement.
The review retains counters, the last gap per control and 32 recent
metadata records per server process. Browser refresh preserves these.
Server restart clears them. **Save evidence** exports a local JSON report.
There is no automatic enforcement, remote reporting or compliance verdict.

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
