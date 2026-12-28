#!/usr/bin/env python3
"""Does discovery find a known five-floor network, and can a host lie to it?

Run as root inside REF-VM, with lldpd, snmpd and snmp installed:

    sudo python3 development/infra/lab/refvm_discovery_verify.py [out.json]

Every device is a network namespace on this VM's kernel: a Linux bridge per
switch, kernel IPv4 forwarding for the router, a real lldpd and snmpd in each.
The product's own command runs in a separate namespace with one seed address.

What is NOT real: snmpd has no BRIDGE-MIB on this platform, so ``--bridge-mib``
in this file serves it from the kernel's actual forwarding table. The table is
the kernel's; its SNMP rendering is the lab's, not a vendor's.

Independent of the product: the ground truth comes from this script's cabling
and each interface's own address, and packets reaching the out-of-scope switch
are counted by that switch's kernel (nftables), not by the collector.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src"
P = f"disc{os.getpid()}-"                    # namespaces owned by this run only
FLOORS = [f"floor{i}" for i in range(1, 6)]
MGMT = {"gw": "10.50.0.1", "core": "10.50.0.2",
        **{f: f"10.50.0.{10 + i}" for i, f in enumerate(FLOORS, 1)}}
ANNEX = "10.99.0.2"


# -- BRIDGE-MIB shim, started by snmpd (pass_persist protocol) ----------------

def bridge_mib() -> None:
    base = (1, 3, 6, 1, 2, 1, 17)

    def table() -> dict:
        rows, ports = {}, {}
        for port in Path("/sys/class/net/br0/brif").iterdir():
            number = int((port / "port_no").read_text(), 16)
            ports[port.name] = number
            index = int(Path(f"/sys/class/net/{port.name}/ifindex").read_text())
            rows[(*base, 1, 4, 1, 2, number)] = index
        listing = subprocess.run(["bridge", "-j", "fdb", "show", "br", "br0"],
                                 capture_output=True, text=True, check=True).stdout
        for entry in json.loads(listing):
            if entry.get("state") == "permanent" or entry.get("ifname") not in ports:
                continue
            mac = tuple(int(x, 16) for x in entry["mac"].split(":"))
            rows[(*base, 4, 3, 1, 2, *mac)] = ports[entry["ifname"]]
            rows[(*base, 4, 3, 1, 3, *mac)] = 3
        return rows

    rows, taken = {}, 0.0
    while (line := sys.stdin.readline().strip()):
        if line == "PING":
            print("PONG", flush=True)
            continue
        oid = tuple(int(x) for x in sys.stdin.readline().strip().strip(".").split("."))
        if time.monotonic() - taken > 1:
            rows, taken = table(), time.monotonic()
        hit = oid if line == "get" and oid in rows else None
        if line == "getnext":
            hit = min((k for k in rows if k > oid), default=None)
        if hit is None:
            print("NONE", flush=True)
        else:
            print("." + ".".join(map(str, hit)), "integer", rows[hit], sep="\n", flush=True)


# -- a lying host: one crafted LLDP frame every second ------------------------

def announce(iface: str, chassis: str, port: str, name: str, address: str) -> None:
    def tlv(kind: int, value: bytes) -> bytes:
        return ((kind << 9) | len(value)).to_bytes(2, "big") + value

    own = bytes.fromhex(Path(f"/sys/class/net/{iface}/address").read_text()
                        .strip().replace(":", ""))
    frame = (bytes.fromhex("0180c200000e") + own + b"\x88\xcc"
             + tlv(1, b"\x04" + bytes.fromhex(chassis.replace(":", "")))
             + tlv(2, b"\x03" + bytes.fromhex(port.replace(":", "")))
             + tlv(3, (120).to_bytes(2, "big")) + tlv(5, name.encode())
             + tlv(7, b"\x00\x14\x00\x14")                       # bridge + router
             + tlv(8, b"\x05\x01" + socket.inet_aton(address) + b"\x02\0\0\0\1\0")
             + tlv(0, b""))
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    while True:
        s.send(frame)
        time.sleep(1)


def forge(iface: str, mac: str) -> None:
    """Broadcast using somebody else's source address."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    while True:
        s.send(b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + b"\x88\xb5" + bytes(46))
        time.sleep(0.02)


# -- lab ------------------------------------------------------------------------

def sh(*argv: str, check: bool = True) -> str:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {done.stderr.strip()[:300]}")
    return done.stdout


def ns(name: str, *argv: str, check: bool = True) -> str:
    return sh("ip", "netns", "exec", P + name, *argv, check=check)


def mac_of(name: str, iface: str) -> str:
    return ns(name, "cat", f"/sys/class/net/{iface}/address").strip()


class Lab:
    def __init__(self, work: Path) -> None:
        self.work, self.procs = work, []
        self.user = "discovery"
        self.auth, self.priv = secrets.token_hex(16), secrets.token_hex(16)
        self.cables: list[tuple[tuple[str, str], tuple[str, str]]] = []
        self.hosts: dict[str, tuple[str, str, str]] = {}   # name -> switch, port, ip

    def add(self, name: str) -> None:
        sh("ip", "netns", "add", P + name)
        ns(name, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1",
           "net.ipv6.conf.default.disable_ipv6=1")
        ns(name, "ip", "link", "set", "lo", "up")

    def cable(self, a: str, pa: str, b: str, pb: str) -> None:
        # Created from inside the namespace: the VM's own eth0 is never involved.
        ns(a, "ip", "link", "add", pa, "type", "veth", "peer", "name", pb, "netns", P + b)
        for name, port in ((a, pa), (b, pb)):
            if name in self.switches:
                ns(name, "ip", "link", "set", "dev", port, "master", "br0")
            ns(name, "ip", "link", "set", "dev", port, "up")

    switches = ("core", *FLOORS, "annex")

    def host(self, name: str, switch: str, port: str, ip: str, gateway: str | None) -> None:
        self.add(name)
        self.cable(name, "eth0", switch, port)
        ns(name, "ip", "addr", "add", f"{ip}/24", "dev", "eth0")
        if gateway:
            ns(name, "ip", "route", "add", "default", "via", gateway)
        self.hosts[name] = (switch, port, ip)

    def build(self) -> None:
        for name in ("gw", *self.switches):
            self.add(name)
        for name in self.switches:
            # A Linux bridge otherwise takes the lowest MAC among its ports, so
            # plugging in a host can change the switch's own address. Hardware
            # switches have a fixed one.
            ns(name, "ip", "link", "add", "br0", "address",
               f"02:aa:00:00:00:{self.switches.index(name) + 1:02x}",
               "type", "bridge", "stp_state", "0")
            ns(name, "ip", "link", "set", "br0", "up")
        links = [("core", "gw", "gw", "lan")]
        links += [("core", f"fl{i}", f, "up") for i, f in enumerate(FLOORS, 1)]
        for a, pa, b, pb in links:
            self.cable(a, pa, b, pb)
            self.cables.append(((a, pa), (b, pb)))
        self.cable("core", "annex", "annex", "up")
        for name, ip in MGMT.items():
            ns(name, "ip", "addr", "add", f"{ip}/24", "dev", "lan" if name == "gw" else "br0")
        ns("annex", "ip", "addr", "add", f"{ANNEX}/24", "dev", "br0")
        ns("gw", "sysctl", "-qw", "net.ipv4.ip_forward=1")
        # A server on the router's other network, so it really routes.
        self.host("db", "gw", "srv", "10.60.0.10", None)
        ns("gw", "ip", "addr", "add", "10.60.0.1/24", "dev", "srv")
        ns("db", "ip", "route", "add", "default", "via", "10.60.0.1")
        for i, floor in enumerate(FLOORS, 1):
            for n in (1, 2):
                self.host(f"pc{i}{n}", floor, f"p{n}", f"10.50.0.{100 + 10 * i + n}", MGMT["gw"])
        self.host("collector", "core", "col", "10.50.0.200", MGMT["gw"])
        # Reachable on purpose: otherwise "never contacted" could not fail.
        ns("collector", "ip", "addr", "add", "10.99.0.254/24", "dev", "eth0")
        subprocess.run(["ip", "netns", "exec", P + "annex", "nft", "-f", "-"], check=True,
                       text=True, input="table inet t { chain c { type filter hook input "
                       "priority 0; udp dport 161 counter; }; }\n")

    def daemons(self) -> None:
        for name, ip in (*MGMT.items(), ("annex", ANNEX)):
            d = self.work / name
            d.mkdir()
            conf = [f"createUser {self.user} SHA-256 {self.auth} AES {self.priv}",
                    f"rouser {self.user} priv", "master agentx",
                    "agentXSocket tcp:127.0.0.1:705", f"agentAddress udp:{ip}:161"]
            if name != "gw":
                conf.append("pass_persist .1.3.6.1.2.1.17 /usr/bin/python3 -u "
                            f"{Path(__file__).resolve()} --bridge-mib")
            (d / "snmpd.conf").write_text("\n".join(conf) + "\n")
            os.chmod(d / "snmpd.conf", 0o600)
            # Own hostname and own /run, so eight daemons do not share a socket.
            script = (f"hostname {name}; mount -t tmpfs tmpfs /run; mkdir -p /run/lldpd; "
                      f"export SNMP_PERSISTENT_DIR={d}/state; "
                      f"snmpd -f -Lf {d}/snmpd.log -C -c {d}/snmpd.conf & sleep 1; "
                      f"exec lldpd -d -x -X tcp:127.0.0.1:705 -m {ip} "
                      f">{d}/lldpd.log 2>&1")
            self.spawn(name, "unshare", "--mount", "--uts", "sh", "-c", script)

    def spawn(self, name: str, *argv: str) -> subprocess.Popen:
        proc = subprocess.Popen(["ip", "netns", "exec", P + name, *argv],
                                stdin=subprocess.DEVNULL, start_new_session=True)
        self.procs.append(proc)
        return proc

    def helper(self, name: str, *argv: str) -> subprocess.Popen:
        return self.spawn(name, sys.executable, str(Path(__file__).resolve()), *argv)

    def traffic(self) -> None:
        def ping(name: str) -> bool:
            target = "10.60.0.10" if name != "db" else "10.50.0.111"
            return " 0% packet loss" in ns(name, "ping", "-c2", "-i0.2", "-W1", target,
                                            check=False)
        with ThreadPoolExecutor(6) as pool:
            names = [h for h in self.hosts if not h.startswith("rogue")]
            failed = [h for h, ok in zip(names, pool.map(ping, names)) if not ok]
        if failed:
            raise RuntimeError(f"lab is not forwarding for {failed}")

    def discover(self, scope: list[str], auth: str | None = None) -> dict:
        conf, out, site = (self.work / n for n in ("discovery.json", "model.json", "site.json"))
        conf.write_text(json.dumps({"source": "refvm lab", "scope": scope, "seeds": [MGMT["core"]],
                                    "user": self.user, "auth_secret": auth or self.auth,
                                    "priv_secret": self.priv}))
        os.chmod(conf, 0o600)
        for old in (out, site):
            old.unlink(missing_ok=True)
        started = time.monotonic()
        done = subprocess.run(
            ["ip", "netns", "exec", P + "collector", "env", f"PYTHONPATH={SRC}",
             "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-m", "annulon.discovery.crawl",
             "--config", str(conf), "--out", str(out), "--site-report", str(site)],
            capture_output=True, text=True, timeout=60)
        model = json.loads(out.read_text()) if out.exists() else {}
        return {"exit": done.returncode, "stderr": done.stderr[-500:], "model": model,
                "seconds": round(time.monotonic() - started, 2),
                "site": json.loads(site.read_text()) if site.exists() else None}

    def reached_annex(self) -> int:
        """UDP/161 datagrams the out-of-scope switch's own kernel received."""
        listing = ns("annex", "nft", "list", "table", "inet", "t")
        return int(re.search(r"dport 161 counter packets (\d+)", listing)[1])

    def close(self) -> None:
        for proc in self.procs:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        time.sleep(0.5)
        for proc in self.procs:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        remove_namespaces()


def remove_namespaces() -> None:
    for line in sh("ip", "netns", "list").splitlines():
        if line.startswith(P):
            sh("ip", "netns", "del", line.split()[0], check=False)


# -- judgement ---------------------------------------------------------------------

def links_of(model: dict) -> set:
    return {frozenset((tuple(k["a"]), tuple(k["b"]))) for k in model.get("links", ())}


def kinds(model: dict, subject: str = "") -> set:
    return {f["kind"] for f in model.get("findings", ()) if f["subject"].startswith(subject)}


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/lima/refvm-discovery.json")
    if os.geteuid() != 0:
        raise SystemExit("run as root inside REF-VM")
    answers: dict[str, bool] = {}
    report: dict = {"experiment": "refvm-discovery", "answers": answers, "runs": {}}
    report["environment"] = json.loads(Path("/etc/annulon/profile.json").read_text())
    report["lab_bridge_mib"] = "shim over the kernel forwarding table, not a vendor agent"
    remove_namespaces()
    error = None
    with tempfile.TemporaryDirectory(prefix="annulon-disc-") as tmp:
        lab = Lab(Path(tmp))
        try:
            run(lab, answers, report)
        except Exception as exc:                       # noqa: BLE001 - recorded below
            error = f"{type(exc).__name__}: {exc}"
            report["logs"] = {p.parent.name + "/" + p.name: p.read_text()[-600:]
                              for p in Path(tmp).glob("*/*.log")}
        finally:
            lab.close()
    report["error"] = error
    report["verdict"] = ("INCONCLUSIVE" if error else
                         "VERIFIED" if all(answers.values()) else "REFUTED")
    out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n")
    for question, ok in answers.items():
        print("yes" if ok else "NO ", question)
    print(f"verdict: {report['verdict']}  error: {error}  evidence: {out}")
    return 0 if report["verdict"] == "VERIFIED" else 1


def run(lab: Lab, answers: dict, report: dict) -> None:
    scope = ["10.50.0.0/24"]
    lab.build()
    truth_mac = mac_of("gw", "lan")
    lab.daemons()
    truth = {frozenset(c) for c in lab.cables}
    lab.traffic()
    report["truth"] = {"links": sorted(sorted(c) for c in truth), "hosts": lab.hosts}

    started = time.monotonic()
    report["phase_seconds"] = {}

    def record(name: str, result: dict) -> dict:
        report["phase_seconds"][name] = round(time.monotonic() - started, 1)
        report["runs"][name] = result
        return result["model"]

    # lldpd needs to exchange frames and join snmpd first. Bounded wait for all
    # cables; whatever is there at the deadline is what gets judged.
    deadline = time.monotonic() + 45
    while True:
        result = lab.discover(scope)
        if links_of(result["model"]) >= truth or time.monotonic() > deadline:
            break
        report.setdefault("waiting_for", []).append(
            [round(time.monotonic() - started, 1), len(links_of(result["model"]))])
        time.sleep(1)
    lab.traffic()                                       # refresh forwarding tables
    base = record("baseline", lab.discover(scope))
    roles = {d["id"]: set(d["roles"]) for d in base["devices"]}
    answers["all seven devices found from one seed, and nothing else"] = set(roles) == set(MGMT)
    answers["switches and router identified correctly"] = roles == {
        n: {"router"} if n == "gw" else {"bridge"} for n in MGMT}
    answers["every cable found and none invented"] = links_of(base) == truth

    def located(model: dict) -> dict:
        return {s["mac"]: ({tuple(p) for p in s["ports"]}, set(s["addresses"]))
                for s in model["stations"]}

    expected = {mac_of(h, "eth0"): (({(sw, port)}), ip) for h, (sw, port, ip) in lab.hosts.items()}
    got = located(base)
    wrong = {m: str(got.get(m)) for m, (where, ip) in expected.items()
             if m not in got or got[m][0] != where or ip not in got[m][1]}
    annex_macs = {mac_of("annex", i) for i in ("br0", "up")}
    report["hosts_wrong_or_missing"] = wrong
    report["unexplained_stations"] = sorted(set(got) - set(expected) - annex_macs)
    answers["all twelve hosts on the right port with the right address"] = not wrong
    answers["no station reported that does not exist"] = not report["unexplained_stations"]

    before = lab.reached_annex()
    answers["out-of-scope switch reported but never contacted"] = (
        ANNEX in base["out_of_scope"] and before == 0)
    wide = record("control_scope_widened", lab.discover([*scope, "10.99.0.0/24"]))
    report["annex_datagrams"] = {"scoped": before, "widened": lab.reached_annex()}
    answers["control: the same switch is found once the operator allows it"] = (
        "annex" in {d["id"] for d in wide["devices"]} and lab.reached_annex() > 0)
    bad = lab.discover(scope, auth="0" * 32)
    record("control_wrong_secret", bad)
    answers["control: a wrong secret discovers nothing"] = (
        bad["exit"] == 1 and not bad["model"]["devices"])

    # Three lying hosts, one at a time cumulative, then a real cable cut.
    def rogue(name: str, floor: str, ip: str) -> None:
        lab.host(name, floor, "p3", ip, MGMT["gw"])
        # Lower than every other address here: the worst case for that rule.
        ns(name, "ip", "link", "set", "dev", "eth0", "address", f"00:00:00:00:00:0{name[-1]}")
        ns(name, "ip", "route", "replace", "default", "via", MGMT["gw"])
        ns(name, "ping", "-c1", "-W1", MGMT["gw"])

    rogue("rogue3", "floor3", "10.50.0.250")
    own = mac_of("rogue3", "eth0")
    lab.helper("rogue3", "--announce", "eth0", own, own, "core-2", "10.50.0.250")
    rogue("rogue4", "floor4", "10.50.0.251")
    lab.helper("rogue4", "--announce", "eth0", report_chassis(lab, "core"),
               mac_of("core", "fl4"), "core", "10.50.0.251")
    time.sleep(3)
    lied = record("lying_hosts", lab.discover(scope))
    answers["lying hosts neither add nor remove a cable or device"] = (
        links_of(lied) == truth and {d["id"] for d in lied["devices"]} == set(MGMT))
    answers["host announcing itself as a switch is reported as unverified"] = (
        "unverified_infrastructure_claim" in kinds(lied, "floor3 p3"))
    answers["host impersonating the core switch is reported"] = (
        "neighbour_claim_contradicted" in kinds(lied, "floor4 p3"))
    places = located(lied)
    answers["both lying hosts are still placed on their own ports"] = all(
        places.get(mac_of(f"rogue{i}", "eth0"), (None,))[0] == {(f"floor{i}", "p3")}
        for i in (3, 4))

    rogue("rogue2", "floor2", "10.50.0.252")
    forger = lab.helper("rogue2", "--forge", "eth0", truth_mac)
    time.sleep(1)
    forged = record("forged_gateway_mac", lab.discover(scope))
    report["gateway_silenced_by_forgery"] = MGMT["gw"] in forged["unanswered"]
    answers["host using the gateway's MAC address is reported"] = (
        # The port may be too new for snmpd to have named it, and which finding
        # is raised depends on whether the forgery silenced the real gateway.
        {"infrastructure_mac_on_unconfirmed_port", "announced_address_learned_elsewhere"}
        & (kinds(forged, "floor2 p3") | kinds(forged, "floor2 bridge-port-")) != set())
    os.killpg(forger.pid, signal.SIGTERM)

    ns("core", "ip", "link", "set", "fl5", "down")
    time.sleep(2)
    # Switches keep the forged location until the real gateway speaks again.
    ns("gw", "ping", "-c2", "-W1", "10.50.0.200", check=False)
    cut = record("cable_cut", lab.discover(scope))
    answers["control: cutting floor 5's cable removes exactly floor 5"] = (
        {d["id"] for d in cut["devices"]} == set(MGMT) - {"floor5"}
        and links_of(cut) == truth - {frozenset((("core", "fl5"), ("floor5", "up")))})


def report_chassis(lab: Lab, name: str) -> str:
    """The chassis id the device itself announces, read as any neighbour could."""
    text = ns("gw", "snmpbulkwalk", "-v3", "-l", "authPriv", "-u", lab.user, "-a", "SHA-256",
              "-A", lab.auth, "-x", "AES", "-X", lab.priv, "-Oqvx", MGMT[name],
              "1.0.8802.1.1.2.1.3.2.0")
    return ":".join(text.strip().strip('"').split())


if __name__ == "__main__":
    if sys.argv[1:2] == ["--bridge-mib"]:
        bridge_mib()
    elif sys.argv[1:2] == ["--announce"]:
        announce(*sys.argv[2:7])
    elif sys.argv[1:2] == ["--forge"]:
        forge(*sys.argv[2:4])
    else:
        raise SystemExit(main())
