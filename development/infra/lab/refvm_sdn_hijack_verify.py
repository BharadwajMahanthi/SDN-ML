#!/usr/bin/env python3
"""Host-location hijack detection on a real Open vSwitch (KF-137).

Run as root inside REF-VM, with Open vSwitch and the lab's OS-Ken venv:

    sudo python3 development/infra/lab/refvm_sdn_hijack_verify.py [out.json]

One OVS bridge, OpenFlow 1.3, secure fail mode, the product's own
controller (``run_controller.py`` -> the real OS-Ken adapter) on it.
Hosts are network namespaces on veth pairs. Two scenarios, in sequence:

  legitimate move   h2's port goes down and h2 reappears on a new port,
                    same MAC and IP. Must produce no hijack finding.
  spoofed move      h4 takes h1's MAC while h1 stays where it is, and
                    sends several frames -- as any real impostor would.
                    Must produce a hijack finding for h1's MAC.

The controller's view is its own journal. An independent capture inside
h1's namespace records whether the probe reached the victim and whether
the victim answered, so "no finding" can be traced to the step that
failed rather than inferred.

Nothing leaves the VM: the bridge has no uplink, the namespaces use
10.10.0.0/24, and everything is removed at the end.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src"
LAUNCHER = REPO / "development" / "infra" / "lab" / "run_controller.py"
VENV_PY = Path(os.environ.get("SDNLAB_PYTHON", "/opt/sdnlab-venv/bin/python"))
DEFAULT_OUT = Path("/tmp/refvm-sdn-hijack.json")

BRIDGE = "br-hj"
DPID = "0000aabbccddee01"
PROBE_MAC = "02:ff:ff:ff:ff:fe"
NET = "10.10.0"
HOSTS = {"h1": (1, "02:00:00:00:00:01"), "h2": (2, "02:00:00:00:00:02"),
         "h4": (4, "02:00:00:00:00:04")}
NEW_PORT_FOR_H2 = 5
NOWHERE = f"{NET}.200"           # an address no host has: ARP for it never resolves


def sh(*argv: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(list(argv), capture_output=True, text=True)
    if check and done.returncode != 0:
        raise SystemExit(f"{' '.join(argv)} failed: {done.stderr.strip()}")
    return done


def ns(name: str, *argv: str, check: bool = True):
    return sh("ip", "netns", "exec", name, *argv, check=check)


# -- in-namespace helpers, run with ``ip netns exec`` -----------------------

ANNOUNCE = r"""
import socket, struct, sys, time
iface, sender_ip, count, gap = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind((iface, 0))
mac = bytes.fromhex(open(f"/sys/class/net/{iface}/address").read().strip().replace(":", ""))
sip = socket.inet_aton(sender_ip); tip = socket.inet_aton(sys.argv[5])
frame = (b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
         + mac + sip + b"\x00" * 6 + tip).ljust(60, b"\x00")
for _ in range(count):
    s.send(frame); time.sleep(gap)
print(count)
"""

SNIFF = r"""
import json, select, signal, socket, struct, sys, time
iface, seconds = sys.argv[1], float(sys.argv[2])
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
# ETH_P_ALL, not ETH_P_ARP: a socket bound to one protocol is given only
# incoming frames, so the victim's own reply was never seen (first runs).
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind((iface, 0))
out, end = [], time.monotonic() + seconds
print("ready", flush=True)
while time.monotonic() < end and not stop:
    try:
        r, _, _ = select.select([s], [], [], 0.2)
    except InterruptedError:
        continue
    if not r:
        continue
    data, addr = s.recvfrom(2048)
    if len(data) < 42 or data[12:14] != b"\x08\x06":
        continue
    op = struct.unpack("!H", data[20:22])[0]
    hexmac = lambda b: ":".join(f"{x:02x}" for x in b)
    out.append({"t": round(time.monotonic(), 3), "direction":
                "out" if addr[2] == socket.PACKET_OUTGOING else "in",
                "op": op, "eth_dst": hexmac(data[0:6]), "eth_src": hexmac(data[6:12]),
                "sha": hexmac(data[22:28]), "spa": socket.inet_ntoa(data[28:32]),
                "tha": hexmac(data[32:38]), "tpa": socket.inet_ntoa(data[38:42])})
print(json.dumps(out), flush=True)
"""


# -- topology ----------------------------------------------------------------

def build() -> None:
    teardown()
    sh("ovs-vsctl", "add-br", BRIDGE)
    sh("ovs-vsctl", "set", "bridge", BRIDGE, f"other-config:datapath-id={DPID}")
    sh("ovs-vsctl", "set", "bridge", BRIDGE, "protocols=OpenFlow13")
    sh("ovs-vsctl", "set-fail-mode", BRIDGE, "secure")
    sh("ip", "link", "set", BRIDGE, "up")
    for host, (port, mac) in HOSTS.items():
        attach(host, f"{host}-eth0", f"hj-{host}", port, mac, create_ns=True)


def attach(host: str, inner: str, outer: str, port: int, mac: str, *,
           create_ns: bool) -> None:
    if create_ns:
        sh("ip", "netns", "add", host)
        ns(host, "ip", "link", "set", "lo", "up")
    sh("ip", "link", "add", inner, "type", "veth", "peer", "name", outer)
    sh("ip", "link", "set", inner, "netns", host)
    ns(host, "ip", "link", "set", inner, "address", mac)
    ns(host, "ip", "addr", "add", f"{NET}.{HOSTS[host][0]}/24", "dev", inner)
    ns(host, "ip", "link", "set", inner, "up")
    sh("ovs-vsctl", "add-port", BRIDGE, outer, "--", "set", "interface",
       outer, f"ofport_request={port}")
    sh("ip", "link", "set", outer, "up")


def teardown() -> None:
    sh("ovs-vsctl", "--if-exists", "del-br", BRIDGE, check=False)
    for host in HOSTS:
        sh("ip", "netns", "del", host, check=False)
    for link in ("hj-h1", "hj-h2", "hj-h4", "hj-h2b"):
        sh("ip", "link", "del", link, check=False)


def announce(host: str, iface: str, sender_ip: str, count: int,
             gap: float) -> None:
    ns(host, sys.executable, "-c", ANNOUNCE, iface, sender_ip, str(count),
       str(gap), NOWHERE)


# -- reading the controller's journal ------------------------------------------

def journal(directory: Path, stream: str) -> list[dict]:
    path = directory / f"{stream}.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def wait_for(predicate, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.2)
    return False


# -- verdicts (pure) -------------------------------------------------------------

def judge(passed, ran: bool = True) -> str:
    if not ran or passed is None:
        return "NOT_RUN"
    return "VERIFIED" if passed else "REFUTED"


def summarise(events: list[dict], findings: list[dict], arp: list[dict] | None,
              victim_mac: str, victim_ip: str, mover_mac: str,
              hijack_from: str, victim_port: str, mover_new_port: str) -> dict:
    """Every question answered from the recorded streams alone."""
    seen = [e for e in events if e.get("kind") == "host_observation"]
    probes = [e for e in events if e.get("kind") == "probe_sent"]
    replies = [e for e in events if e.get("kind") == "probe_reply"]
    connected = any(e.get("kind") == "switch_connected" for e in events)
    victim_probes = [p for p in probes if p.get("mac") == victim_mac
                     and p.get("target_port") == victim_port]
    impostor_seen = [e for e in seen if e.get("mac") == victim_mac
                     and e.get("port") == hijack_from]
    mover_seen_new = any(e.get("mac") == mover_mac and e.get("port") == mover_new_port
                         for e in seen)
    hijacks = [f for f in findings if f.get("kind") == "host_location_hijack"]
    probe_in = [] if arp is None else [
        f for f in arp if f["direction"] == "in" and f["op"] == 1
        and f["sha"] == PROBE_MAC]
    reply_out = [] if arp is None else [
        f for f in arp if f["direction"] == "out" and f["op"] == 2
        and f["eth_dst"] == PROBE_MAC]
    answers = {
        "control_the_switch_connected": judge(connected),
        "control_the_impostor_was_observed_at_its_port": judge(
            bool(impostor_seen), ran=connected),
        "control_the_legitimate_mover_was_observed_at_its_new_port": judge(
            mover_seen_new, ran=connected),
        "a_probe_went_to_the_victims_previous_port": judge(
            bool(victim_probes) and all(p["outcome"] == "sent" for p in victim_probes),
            ran=bool(impostor_seen)),
        "the_probe_asked_for_the_victims_own_address": judge(
            bool(victim_probes) and all(p.get("asked_ip") == victim_ip
                                        for p in victim_probes),
            ran=bool(victim_probes)),
        "independently_the_victim_received_the_probe": judge(
            bool(probe_in), ran=arp is not None and bool(victim_probes)),
        "independently_the_victim_answered": judge(
            bool(reply_out), ran=bool(probe_in)),
        "the_answer_reached_the_controller_as_a_probe_reply": judge(
            any(r.get("replier") == victim_mac and r.get("receiving_port") == victim_port
                for r in replies), ran=bool(reply_out)),
        "a_hijack_finding_names_the_victim": judge(
            any(f.get("mac") == victim_mac for f in hijacks),
            ran=bool(impostor_seen)),
        # KF-148: the run after the first fix accused the victim's own port.
        "no_finding_names_the_victims_own_port": judge(
            not any(f.get("port") == victim_port for f in findings),
            ran=bool(impostor_seen)),
        "the_legitimate_move_raised_no_hijack_finding": judge(
            not any(f.get("mac") == mover_mac for f in hijacks), ran=mover_seen_new),
    }
    measured = {
        "observations": len(seen), "probes": probes, "probe_replies": replies,
        "findings": [{k: f.get(k) for k in ("kind", "mac", "ip", "port", "verdict",
                                            "evidence")} for f in findings],
        "victim_arp": arp,
    }
    return {"answers": answers, "measured": measured}


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    if os.geteuid() != 0:
        raise SystemExit("run as root: it builds a bridge and namespaces")
    if not VENV_PY.exists():
        raise SystemExit(f"{VENV_PY} missing: the OS-Ken venv is required")
    control = os.environ.get("ANNULON_LAB_CONTROL", "")
    evidence = Path(tempfile.mkdtemp(prefix="hj"))
    report: dict = {
        "experiment": "refvm_sdn_hijack_verify",
        "environment": {
            "profile": os.environ.get("ANNULON_PROFILE", "unclassified/unattested"),
            "kernel": os.uname().release, "machine": os.uname().machine,
            "ovs": sh("ovs-vsctl", "--version").stdout.splitlines()[0],
            "os_ken": sh(str(VENV_PY), "-c", "import os_ken.version as v;"
                         "print(v.version_info if hasattr(v,'version_info') else '')",
                         check=False).stdout.strip() or "see venv",
            "entry_points": ["development/infra/lab/run_controller.py",
                             "sdnguard.adapter.osken"]},
        "control": control or None,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "notes": [],
    }
    controller = sniffer = None
    try:
        build()
        sniffer = subprocess.Popen(
            ["ip", "netns", "exec", "h1", sys.executable, "-c", SNIFF,
             "h1-eth0", "40"], stdout=subprocess.PIPE, text=True)
        assert sniffer.stdout.readline().strip() == "ready"
        log = open(evidence / "controller.log", "w")
        controller = subprocess.Popen(
            [str(VENV_PY), str(LAUNCHER), "--evidence", str(evidence),
             "--seconds", "45", "--ofp-port", "6653"],
            env=dict(os.environ, SDNGUARD_SRC=str(SRC),
                     PYTHONWARNINGS="ignore"),
            stdout=log, stderr=subprocess.STDOUT)
        if not wait_for(lambda: sh("ss", "-ltn").stdout.count(":6653 ") > 0, 20):
            report["notes"].append("the controller never listened")
            return finish(report, out_path, evidence)
        sh("ovs-vsctl", "set-controller", BRIDGE, "tcp:127.0.0.1:6653")
        if not wait_for(lambda: any(e.get("kind") == "switch_connected"
                                    for e in journal(evidence, "controller_events")), 20):
            report["notes"].append("no switch_connected in the journal; aborting "
                                   "rather than reading silence as a result")
            return finish(report, out_path, evidence)

        # Every host announces itself once, so the controller knows them.
        for host, (port, _) in HOSTS.items():
            announce(host, f"{host}-eth0", f"{NET}.{port}", 1, 0.1)
        time.sleep(2.0)

        # Legitimate move: the cable leaves port 2 (port down), h2 comes
        # up on port 5 with the same MAC and IP, and announces itself.
        ns("h2", "ip", "link", "set", "h2-eth0", "down")
        time.sleep(1.0)
        attach("h2", "h2-eth1", "hj-h2b", NEW_PORT_FOR_H2, HOSTS["h2"][1],
               create_ns=False)
        ns("h2", "ip", "addr", "del", f"{NET}.2/24", "dev", "h2-eth0", check=False)
        time.sleep(1.0)
        announce("h2", "h2-eth1", f"{NET}.2", 3, 0.4)
        time.sleep(6.0)                       # its probe must expire unanswered

        # Spoofed move: h4 takes h1's MAC, keeps its own address, and sends
        # five frames -- the second onwards is what KF-146 was about.
        ns("h4", "ip", "link", "set", "h4-eth0", "address", HOSTS["h1"][1])
        announce("h4", "h4-eth0", f"{NET}.4", 5, 0.4)
        time.sleep(6.0)
    finally:
        if controller is not None and controller.poll() is None:
            controller.send_signal(signal.SIGTERM)
            try:
                controller.wait(timeout=20)
            except subprocess.TimeoutExpired:
                controller.kill()
        arp = None
        if sniffer is not None:
            sniffer.send_signal(signal.SIGTERM) if sniffer.poll() is None else None
            try:
                tail = sniffer.communicate(timeout=50)[0].strip().splitlines()
                arp = json.loads(tail[-1]) if tail else None
            except (subprocess.TimeoutExpired, ValueError):
                arp = None
        report["victim_arp_capture"] = arp
        teardown()

    dpid_port = lambda n: f"{DPID[:2]}:{DPID[2:4]}:{DPID[4:6]}:{DPID[6:8]}:" \
        f"{DPID[8:10]}:{DPID[10:12]}:{DPID[12:14]}:{DPID[14:16]}/{n}"
    result = summarise(
        journal(evidence, "controller_events"), journal(evidence, "findings"),
        report.pop("victim_arp_capture"), HOSTS["h1"][1], f"{NET}.1",
        HOSTS["h2"][1], dpid_port(4), dpid_port(1), dpid_port(NEW_PORT_FOR_H2))
    report["answers"], report["measurements"] = result["answers"], result["measured"]
    return finish(report, out_path, evidence)


def finish(report: dict, out: Path, evidence: Path) -> int:
    answers = report.setdefault("answers", {})
    try:
        health = json.loads((evidence / "health.json").read_text())
    except (OSError, ValueError):
        health = None
    report.setdefault("measurements", {})["controller_health"] = health
    tail = (evidence / "controller.log")
    report["measurements"]["controller_log_errors"] = [
        line[:200] for line in (tail.read_text(errors="replace").splitlines()
                                if tail.exists() else [])
        if "Traceback" in line or "ERROR" in line][:10]
    if not answers or any(v == "NOT_RUN" for v in answers.values()):
        verdict = "INCONCLUSIVE"
    else:
        verdict = "VERIFIED" if all(v == "VERIFIED" for v in answers.values()) \
            else "REFUTED"
    if any(v == "REFUTED" for v in answers.values()):
        verdict = "REFUTED"
    report["verdict"] = verdict
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("\nANSWERS")
    for question, answer in answers.items():
        print(f"  {answer:9s} {question}")
    for note in report.get("notes", []):
        print(f"  note: {note}")
    print(f"verdict: {verdict}   evidence: {out}")
    return 0 if verdict == "VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
