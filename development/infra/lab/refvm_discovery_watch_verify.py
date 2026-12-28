#!/usr/bin/env python3
"""Does the watcher report what happens on a running network, and only that?

Run as root inside REF-VM. The parts are independent of each other:

    sudo python3 development/infra/lab/refvm_discovery_watch_verify.py hosts  [out.json]
    sudo python3 development/infra/lab/refvm_discovery_watch_verify.py outage [out.json]
    sudo python3 development/infra/lab/refvm_discovery_watch_verify.py unplug [out.json]

The lab is the five-floor network of ``refvm_discovery_verify.py``. The product
runs as one long-lived process scanning every five seconds while hosts are
plugged in, moved and impersonated, and cables cut, underneath it. Each step
states the exact changes it must cause. Anything else in the journal fails the
step, so a false alarm counts the same as a miss.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import refvm_discovery_verify as base
from refvm_discovery_verify import FLOORS, MGMT, SRC, Lab, links_of, mac_of, ns

INTERVAL = 5


class Watch:
    def __init__(self, lab: Lab, work: Path) -> None:
        self.lab, self.state, self.site = lab, work / "state", work / "live.json"
        self.log, self.read = work / "watch.log", 0
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(
            ["ip", "netns", "exec", base.P + "collector", "env", f"PYTHONPATH={SRC}",
             "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-m", "annulon.discovery.watch",
             "--config", str(self.lab.work / "discovery.json"), "--state", str(self.state),
             "--site-report", str(self.site), "--interval", str(INTERVAL)],
            stdout=open(self.log, "a"), stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            start_new_session=True)
        self.lab.procs.append(self.proc)

    def scans(self, number: int, limit: float = 75) -> None:
        """Wait for whole scans, counted by the published report changing."""
        seen, end = set(), time.monotonic() + limit
        first = self.stamp()
        while len(seen) < number:
            if time.monotonic() > end or self.proc.poll() is not None:
                raise RuntimeError("the watcher stopped publishing: " + self.log.read_text()[-400:])
            now = self.stamp()
            if now != first:
                seen.add(now)
            time.sleep(0.1)

    def stamp(self) -> int:
        return self.site.stat().st_mtime_ns if self.site.exists() else 0

    def changes(self) -> list[dict]:
        """Changes since last asked."""
        path = self.state / "changes.jsonl"
        rows = [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []
        new, self.read = rows[self.read:], len(rows)
        return new

    def shown(self, new: list[dict]) -> bool:
        """Whether the published report, which the console reads, carries them too."""
        end = time.monotonic() + 3
        while True:
            rows = {(c["kind"], c["subject"], c["detail"])
                    for c in json.loads(self.site.read_text())["changes"]}
            if {(c["kind"], c["subject"], c["detail"]) for c in new} <= rows:
                return True
            if time.monotonic() > end:
                return False
            time.sleep(0.1)


def main() -> int:
    part = sys.argv[1] if len(sys.argv) > 1 else ""
    if part not in PARTS or os.geteuid() != 0:
        raise SystemExit(__doc__)
    out = Path(sys.argv[2] if len(sys.argv) > 2 else f"/tmp/lima/refvm-watch-{part}.json")
    report: dict = {"experiment": f"refvm-discovery-watch-{part}", "steps": [], "error": None,
                    "interval_seconds": INTERVAL,
                    "environment": json.loads(Path("/etc/annulon/profile.json").read_text())}
    base.remove_namespaces()
    with tempfile.TemporaryDirectory(prefix="annulon-watch-") as tmp:
        lab = Lab(Path(tmp))
        try:
            watch = prepare(lab, Path(tmp))
            PARTS[part](lab, watch, report["steps"])
        except Exception as exc:                       # noqa: BLE001 - recorded below
            report["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            lab.close()
    ok = [s["ok"] for s in report["steps"]]
    report["verdict"] = ("INCONCLUSIVE" if report["error"] or not ok
                         else "VERIFIED" if all(ok) else "REFUTED")
    out.write_text(json.dumps(report, indent=1) + "\n")
    for s in report["steps"]:
        print("yes" if s["ok"] else "NO ", s["step"], "" if s["ok"] else
              json.dumps({k: s[k] for k in ("expected", "reported")}))
    print(f"verdict: {report['verdict']}  error: {report['error']}")
    return 0 if report["verdict"] == "VERIFIED" else 1


def prepare(lab: Lab, work: Path) -> Watch:
    lab.build()
    lab.daemons()
    truth = {frozenset(c) for c in lab.cables}
    deadline = time.monotonic() + 45
    while links_of(lab.discover(["10.50.0.0/24"])["model"]) < truth:
        if time.monotonic() > deadline:
            raise RuntimeError("LLDP did not converge")
        time.sleep(1)
    lab.traffic()
    # The switch outside the allowlist has two addresses, and the core learns the
    # second only if it speaks. Make it, or the baseline depends on luck.
    ns("annex", "ping", "-c1", "-W2", "10.99.0.254")
    watch = Watch(lab, work)
    watch.start()
    watch.scans(1)
    return watch


def step(steps: list, watch: Watch, name: str, expected: list, scans: int = 2) -> list:
    """``expected`` holds (kind, subject, text the detail must contain)."""
    started = time.time()
    watch.scans(scans + 1)              # the first may have begun before the event
    got = watch.changes()
    shown = watch.shown(got)
    left = list(got)
    for kind, subject, text in expected:
        hit = next((c for c in left if c["kind"] == kind and c["subject"] == subject
                    and text in c["detail"]), None)
        if hit:
            left.remove(hit)
    steps.append({"step": name, "expected": expected, "reported": got,
                  "seconds": round(time.time() - started, 1),
                  "in_site_report": shown,
                  "ok": shown and not left and len(got) == len(expected)})
    return got


def plug(lab: Lab, name: str, floor: str, port: str, ip: str) -> str:
    lab.host(name, floor, port, ip, MGMT["gw"])
    ns(name, "ping", "-c1", "-W1", MGMT["gw"], check=False)
    return mac_of(name, "eth0")


def hosts(lab: Lab, watch: Watch, steps: list) -> None:
    # The switch outside the allowlist: it announces itself, and shows two addresses.
    annex = [["finding_started", "core annex", "several_stations_on_one_port"],
             ["finding_started", "core annex", "unverified_infrastructure_claim"]]
    got = watch.changes()
    steps.append({"step": "first scan states the starting point", "reported": got,
                  "expected": [["baseline_recorded", "network", "7 devices, 6 cables"], *annex],
                  "ok": got[0]["kind"] == "baseline_recorded"
                  and "7 devices, 6 cables" in got[0]["detail"]
                  and sorted([c["kind"], c["subject"], c["detail"].split(":")[0]]
                             for c in got[1:]) == annex})
    step(steps, watch, "control: a network left alone reports nothing", [], scans=2)

    new = plug(lab, "newpc", "floor2", "p3", "10.50.0.160")
    step(steps, watch, "a computer plugged in is reported once",
         [("host_appeared", new, "on floor2")])

    # The same machine, unplugged from floor 1 and plugged in on floor 5.
    pc = mac_of("pc11", "eth0")
    ns("pc11", "ip", "link", "del", "eth0")
    ns("pc11", "ip", "link", "add", "eth0", "address", pc, "type", "veth", "peer", "name", "p3",
       "netns", base.P + "floor5")
    ns("floor5", "ip", "link", "set", "dev", "p3", "master", "br0", "up")
    ns("pc11", "ip", "addr", "add", "10.50.0.111/24", "dev", "eth0")
    ns("pc11", "ip", "link", "set", "eth0", "up")
    ns("pc11", "ping", "-c1", "-W1", MGMT["gw"], check=False)
    # Reported once the agent has named the new port, so allow for its cache.
    step(steps, watch, "a computer moved between floors is reported once",
         [("host_moved", pc, "from floor1 p1 to floor5 p3")], scans=4)

    # Switches normally forget a quiet host after 300 s. Make that 3 s, so that
    # every computer in the building is forgotten while nothing has happened.
    for name in ("core", *FLOORS):
        ns(name, "ip", "link", "set", "dev", "br0", "type", "bridge", "ageing_time", "300")
    step(steps, watch, "control: a building of idle computers reports nothing", [], scans=4)
    known = json.loads((watch.state / "inventory.json").read_text())["stations"]
    idle = [mac_of(f"pc{f}{n}", "eth0") for f in range(1, 6) for n in (1, 2)]
    steps[-1]["forgotten_by_their_switch"] = sum(known[m]["missed"] > 0 for m in idle)
    steps[-1]["ok"] &= steps[-1]["forgotten_by_their_switch"] == len(idle)

    # Killed without warning, then started again.
    os.killpg(watch.proc.pid, signal.SIGKILL)
    watch.proc.wait()
    watch.start()
    step(steps, watch, "killed and restarted, it neither forgets nor repeats", [])
    os.kill(watch.proc.pid, signal.SIGTERM)
    code = watch.proc.wait(timeout=20)
    steps.append({"step": "asked to stop, it stops cleanly", "expected": 0, "reported": code,
                  "ok": code == 0})


def outage(lab: Lab, watch: Watch, steps: list) -> None:
    watch.changes()
    ns("core", "ip", "link", "set", "dev", "fl3", "down")
    step(steps, watch, "cutting floor 3 off is one report, not one per computer",
         [("device_unreachable", "floor3", "10.50.0.13")], scans=4)
    ns("core", "ip", "link", "set", "dev", "fl3", "up")
    step(steps, watch, "and its return is one report",
         [("device_returned", "floor3", "")], scans=3)

    victim = mac_of("pc41", "eth0")
    ns("floor4", "ip", "link", "set", "dev", "p1", "down")
    thief = plug(lab, "thief", "floor2", "p3", "10.50.0.141")
    ns("gw", "ping", "-c1", "-W1", "10.50.0.141", check=False)
    step(steps, watch, "a computer taking the address of one that was unplugged",
         [("host_appeared", thief, "on floor2"),
          ("address_taken_over", "10.50.0.141", f"was {victim}"),
          ("host_disconnected", victim, "port down: floor4 p1")], scans=7)

    own = thief
    lab.helper("thief", "--announce", "eth0", own, own, "core-2", "10.50.0.141")
    step(steps, watch, "a computer starting to announce itself as a switch",
         [("finding_started", "floor2 p3", "unverified_infrastructure_claim")])


def unplug(lab: Lab, watch: Watch, steps: list) -> None:
    watch.changes()
    pc = mac_of("pc51", "eth0")
    # For a few seconds after traffic the router is re-checking its entry, and
    # would drop it. The case that matters is the settled one.
    end = time.monotonic() + 40
    while not any(pc in row and ("REACHABLE" in row or "STALE" in row)
                  for row in ns("gw", "ip", "neigh").splitlines()):
        if time.monotonic() > end:
            raise RuntimeError("the router never settled on the computer's address")
        time.sleep(0.5)
    ns("floor5", "ip", "link", "set", "dev", "p1", "down")
    step(steps, watch, "an unplugged computer is reported although the router remembers it",
         [("host_disconnected", pc, "port down: floor5 p1")], scans=7)
    remembered = pc in ns("gw", "ip", "neigh")
    steps[-1]["router_still_remembers_it"] = remembered
    steps[-1]["ok"] &= remembered       # otherwise this step did not test its claim
    ns("floor5", "ip", "link", "set", "dev", "p1", "up")
    ns("pc51", "ping", "-c1", "-W3", MGMT["gw"], check=False)
    step(steps, watch, "plugged in again, it is reported as back",
         [("host_returned", pc, "on floor5 p1")], scans=3)


PARTS = {"hosts": hosts, "outage": outage, "unplug": unplug}

if __name__ == "__main__":
    raise SystemExit(main())
