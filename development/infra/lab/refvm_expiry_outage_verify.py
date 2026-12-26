#!/usr/bin/env python3
"""Does a restriction end on time when nothing of ours is running? (ADR-066)

    sudo python3 development/infra/lab/refvm_expiry_outage_verify.py [evidence.json]

**Platform: Linux, as root, real nftables.** Refuses to run elsewhere.

The claim under test is KF-136's fix: a restriction's deadline is held
by the kernel, so it ends even if the broker is down past the deadline.
The strongest form of "the broker is down" is that no Annulon process
exists at all, so that is what this does:

  treatment   A child process applies a restriction with the product's
              own ``NftablesEnforcer`` and **exits**. Nothing of Annulon's
              is running from then on. An independent prober watches the
              traffic across the deadline.
  control     The same, with the rule written the way the backend wrote
              it before ADR-066 -- a literal uid match, the deadline only
              in a comment. With nothing running, that restriction must
              NOT end. If it does, this experiment cannot tell the two
              mechanisms apart and its treatment result means nothing.

The prober never consults Annulon. The bystander (another uid, same
address and port, same moment) is the control that the service is up,
without which a timeout would prove nothing.

Afterwards a fresh process uses the product to tidy the inert rule and
set the kernel left, and the table must end as it began.
"""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src"
sys.path.insert(0, str(SRC))

LIFETIME = 8          # seconds the restriction is granted
PORT = 9995
ACTION = "req-0e0e0e0e0e0e"
CONTROL_ACTION = "req-0c0c0c0c0c0c"


def probe(uid: int, address: str) -> str:
    """OPEN | TIMEOUT | REFUSED | ERROR_<n> | PROBE_ERROR, as another uid."""
    code = (
        "import socket\n"
        "s=socket.socket(); s.settimeout(1.5)\n"
        "try:\n"
        f"    s.connect(({address!r},{PORT})); print('OPEN')\n"
        "except (socket.timeout, TimeoutError): print('TIMEOUT')\n"
        "except ConnectionRefusedError: print('REFUSED')\n"
        "except OSError as e: print('ERROR_%s' % e.errno)\n")
    try:
        out = subprocess.run(
            ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
             sys.executable, "-c", code],
            capture_output=True, text=True, timeout=6).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return "PROBE_ERROR"
    return out if out in ("OPEN", "TIMEOUT", "REFUSED") \
        or out.startswith("ERROR_") else "PROBE_ERROR"


def nft_json(commands: list[dict]) -> None:
    subprocess.run(["nft", "-j", "-f", "-"], check=True, text=True,
                   input=json.dumps({"nftables": commands}),
                   capture_output=True)


def table_listing() -> list:
    done = subprocess.run(["nft", "-j", "list", "table", "inet", "annulon"],
                          capture_output=True, text=True)
    if done.returncode != 0:
        return []
    return [item for item in json.loads(done.stdout).get("nftables", [])
            if "metainfo" not in item]


def annulon_processes() -> list[str]:
    """Anything running that could be removing rules for us."""
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            command = Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        text = command.replace(b"\0", b" ").decode(errors="replace")
        if "annulon.cli" in text or "annulon-broker" in text \
                or "annulon-agent" in text:
            found.append(text.strip()[:80])
    return found


APPLY_CHILD = """
import sys
sys.path.insert(0, {src!r})
from datetime import datetime, timedelta, timezone
from annulon.response.contract import ActionRequest, ActionType, Target, TargetKind
from annulon.response.nftables import NftablesEnforcer
now = datetime.now(timezone.utc)
request = ActionRequest(
    request_id={action!r},
    action_type=ActionType.TEMPORARY_EGRESS_RESTRICTION,
    target=Target(TargetKind.SERVICE_UID, "lab", "lab", {uid!r}, "lab-workload"),
    duration=timedelta(seconds={lifetime}), reason="ADR-066 outage run",
    finding_id="finding-00000001", requested_at=now,
    requesting_component="annulon-core",
    destination_cidr={cidr!r}, destination_port={port})
result = NftablesEnforcer().apply(
    request, expires_at=now + timedelta(seconds={lifetime}))
print(result.outcome.value, "|", result.detail)
"""

RELEASE_CHILD = """
import sys
sys.path.insert(0, {src!r})
from annulon.response.journal import OwnedResource
from annulon.response.nftables import NftablesEnforcer
backend = NftablesEnforcer()
state = backend.inspect_state()
print("ended_in_kernel", state["ended_in_kernel"])
for resource in backend.reconcile():
    print(backend.release(resource).outcome.value)
"""


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if not sys.platform.startswith("linux"):
        raise SystemExit("this experiment needs a Linux kernel with nftables")
    if os.geteuid() != 0:
        raise SystemExit("run as root: it installs packet-filter rules")
    workload_uid = int(os.environ.get("SUDO_UID") or 1000)
    if workload_uid == 0:
        raise SystemExit("needs a non-root workload uid (run through sudo)")
    address = subprocess.run(
        "ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 "
        "| head -1", shell=True, capture_output=True, text=True).stdout.strip()
    report: dict = {
        "experiment": "refvm_expiry_outage_verify", "adr": "ADR-066",
        "kernel": platform.release(), "machine": platform.machine(),
        "nft": subprocess.run(["nft", "--version"], capture_output=True,
                              text=True).stdout.strip(),
        "address": address, "port": PORT, "lifetime_seconds": LIFETIME,
        "workload_uid": workload_uid,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "treatment": {}, "control": {}, "answers": {},
    }
    subprocess.run(["nft", "delete", "table", "inet", "annulon"],
                   capture_output=True)

    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen(64)

    def serve():
        while True:
            try:
                connection, _ = server.accept()
                connection.close()
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()

    def reading() -> dict:
        return {"workload": probe(workload_uid, address),
                "bystander": probe(0, address)}

    def watch(until: float) -> list[dict]:
        samples = []
        start = time.monotonic()
        while time.monotonic() - start < until:
            sample = reading()
            sample["t"] = round(time.monotonic() - start, 1)
            samples.append(sample)
            time.sleep(1.0)
        return samples

    try:
        # ---------------- treatment: the product's backend ----------------
        t = report["treatment"]
        t["baseline"] = reading()
        child = subprocess.run(
            [sys.executable, "-c", APPLY_CHILD.format(
                src=str(SRC), action=ACTION, uid=str(workload_uid),
                lifetime=LIFETIME, cidr=f"{address}/32", port=PORT)],
            capture_output=True, text=True)
        t["apply"] = (child.stdout.strip() or child.stderr.strip()[-300:])
        t["annulon_processes_after_apply"] = annulon_processes()
        t["during"] = reading()
        t["samples"] = watch(LIFETIME + 6)
        t["after_deadline"] = reading()
        t["table_after_deadline"] = table_listing()
        t["annulon_processes_at_end"] = annulon_processes()

        # ---------------- tidy, using the product in a new process --------
        tidy = subprocess.run(
            [sys.executable, "-c", RELEASE_CHILD.format(src=str(SRC))],
            capture_output=True, text=True)
        t["tidy"] = (tidy.stdout.strip() or tidy.stderr.strip()[-300:])
        t["table_after_tidy"] = [
            item for item in table_listing()
            if "rule" in item or "set" in item]

        # ---------------- control: the mechanism this replaces ------------
        c = report["control"]
        deadline = int(time.time()) + LIFETIME
        nft_json([
            {"add": {"table": {"family": "inet", "name": "annulon"}}},
            {"add": {"chain": {"family": "inet", "table": "annulon",
                               "name": "egress", "type": "filter",
                               "hook": "output", "prio": 0,
                               "policy": "accept"}}},
            {"add": {"rule": {
                "family": "inet", "table": "annulon", "chain": "egress",
                "comment": f"annulon;v=1;a={CONTROL_ACTION};"
                           f"u={workload_uid};x={deadline}",
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "skuid"}},
                               "right": workload_uid}},
                    {"match": {"op": "==", "left": {"payload": {
                        "protocol": "ip", "field": "daddr"}},
                        "right": address}},
                    {"match": {"op": "==", "left": {"payload": {
                        "protocol": "tcp", "field": "dport"}}, "right": PORT}},
                    {"drop": None}]}}}])
        c["during"] = reading()
        c["samples"] = watch(LIFETIME + 6)
        c["after_deadline"] = reading()
        c["annulon_processes_at_end"] = annulon_processes()
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "annulon"],
                       capture_output=True)
        report["after_cleanup"] = reading()
        server.close()

    t, c, answers = report["treatment"], report["control"], report["answers"]
    up = {"workload": "OPEN", "bystander": "OPEN"}
    blocked = {"workload": "TIMEOUT", "bystander": "OPEN"}
    answers["the_service_was_reachable_before"] = t["baseline"] == up
    answers["the_restriction_took_effect_and_was_scoped"] = \
        t["during"] == blocked and t["apply"].startswith("applied")
    answers["no_annulon_process_existed_across_the_deadline"] = \
        t["annulon_processes_after_apply"] == [] \
        and t["annulon_processes_at_end"] == []
    answers["access_returned_after_the_deadline_with_nothing_running"] = \
        t["after_deadline"] == up
    ends = [s["t"] for s in t["samples"] if s["workload"] == "OPEN"]
    report["treatment"]["first_open_sample_at_seconds"] = ends[0] if ends else None
    answers["it_did_not_end_early"] = bool(ends) and all(
        s["workload"] == "TIMEOUT" for s in t["samples"]
        if s["t"] < LIFETIME - 3)
    answers["the_product_tidied_what_the_kernel_left"] = \
        t["table_after_tidy"] == [] and "released" in t["tidy"]
    answers["control_the_old_mechanism_did_not_end_by_itself"] = \
        c["during"] == blocked and c["after_deadline"] == blocked \
        and c["annulon_processes_at_end"] == []
    answers["the_host_was_left_reachable"] = report["after_cleanup"] == up
    probes = json.dumps(report)
    answers["no_probe_failed_to_answer"] = "PROBE_ERROR" not in probes
    report["verdict"] = ("VERIFIED" if all(answers.values()) else
                         "INCONCLUSIVE" if not answers[
                             "no_probe_failed_to_answer"] else "REFUTED")
    text = json.dumps(report, indent=2, sort_keys=True)
    if out is not None:
        out.write_text(text + "\n")
    for question, answer in answers.items():
        print(f"  {'yes' if answer else 'NO ':3s} {question}")
    print(f"treatment samples: "
          f"{[(s['t'], s['workload'][0]) for s in t['samples']]}")
    print(f"control samples:   "
          f"{[(s['t'], s['workload'][0]) for s in c['samples']]}")
    print(f"verdict: {report['verdict']}")
    return 0 if report["verdict"] == "VERIFIED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
