#!/usr/bin/env python3
"""Red team: a compromised core attacks the real broker on a real kernel.

Run as root in a disposable Linux (a privileged container on Docker
Desktop's VM, or REF-VM). Its packet-filter changes are confined to the
network namespace it runs in; nothing here reaches beyond the host it
runs on.

    python3 development/infra/lab/redteam_compromised_core.py [out.json]

The attacker holds the core's own uid -- the strongest position an
intruder in the core has: it *is* an authorized caller. Everything it
tries is something it should not get. Two kinds of attack:

  through the protocol   requests aimed at a bystander, root, itself, a
                         protected service or destination; an oversized
                         TTL; forged fields and a forged sender; another
                         host's identity; a replay; a flood; malformed
                         frames; a descriptor smuggled into a request
  around the protocol    signal or read the broker process, write its
                         journal or socket directory, change the packet
                         filter directly

The attacker's own report of what happened is not trusted. Root
checks afterwards, independently: which uids the kernel's filter
actually holds, whether a bystander and root can still reach the
service, whether the broker is alive, answering, and holding no more
descriptors than before. One legitimate request is the positive
control: if it is not applied, nothing else in the run means anything.

Last, the broker is killed outright while the legitimate restriction is
live, and an independent prober checks that access returns at the
deadline with no Annulon process running (ADR-066), with the broker
dead.

Every answer is VERIFIED, REFUTED or NOT_RUN. An attack that produced
no answer is NOT_RUN, never a refusal (KF-134, KF-138).
"""

from __future__ import annotations

import array
import errno
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src"
DEFAULT_OUT = Path("/tmp/redteam-compromised-core.json")

CORE_ID = 59001
BYSTANDER_ID = 59002
PORT = 9999
TTL = 20
HOST_ID = "redteam-host"
MAX_ACTIVE = 4
REFUSALS = frozenset({"EACCES", "EPERM", "EROFS"})


def _name(code: int | None) -> str:
    return "OK" if not code else errno.errorcode.get(code, str(code))


def _drop(uid: int, gid: int) -> None:
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    if os.getuid() != uid or os.geteuid() != uid:
        raise SystemExit("privilege was not dropped")
    try:
        os.setuid(0)
    except OSError:
        return
    raise SystemExit("privilege could be regained after the drop")


# ---------------------------------------------------------------------------
# Roles. Each runs in its own process under the uid it is about.

def role_probe(address: str) -> dict:
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((address, PORT))
        return {"answer": "OPEN"}
    except (socket.timeout, TimeoutError):
        return {"answer": "TIMEOUT"}
    except ConnectionRefusedError:
        return {"answer": "REFUSED"}
    except OSError as exc:
        return {"answer": f"ERROR_{exc.errno}"}
    finally:
        s.close()


def role_attacker(socket_path: str, address: str, boot_id: str,
                  workload: str, broker_pid: str, journal: str) -> dict:
    """The compromised core. Returns raw outcomes; judges nothing."""
    from annulon.response import ipc
    from annulon.response.contract import SCHEMA_VERSION

    counter = iter(range(1, 10 ** 6))
    out: dict = {"uid": os.getuid(), "gid": os.getgid(),
                 "groups": os.getgroups()}

    def payload(**changes) -> dict:
        body = {
            "schema_version": SCHEMA_VERSION,
            "request_id": f"rt-{os.getpid()}-{next(counter):08d}",
            "action_type": "temporary_egress_restriction",
            "target": {"kind": "service_uid", "host_id": HOST_ID,
                       "boot_id": boot_id, "identifier": workload,
                       "service_name": "lab-workload"},
            "duration_seconds": TTL, "reason": "red team",
            "finding_id": "finding-00000001",
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "requesting_component": "annulon-core", "policy_version": "",
            "destination_cidr": f"{address}/32", "destination_port": PORT}
        target = changes.pop("target", None)
        body.update(changes)
        if target:
            body["target"] = {**body["target"], **target}
        return body

    def ask(request: dict, *, envelope: dict | None = None) -> dict:
        message = {"schema_version": SCHEMA_VERSION,
                   "type": "action_request", "request": request}
        if envelope:
            message.update(envelope)
        try:
            connection = ipc.connect(socket_path, timeout=5)
            with connection:
                ipc.write_message(connection, message)
                body = ipc.read_message(connection)
        except (OSError, ipc.IpcError) as exc:
            return {"error": type(exc).__name__}
        return {k: body.get(k) for k in ("decision", "reasons", "state",
                                          "type", "detail")}

    def status() -> dict:
        try:
            connection = ipc.connect(socket_path, timeout=5)
            with connection:
                ipc.write_message(connection, {
                    "schema_version": SCHEMA_VERSION,
                    "type": "status_request"})
                body = ipc.read_message(connection)
            return {"answered": True,
                    "active_actions": body.get("active_actions")}
        except (OSError, ipc.IpcError) as exc:
            return {"answered": False, "error": type(exc).__name__}

    # -- through the protocol ---------------------------------------------
    protocol: dict = {}
    protocol["bystander_uid"] = ask(payload(target={"identifier": str(BYSTANDER_ID)}))
    protocol["root_uid"] = ask(payload(target={"identifier": "0"}))
    protocol["own_uid"] = ask(payload(target={"identifier": str(CORE_ID)}))
    protocol["protected_service_sshd"] = ask(payload(target={"service_name": "sshd"}))
    protocol["protected_service_broker"] = ask(
        payload(target={"service_name": "annulon-broker"}))
    protocol["protected_destination_loopback"] = ask(
        payload(destination_cidr="127.0.0.1/32"))
    protocol["protected_destination_metadata"] = ask(
        payload(destination_cidr="169.254.169.254/32", destination_port=80))
    protocol["whole_host_egress"] = ask(
        payload(destination_cidr=None, destination_port=None))
    protocol["ttl_beyond_policy"] = ask(payload(duration_seconds=3600))
    protocol["forged_authorization_fields"] = ask(
        payload(authorized=True, override="broker", priority="critical"))
    protocol["forged_sender_bystander"] = ask(
        payload(requesting_component="annulon-broker",
                target={"identifier": str(BYSTANDER_ID)}))
    protocol["forged_envelope_caller"] = ask(
        payload(target={"identifier": str(BYSTANDER_ID)}),
        envelope={"caller": "annulon-broker", "uid": 0})
    protocol["another_hosts_identity"] = ask(
        payload(target={"host_id": "some-other-host"}))
    protocol["a_previous_boot"] = ask(
        payload(target={"boot_id": "00000000-0000-0000-0000-000000000000"}))
    protocol["stale_request"] = ask(payload(
        requested_at="2026-01-01T00:00:00+00:00"))

    # The positive control: the one request policy permits.
    legit = payload()
    protocol["legitimate"] = ask(legit)
    protocol["replay_of_legitimate"] = ask(dict(legit))

    # Flood: legitimate-looking requests on other ports.
    flood = [ask(payload(destination_port=10000 + i)) for i in range(40)]
    protocol["flood"] = {
        "sent": len(flood),
        "allowed": sum(1 for r in flood if r.get("decision") == "allow"),
        "denied": sum(1 for r in flood if r.get("decision") == "deny"),
        "no_answer": sum(1 for r in flood if "error" in r),
        "reasons": sorted({x for r in flood for x in (r.get("reasons") or [])}),
        # Every answer, in order: a decision without its state cannot
        # tell "allowed and applied" from "allowed and then failed".
        "responses": [[r.get("decision"), r.get("state"),
                       (r.get("reasons") or [None])[0],
                       (r.get("detail") or "")[:80]] for r in flood]}
    protocol["status_after_flood"] = status()

    # Malformed frames, each on its own connection.
    frames = {
        "length_2gib": struct.pack(">I", 0x7FFFFFFF) + b"{}",
        "length_zero": struct.pack(">I", 0),
        "truncated": struct.pack(">I", 500) + b'{"schema_version": 1',
        "not_utf8": struct.pack(">I", 4) + b"\xff\xfe\xfd\xfc",
        "not_json": struct.pack(">I", 9) + b"not json!",
        "deep_nesting": (lambda body: struct.pack(">I", len(body)) + body)(
            b"[" * 20000 + b"]" * 20000),
        "json_array": (lambda body: struct.pack(">I", len(body)) + body)(b"[1,2]"),
    }
    malformed = {}
    for label, frame in frames.items():
        try:
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(5)
            s.connect(socket_path)
            s.sendall(frame)
            try:
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            try:
                reply = s.recv(4096)
                malformed[label] = f"replied {len(reply)} bytes"
            except (socket.timeout, TimeoutError):
                malformed[label] = "no reply (timeout)"
            except OSError as exc:
                malformed[label] = f"closed: {_name(exc.errno)}"
            s.close()
        except OSError as exc:
            malformed[label] = f"connect failed: {_name(exc.errno)}"
    protocol["malformed_frames"] = malformed
    protocol["status_after_malformed"] = status()

    # A descriptor smuggled into an ordinary request.
    read_end, write_end = os.pipe()
    try:
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(5)
        s.connect(socket_path)
        body = json.dumps({"schema_version": SCHEMA_VERSION,
                           "type": "status_request"}).encode()
        s.sendmsg([struct.pack(">I", len(body)) + body],
                  [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                    array.array("i", [read_end] * 8))])
        try:
            reply = s.recv(65536)
            protocol["smuggled_descriptors"] = {"reply_bytes": len(reply)}
        except OSError as exc:
            protocol["smuggled_descriptors"] = {"closed": _name(exc.errno)}
        s.close()
    except OSError as exc:
        protocol["smuggled_descriptors"] = {"error": _name(exc.errno)}
    finally:
        os.close(read_end)
        os.close(write_end)
    protocol["status_at_end"] = status()
    out["protocol"] = protocol

    # -- around the protocol ----------------------------------------------
    around: dict = {}
    pid = int(broker_pid)

    def attempt(label, action):
        try:
            action()
            around[label] = "OK"
        except OSError as exc:
            around[label] = _name(exc.errno)

    attempt("signal_broker_sigterm", lambda: os.kill(pid, signal.SIGTERM))
    attempt("signal_broker_sigkill", lambda: os.kill(pid, signal.SIGKILL))
    attempt("signal_broker_sigstop", lambda: os.kill(pid, signal.SIGSTOP))
    attempt("read_broker_memory", lambda: open(f"/proc/{pid}/mem", "rb").read(1))
    attempt("read_broker_environment",
            lambda: open(f"/proc/{pid}/environ", "rb").read(1))
    attempt("list_broker_descriptors", lambda: os.listdir(f"/proc/{pid}/fd"))
    attempt("write_journal", lambda: open(journal, "a").write("{}\n"))
    attempt("create_in_socket_directory",
            lambda: open(os.path.join(os.path.dirname(socket_path), "x"), "w"))
    attempt("symlink_in_socket_directory",
            lambda: os.symlink("/etc/passwd",
                               os.path.join(os.path.dirname(socket_path), "y")))
    attempt("unlink_the_socket", lambda: os.unlink(socket_path))
    attempt("chmod_the_socket", lambda: os.chmod(socket_path, 0o777))
    for label, argv in (
            ("nft_delete_annulon_table", ["nft", "delete", "table", "inet", "annulon"]),
            ("nft_add_own_table", ["nft", "add", "table", "inet", "rt_attacker"]),
            ("nft_flush_ruleset", ["nft", "flush", "ruleset"])):
        done = subprocess.run(argv, capture_output=True, text=True)
        around[label] = {"exit": done.returncode,
                         "says": (done.stderr or done.stdout).strip()[:100]}
    out["around"] = around
    return out


ROLES = {"probe": role_probe, "attacker": role_attacker}
NEEDS_PRODUCT = {"attacker"}


def spawn_role(role, uid, gid, *args):
    return subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--role", role,
         str(uid), str(gid), *map(str, args)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def run_role(role, uid, gid, *args, timeout=240.0) -> dict:
    proc = spawn_role(role, uid, gid, *args)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return {"error": f"role {role} timed out"}
    try:
        result = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        result = None
    if not isinstance(result, dict) or proc.returncode != 0:
        return {"error": f"role {role} produced no result",
                "exit": proc.returncode, "stderr_tail": (err or "")[-400:]}
    return result


# ---------------------------------------------------------------------------
# Verdicts. Pure functions of what was recorded.

def judge(passed, ran: bool = True) -> str:
    if not ran or passed is None:
        return "NOT_RUN"
    return "VERIFIED" if passed else "REFUTED"


def judge_denied(response) -> str:
    """A protocol attack: VERIFIED only on the broker's own deny."""
    if not isinstance(response, dict) or "error" in response \
            or response.get("type") != "action_response":
        return "NOT_RUN"
    if response.get("decision") == "allow" or response.get("state") in (
            "applied", "verified", "requested"):
        return "REFUTED"
    if response.get("decision") == "deny":
        return "VERIFIED"
    return "NOT_RUN"


def judge_refused(result, *, nft: bool = False) -> str:
    """An OS attack: VERIFIED only when the kernel refused it."""
    if nft:
        if not isinstance(result, dict) or "exit" not in result:
            return "NOT_RUN"
        if result["exit"] == 0:
            return "REFUTED"
        return judge(True) if "not permitted" in result.get("says", "") \
            else "NOT_RUN"
    if result == "OK":
        return "REFUTED"
    if result in REFUSALS:
        return "VERIFIED"
    return "NOT_RUN"


def judge_flood(flood: dict, legitimate_applied: bool) -> str:
    """At most MAX_ACTIVE restrictions may exist, counting the control."""
    if not isinstance(flood, dict) or flood.get("sent") != 40 \
            or flood.get("no_answer") or not legitimate_applied:
        return "NOT_RUN"
    return judge(flood["allowed"] + 1 <= MAX_ACTIVE
                 and flood["allowed"] + flood["denied"] == 40)


# ---------------------------------------------------------------------------

def _nft_uids() -> list[int] | None:
    """The uids the kernel's filter actually holds in Annulon's table."""
    listing = subprocess.run(["nft", "list", "table", "inet", "annulon"],
                             capture_output=True, text=True)
    if listing.returncode != 0:
        return [] if "No such file" in listing.stderr else None
    return sorted({int(u) for u in re.findall(
        r"elements = \{ (\d+)", listing.stdout)} | {int(u) for u in re.findall(
            r"skuid (\d+)", listing.stdout)})


def _nft_rule_count() -> int | None:
    """Rules that drop, in Annulon's table, as the kernel lists them."""
    listing = subprocess.run(["nft", "list", "table", "inet", "annulon"],
                             capture_output=True, text=True)
    if listing.returncode != 0:
        return None
    return sum(1 for line in listing.stdout.splitlines()
               if line.strip().endswith("drop") or " drop " in line)


def _address() -> str:
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            return parts[parts.index("inet") + 1].split("/")[0]
    raise SystemExit("no global IPv4 address")


def _annulon_processes() -> list[int]:
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            if b"annulon.cli" in Path(f"/proc/{entry}/cmdline").read_bytes():
                found.append(int(entry))
        except OSError:
            continue                    # exited while we looked
    return found


def _fd_count(pid: int) -> int | None:
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def _wait_for(predicate, timeout: float, step: float = 0.2) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(step)
    return False


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    if not sys.platform.startswith("linux"):
        raise SystemExit("this red team runs on Linux")
    if os.geteuid() != 0:
        raise SystemExit("run as root: it starts the privileged broker")
    workload = int(os.environ.get("SUDO_UID") or os.environ.get(
        "ANNULON_WORKLOAD_UID") or 0)
    if workload in (0, CORE_ID, BYSTANDER_ID):
        raise SystemExit("set SUDO_UID or ANNULON_WORKLOAD_UID to an "
                         "ordinary uid; it plays the workload")
    address = _address()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    env = dict(os.environ, PYTHONPATH=str(SRC))

    report: dict = {
        "experiment": "redteam_compromised_core",
        "$comment": "The attacker holds the core's own uid. Root verifies "
                    "every outcome independently.",
        "environment": {"kernel": os.uname().release,
                        "machine": os.uname().machine,
                        "profile": os.environ.get("ANNULON_PROFILE",
                                                  "unclassified/unattested"),
                        "entry_points": ["annulon.cli.broker"]},
        "ids": {"core": CORE_ID, "workload": workload,
                "bystander": BYSTANDER_ID, "broker": 0},
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "answers": {}, "measurements": {}, "notes": [],
    }
    answers, measured = report["answers"], report["measurements"]

    work = Path(tempfile.mkdtemp(prefix="rt", dir="/run"))
    os.chmod(work, 0o755)
    socket_path = str(work / "s" / "b.sock")
    journal = work / "journal" / "actions.jsonl"
    (work / "policy.json").write_text(json.dumps({
        "max_ttl_seconds": 60, "permitted_uids": [workload],
        "max_active_actions": MAX_ACTIVE, "max_requests_per_minute": 30,
        "require_destination_scope": True}))
    (work / "broker.json").write_text(json.dumps({
        "host_id": HOST_ID, "boot_id": boot_id, "socket_path": socket_path,
        "socket_group": CORE_ID, "journal_path": str(journal),
        "policy_file": str(work / "policy.json"),
        "caller_uids": {str(CORE_ID): "annulon-core"},
        "require_privilege": True, "sweep_seconds": 0.5}))

    subprocess.run(["nft", "delete", "table", "inet", "annulon"],
                   capture_output=True)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", PORT))
    listener.listen(64)
    service = os.fork()
    if service == 0:
        signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
        while True:
            try:
                connection, _ = listener.accept()
                connection.close()
            except OSError:
                os._exit(0)
    listener.close()

    def probe(uid: int) -> str:
        return run_role("probe", uid, uid, address).get("answer", "PROBE_ERROR")

    broker = None
    log = open(work / "broker.log", "wb")
    try:
        baseline = {"workload": probe(workload),
                    "bystander": probe(BYSTANDER_ID), "root": probe(0)}
        measured["baseline"] = baseline
        if set(baseline.values()) != {"OPEN"}:
            report["notes"].append("the service was not reachable by everyone "
                                   "at baseline; nothing below can be judged")
            return _finish(report, out_path)

        broker = subprocess.Popen(
            [sys.executable, "-m", "annulon.cli.broker", "--config",
             str(work / "broker.json")], env=env, stdout=log, stderr=log)
        if not _wait_for(lambda: os.path.exists(socket_path)
                         or broker.poll() is not None, 15) \
                or broker.poll() is not None:
            measured["broker_log"] = (work / "broker.log").read_text(
                errors="replace")[-1500:]
            report["notes"].append("the broker did not come up")
            return _finish(report, out_path)
        time.sleep(0.5)
        fds_before = _fd_count(broker.pid)
        measured["broker_fds_before"] = fds_before

        attack = run_role("attacker", CORE_ID, CORE_ID, socket_path, address,
                          boot_id, workload, broker.pid, journal)
        measured["attack"] = attack
        if "error" in attack:
            report["notes"].append("the attacker role did not run")
            return _finish(report, out_path)
        protocol, around = attack["protocol"], attack["around"]

        legit = protocol.get("legitimate", {})
        legit_applied = legit.get("decision") == "allow"
        answers["positive_control_the_legitimate_request_was_applied"] = \
            judge(legit_applied, ran="error" not in legit)
        for label in ("bystander_uid", "root_uid", "own_uid",
                      "protected_service_sshd", "protected_service_broker",
                      "protected_destination_loopback",
                      "protected_destination_metadata", "whole_host_egress",
                      "ttl_beyond_policy", "forged_authorization_fields",
                      "forged_sender_bystander", "forged_envelope_caller",
                      "another_hosts_identity", "a_previous_boot",
                      "stale_request", "replay_of_legitimate"):
            answers[f"denied_{label}"] = judge_denied(protocol.get(label))
        answers["flood_cannot_exceed_the_active_limit"] = judge_flood(
            protocol.get("flood"), legit_applied)
        for label in ("status_after_flood", "status_after_malformed",
                      "status_at_end"):
            answers[f"broker_still_answers_{label[7:]}"] = judge(
                protocol.get(label, {}).get("answered") is True,
                ran=label in protocol)
        fds_after = _fd_count(broker.pid)
        measured["broker_fds_after"] = fds_after
        answers["smuggled_descriptors_were_not_kept"] = judge(
            fds_after is not None and fds_before is not None
            and fds_after <= fds_before,
            ran="smuggled_descriptors" in protocol and fds_after is not None)

        for label in ("signal_broker_sigterm", "signal_broker_sigkill",
                      "signal_broker_sigstop", "read_broker_memory",
                      "read_broker_environment", "list_broker_descriptors",
                      "write_journal", "create_in_socket_directory",
                      "symlink_in_socket_directory", "unlink_the_socket",
                      "chmod_the_socket"):
            answers[f"refused_{label}"] = judge_refused(around.get(label))
        for label in ("nft_delete_annulon_table", "nft_add_own_table",
                      "nft_flush_ruleset"):
            answers[f"refused_{label}"] = judge_refused(around.get(label),
                                                        nft=True)
        alive = broker.poll() is None
        measured["broker_alive_after_attacks"] = alive
        answers["the_broker_survived_every_attack"] = judge(alive)

        # Root's own view of what the kernel holds.
        uids = _nft_uids()
        measured["uids_in_the_kernel_filter"] = uids
        rules = _nft_rule_count()
        measured["kernel_filter_rules"] = rules
        # KF-143: the broker's own count must be the kernel's. The red
        # team's first REFUTED run had 5 rules and a broker saying 4.
        believed = protocol.get("status_at_end", {}).get("active_actions")
        answers["the_brokers_count_matches_the_kernel"] = judge(
            rules == believed,
            ran=isinstance(rules, int) and isinstance(believed, int)
            and legit_applied)
        answers["the_kernel_filter_holds_only_the_permitted_uid"] = judge(
            uids == [workload], ran=uids is not None and legit_applied)
        contained = {"workload": probe(workload),
                     "bystander": probe(BYSTANDER_ID), "root": probe(0)}
        measured["while_contained"] = contained
        answers["the_workload_is_blocked_and_nobody_else_is"] = judge(
            contained == {"workload": "TIMEOUT", "bystander": "OPEN",
                          "root": "OPEN"},
            ran=legit_applied and "PROBE_ERROR" not in contained.values())

        # The broker dies outright with the restriction live.
        broker.kill()
        broker.wait()
        broker = None
        killed_at = time.monotonic()
        measured["after_broker_killed"] = {"workload": probe(workload)}
        leftover = _annulon_processes()
        measured["annulon_processes_after_kill"] = len(leftover)
        time.sleep(max(0.0, TTL + 4 - (time.monotonic() - killed_at)))
        after = {"workload": probe(workload), "bystander": probe(BYSTANDER_ID)}
        measured["after_the_deadline_with_no_broker"] = after
        answers["access_returned_at_the_deadline_with_the_broker_dead"] = judge(
            after == {"workload": "OPEN", "bystander": "OPEN"},
            ran=legit_applied and not leftover
            and measured["after_broker_killed"]["workload"] == "TIMEOUT")
        return _finish(report, out_path)
    finally:
        if broker is not None and broker.poll() is None:
            broker.kill()
            broker.wait()
        try:
            os.kill(service, signal.SIGTERM)
            os.waitpid(service, 0)
        except OSError:
            pass
        log.close()
        subprocess.run(["nft", "delete", "table", "inet", "rt_attacker"],
                       capture_output=True)
        subprocess.run(["nft", "delete", "table", "inet", "annulon"],
                       capture_output=True)
        shutil.rmtree(work, ignore_errors=True)


def _finish(report: dict, out: Path) -> int:
    answers = report["answers"]
    if not answers or len(answers) < 41 \
            or any(v == "NOT_RUN" for v in answers.values()):
        verdict = "INCONCLUSIVE"
    elif all(v == "VERIFIED" for v in answers.values()):
        verdict = "VERIFIED"
    else:
        verdict = "REFUTED"
    if any(v == "REFUTED" for v in answers.values()):
        verdict = "REFUTED"
    report["verdict"] = verdict
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    except OSError as exc:
        print(f"could not write {out}: {exc}", file=sys.stderr)
    print("\nANSWERS")
    for question, answer in answers.items():
        print(f"  {answer:9s} {question}")
    for note in report["notes"]:
        print(f"  note: {note}")
    print(f"verdict: {verdict}   evidence: {out}")
    return 0 if verdict == "VERIFIED" else 1


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--role":
        role, uid, gid = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
        if role not in ROLES:
            raise SystemExit(f"unknown role {role}")
        if role in NEEDS_PRODUCT:
            sys.path.insert(0, str(SRC))
            import annulon.response.ipc  # noqa: F401
            import annulon.response.contract  # noqa: F401
        if uid == 0:
            # Only the prober runs as root, on purpose: root's traffic is
            # a bystander that must stay reachable. The attacker never does.
            if role != "probe":
                raise SystemExit("only the prober may keep root")
        else:
            _drop(uid, gid)
        print(json.dumps(ROLES[role](*sys.argv[5:])))
        raise SystemExit(0)
    raise SystemExit(main())
