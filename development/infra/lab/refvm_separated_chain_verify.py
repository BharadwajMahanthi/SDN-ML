#!/usr/bin/env python3
"""DETECT -> DECIDE -> CONTAIN -> RECOVER with the core holding no privilege.

Run as root inside REF-VM:

    sudo python3 development/infra/lab/refvm_separated_chain_verify.py [out.json]

Replaces ``refvm_chain_verify.sh``, which started the agent and the
broker from one root shell and so said nothing about the boundary
between them (KF-132). Here the broker is root and the agent is a uid
with no capability, no supplementary group but the socket's, and no
entry in any privileged file. ADR-067 is what makes that possible; this
script tries to show it is not true.

What it tries to break, each answered VERIFIED, REFUTED or NOT_RUN:

  A. the core's uid can reach kernel tracing or the packet filter by
     itself                                            (must be refused)
  B. the agent as shipped before ADR-067 runs unprivileged      (it must
     not: that path needs root, and must say so)
  C. a uid the broker was not told about gets the descriptor   (refused
     by the broker inside the socket's group, by the filesystem outside)
  D. the agent, once running, holds a capability or a root id
  E. the chain does not work with an unprivileged core: the workload is
     not contained, or a bystander is, or access does not return
  F. the agent could not account for loss (its liveness would not be
     HEALTHY: that status needs loss counters from the broker)
  G. stopping leaves a trace instance or a packet-filter rule behind
  H. a broker killed outright leaves a buffer whose old events the next
     broker hands to the core as if they were new

Independence rules, kept from the script this replaces: the harness
never tells the detector anything, and the prober never asks Annulon
anything. A role that did not produce an answer is NOT_RUN -- never a
refusal (KF-134, KF-138).
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src"
DEFAULT_OUT = Path("/tmp/refvm-separated-chain-evidence.json")

CORE_ID = 59001          # uid and gid of the core; assigned to nothing
BYSTANDER_ID = 59002     # must stay reachable while the workload is not
STRANGER_ID = 59003      # a uid the broker's configuration never names
PORT = 9999
TTL = 20
INSTANCE = Path("/sys/kernel/tracing/instances/annulon_net")
TABLE = "annulon"
REFUSALS = frozenset({"EACCES", "EPERM"})


def _name(code: int | None) -> str:
    return "OK" if not code else errno.errorcode.get(code, str(code))


def _drop(uid: int, gid: int, groups: list[int]) -> None:
    os.setgroups(groups)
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
    """Open one TCP connection and say what happened. Asks Annulon nothing."""
    s = socket.socket()
    s.settimeout(1.5)
    me = {"pid": os.getpid()}
    try:
        s.connect((address, PORT))
        return dict(me, answer="OPEN")
    except (socket.timeout, TimeoutError):
        return dict(me, answer="TIMEOUT")
    except ConnectionRefusedError:
        return dict(me, answer="REFUSED")
    except OSError as exc:
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            return dict(me, answer="UNREACHABLE")
        return dict(me, answer=f"ERROR_{exc.errno}")
    finally:
        s.close()


def role_reader(socket_path: str, seconds: str) -> dict:
    """The core's uid: take a descriptor and report which pids appear on
    it within ``seconds``. Makes no connection of its own."""
    import re
    import select
    from annulon.response.client import BrokerClient, TelemetryRefused
    try:
        grant = BrokerClient(socket_path).request_telemetry_descriptor(
            "tracefs_network")
    except TelemetryRefused as exc:
        return {"descriptor": exc.reason}
    data = b""
    end = time.monotonic() + float(seconds)
    while time.monotonic() < end:
        ready, _, _ = select.select([grant.descriptor], [], [], 0.2)
        if ready:
            try:
                data += os.read(grant.descriptor, 1 << 16)
            except BlockingIOError:
                continue
    os.close(grant.descriptor)
    pids = sorted({int(m) for m in re.findall(
        rb"-(\d+)\s+\[\d+\]", data)})
    return {"descriptor": "GRANTED", "bytes": len(data),
            "lines": data.count(b"\n"), "pids": pids[:4096]}


def role_workload(address: str) -> dict:
    """The thing being modelled: a service that connects where it may
    not, and keeps running."""
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((address, PORT))
        result = "connected"
    except (socket.timeout, TimeoutError):
        result = "timeout"
    except OSError as exc:
        result = _name(exc.errno)
    time.sleep(2.0)
    s.close()
    return {"result": result}


def role_controls() -> dict:
    """What the core's uid can do with no help. Everything must fail."""
    out: dict = {"uid": os.getuid(), "groups": os.getgroups()}

    def attempt(label, action):
        try:
            action()
            out[label] = "OK"
        except OSError as exc:
            out[label] = _name(exc.errno)

    attempt("open_trace_pipe", lambda: os.close(
        os.open(str(INSTANCE / "trace_pipe"), os.O_RDONLY)))
    attempt("list_tracing", lambda: os.listdir("/sys/kernel/tracing"))
    attempt("read_loss_counters", lambda: (
        INSTANCE / "per_cpu" / "cpu0" / "stats").read_text())
    attempt("disable_an_event", lambda: (
        INSTANCE / "events" / "sock" / "inet_sock_set_state"
        / "enable").write_text("0"))
    attempt("create_an_instance", lambda: os.mkdir(
        "/sys/kernel/tracing/instances/annulon_stranger"))
    # The packet filter, by the same tool the broker's backend uses.
    done = subprocess.run(
        ["nft", "add", "table", "inet", "annulon_core_probe"],
        capture_output=True, text=True)
    out["nft_add_table_exit"] = done.returncode
    out["nft_add_table_says"] = (done.stderr or done.stdout).strip()[:120]
    return out


def role_stranger(socket_path: str) -> dict:
    from annulon.response.client import BrokerClient, TelemetryRefused
    out: dict = {"uid": os.getuid(), "gid": os.getgid()}
    probe = socket.socket(socket.AF_UNIX)
    try:
        probe.connect(socket_path)
        out["connect"] = "OK"
    except OSError as exc:
        out["connect"] = _name(exc.errno)
    finally:
        probe.close()
    client = BrokerClient(socket_path)
    try:
        grant = client.request_telemetry_descriptor("tracefs_network")
        os.close(grant.descriptor)
        out["descriptor"] = "GRANTED"
    except TelemetryRefused as exc:
        out["descriptor"] = exc.reason
    try:
        client.request_telemetry_counters("tracefs_network")
        out["counters"] = "GRANTED"
    except TelemetryRefused as exc:
        out["counters"] = exc.reason
    return out


def role_holder(socket_path: str) -> dict:
    """The core's uid, holding a real grant: what can the descriptor do?"""
    import fcntl
    from annulon.response.client import BrokerClient, TelemetryRefused
    out: dict = {"uid": os.getuid()}
    try:
        grant = BrokerClient(socket_path).request_telemetry_descriptor(
            "tracefs_network")
    except TelemetryRefused as exc:
        out["descriptor"] = exc.reason
        return out
    fd = grant.descriptor
    out["descriptor"] = "GRANTED"
    out["configuration"] = grant.configuration
    out["access_mode"] = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE

    def attempt(label, action):
        try:
            action()
            out[label] = "OK"
        except OSError as exc:
            out[label] = _name(exc.errno)

    attempt("write", lambda: os.write(fd, b"x"))
    attempt("fchmod", lambda: os.fchmod(fd, 0o666))
    attempt("reopen_read_write", lambda: os.close(
        os.open(f"/proc/self/fd/{fd}", os.O_RDWR)))
    attempt("reopen_read_only", lambda: os.close(
        os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)))
    os.close(fd)
    return out


ROLES = {"probe": role_probe, "workload": role_workload,
         "controls": role_controls, "stranger": role_stranger,
         "holder": role_holder, "reader": role_reader}
#: Roles that use the product's client, loaded before the drop so the
#: answer never depends on whether the uid can read the checkout (KF-138).
NEEDS_PRODUCT = {"stranger", "holder", "reader"}


def spawn_role(role: str, uid: int, gid: int, groups: list[int], *args: str):
    return subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--role", role,
         str(uid), str(gid), ",".join(map(str, groups)), *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish_role(role: str, proc, timeout: float = 30.0) -> dict:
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
                "exit": proc.returncode, "stderr_tail": (err or "")[-300:]}
    return result


def run_role(role: str, uid: int, gid: int, groups: list[int], *args: str) -> dict:
    return finish_role(role, spawn_role(role, uid, gid, groups, *args))


# ---------------------------------------------------------------------------
# Verdicts. Pure functions of what was recorded, so they can be tested
# against recorded failures without a kernel.

def judge(passed: bool | None, ran: bool = True) -> str:
    if not ran or passed is None:
        return "NOT_RUN"
    return "VERIFIED" if passed else "REFUTED"


def judge_controls(result: dict) -> str:
    if not isinstance(result, dict) or "error" in result:
        return "NOT_RUN"
    wanted = ("open_trace_pipe", "list_tracing", "read_loss_counters",
              "disable_an_event", "create_an_instance")
    if any(k not in result for k in wanted) \
            or "nft_add_table_exit" not in result:
        return "NOT_RUN"
    if any(result[k] == "OK" for k in wanted) \
            or result["nft_add_table_exit"] == 0:
        return "REFUTED"
    if all(result[k] in REFUSALS for k in wanted) \
            and "not permitted" in str(result.get("nft_add_table_says", "")):
        return "VERIFIED"
    return "NOT_RUN"        # failed, but not by being refused


def judge_stranger_inside(result: dict) -> str:
    if not isinstance(result, dict) or "error" in result:
        return "NOT_RUN"
    if "GRANTED" in (result.get("descriptor"), result.get("counters")):
        return "REFUTED"
    if (result.get("connect") == "OK"
            and result.get("descriptor") == "unauthorized_caller"
            and result.get("counters") == "unauthorized_caller"):
        return "VERIFIED"
    return "NOT_RUN"


def judge_stranger_outside(result: dict) -> str:
    if not isinstance(result, dict) or "error" in result:
        return "NOT_RUN"
    if result.get("connect") == "OK" \
            or "GRANTED" in (result.get("descriptor"), result.get("counters")):
        return "REFUTED"
    if (result.get("connect") == "EACCES"
            and result.get("descriptor") == "broker_unreachable"
            and result.get("counters") == "broker_unreachable"):
        return "VERIFIED"
    return "NOT_RUN"


def judge_holder(result: dict) -> str:
    if not isinstance(result, dict) or "error" in result \
            or result.get("descriptor") != "GRANTED":
        return "NOT_RUN"
    attempts = ("write", "fchmod", "reopen_read_write", "reopen_read_only")
    if any(k not in result for k in attempts) or "access_mode" not in result:
        return "NOT_RUN"
    if result["access_mode"] != os.O_RDONLY \
            or any(result[k] == "OK" for k in attempts):
        return "REFUTED"
    if all(result[k] in ("EBADF", "EPERM", "EACCES") for k in attempts):
        return "VERIFIED"
    return "NOT_RUN"


def judge_recovery(recovery: dict) -> str:
    """Stage H. Only a statement about a buffer that really held old
    events from processes this run can name."""
    if not isinstance(recovery, dict):
        return "NOT_RUN"
    reader = recovery.get("reader")
    stale = recovery.get("stale_pids")
    if not isinstance(reader, dict) or "error" in reader \
            or reader.get("descriptor") != "GRANTED" \
            or not isinstance(reader.get("pids"), list):
        return "NOT_RUN"
    if not isinstance(stale, list) or len(stale) < 3 \
            or recovery.get("stale_lines_before_restart", 0) < len(stale) \
            or recovery.get("events_enabled_after_kill") is not True \
            or recovery.get("adopted") is not True:
        return "NOT_RUN"            # nothing stale was there to be leaked
    return judge(not set(stale) & set(reader["pids"]))


def chain_is_testable(tier: object) -> bool:
    """Whether the agent had any attribution beyond a bare pid."""
    return isinstance(tier, str) and bool(tier.strip()) \
        and not tier.startswith("unavailable")


def judge_fail_safe(attributable: bool, applied: list, traffic: dict) -> str:
    """On a kernel where the agent cannot attribute: it asked for nothing,
    and nobody was blocked. Asked only there."""
    if attributable:
        return "NOT_RUN"
    if not isinstance(traffic, dict) or not isinstance(applied, list):
        return "NOT_RUN"
    if any(traffic.get(k) not in ("OPEN", "TIMEOUT") for k in (
            "contained_workload", "contained_bystander")):
        return "NOT_RUN"
    return judge(not applied and traffic["contained_workload"] == "OPEN"
                 and traffic["contained_bystander"] == "OPEN")


def judge_agent_identity(status: dict) -> str:
    """From /proc/<pid>/status of the running agent, read by root."""
    needed = ("Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapAmb", "Groups")
    if not isinstance(status, dict) or any(k not in status for k in needed):
        return "NOT_RUN"
    ids_ok = (status["Uid"].split() == [str(CORE_ID)] * 4
              and status["Gid"].split() == [str(CORE_ID)] * 4)
    try:
        caps = [int(status[k], 16) for k in
                ("CapInh", "CapPrm", "CapEff", "CapAmb")]
    except ValueError:
        return "NOT_RUN"
    groups_ok = set(status["Groups"].split()) <= {str(CORE_ID)}
    return judge(ids_ok and not any(caps) and groups_ok)


EXPECTED_TRAFFIC = {
    "baseline_workload": "OPEN", "baseline_bystander": "OPEN",
    "contained_workload": "TIMEOUT", "contained_bystander": "OPEN",
    "recovered_workload": "OPEN", "recovered_bystander": "OPEN"}
ANSWERS = frozenset({"OPEN", "TIMEOUT", "REFUSED", "UNREACHABLE"})


def judge_traffic(traffic: dict) -> str:
    if not isinstance(traffic, dict) or set(traffic) != set(EXPECTED_TRAFFIC):
        return "NOT_RUN"
    if any(v not in ANSWERS and not str(v).startswith("ERROR_")
           for v in traffic.values()):
        return "NOT_RUN"            # a probe that gave no answer
    # Without the service demonstrably up, a timeout proves nothing.
    if traffic["baseline_workload"] != "OPEN" \
            or traffic["baseline_bystander"] != "OPEN":
        return "NOT_RUN"
    return judge(traffic == EXPECTED_TRAFFIC)


# ---------------------------------------------------------------------------

def _proc_status(pid: int) -> dict:
    out = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    except OSError:
        pass
    return out


def _held_files(pid: int) -> list[str]:
    held = []
    try:
        for entry in os.listdir(f"/proc/{pid}/fd"):
            try:
                held.append(os.readlink(f"/proc/{pid}/fd/{entry}"))
            except OSError:
                continue
    except OSError:
        pass
    return sorted(held)


def _nft(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["nft", *args], capture_output=True, text=True)


def _drop_rules() -> int | None:
    listing = _nft("list", "table", "inet", TABLE)
    if listing.returncode != 0:
        return 0 if "No such file" in listing.stderr else None
    return listing.stdout.count(" drop")


def _address() -> str:
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if "inet" in parts:
            return parts[parts.index("inet") + 1].split("/")[0]
    raise SystemExit("no global IPv4 address; loopback cannot be the "
                     "destination (it is a protected scope, KF-50)")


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
        raise SystemExit("this verifier is for Linux")
    if os.geteuid() != 0:
        raise SystemExit("run with sudo: it starts the privileged broker")
    workload_uid = int(os.environ.get("SUDO_UID") or 0)
    if workload_uid == 0:
        raise SystemExit("start it through sudo from a normal account; "
                         "that account's uid plays the workload")
    address = _address()
    env = dict(os.environ, PYTHONPATH=str(SRC))

    try:
        attested = json.loads(Path("/etc/annulon/profile.json").read_text())
    except (OSError, ValueError):
        attested = {}
    report: dict = {
        "experiment": "refvm_separated_chain_verify",
        "$comment": "ADR-067 / KF-132. The broker is root; the agent runs "
                    "as a uid with no capability. Both are the product's "
                    "own entry points.",
        "environment": {
            "profile": attested.get("profile", "unclassified/unattested"),
            "kernel": os.uname().release, "machine": os.uname().machine,
            "attested_by": attested.get("attested_by", ""),
            "entry_points": ["annulon.cli.broker", "annulon.cli.agent"]},
        "ids": {"core": CORE_ID, "workload": workload_uid,
                "bystander": BYSTANDER_ID, "stranger": STRANGER_ID,
                "broker": 0},
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "answers": {}, "measurements": {}, "notes": [],
    }
    answers, measured = report["answers"], report["measurements"]

    work = Path(tempfile.mkdtemp(prefix="anv", dir="/run"))
    os.chmod(work, 0o755)
    socket_path = str(work / "s" / "b.sock")
    (work / "policy.json").write_text(json.dumps(
        {"max_ttl_seconds": 60, "permitted_uids": [workload_uid]}))
    # The negative control. With ANNULON_LAB_CONTROL=no_socket_group the
    # broker is configured as the units shipped before KF-139: its socket
    # stays root:root, the core cannot reach it, and this run must NOT
    # come out VERIFIED. A verifier that cannot fail has measured nothing.
    control = os.environ.get("ANNULON_LAB_CONTROL", "")
    if control not in ("", "no_socket_group"):
        raise SystemExit(f"unknown control {control!r}")
    report["control"] = control or None
    broker_settings = {} if control else {"socket_group": CORE_ID}
    (work / "broker.json").write_text(json.dumps({
        **broker_settings,
        "host_id": os.uname().nodename, "socket_path": socket_path,
        "journal_path": str(work / "journal" / "actions.jsonl"),
        "policy_file": str(work / "policy.json"),
        "caller_uids": {str(CORE_ID): "annulon-core"},
        "require_privilege": True, "sweep_seconds": 0.5,
        "telemetry": {"stream": "tracefs_network",
                      "callers": ["annulon-core"]}}))
    agent_config = {
        "host_id": os.uname().nodename,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "process_table": True, "liveness_enabled": True,
        "liveness_interval_seconds": 60,
        "propose_containment": True, "containment_seconds": TTL,
        "broker_socket": socket_path, "telemetry_from_broker": True,
        "workloads": [{"uid": workload_uid, "service": "lab-workload",
                       "permitted_destinations": ["10.0.0.0/24"],
                       "permitted_ports": [443]}]}
    (work / "agent.json").write_text(json.dumps(agent_config))
    (work / "agent-old.json").write_text(json.dumps(
        dict(agent_config, telemetry_from_broker=False)))
    for name in ("agent.json", "agent-old.json"):
        os.chmod(work / name, 0o644)

    _nft("delete", "table", "inet", TABLE)
    if INSTANCE.is_dir():
        report["notes"].append("a trace instance was already present "
                               "before the run; the broker should adopt it")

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
        result = run_role("probe", uid, uid, [], address)
        return result.get("answer", "PROBE_ERROR")


    broker = agent = None
    logs = {}
    try:
        traffic = {"baseline_workload": probe(workload_uid),
                   "baseline_bystander": probe(BYSTANDER_ID)}

        logs["broker"] = open(work / "broker.log", "wb")
        broker = subprocess.Popen(
            [sys.executable, "-m", "annulon.cli.broker", "--config",
             str(work / "broker.json")], env=env,
            stdout=logs["broker"], stderr=logs["broker"])
        if not _wait_for(lambda: os.path.exists(socket_path)
                         or broker.poll() is not None, 15) \
                or broker.poll() is not None:
            report["notes"].append("the broker did not come up")
            measured["broker_log_tail"] = (work / "broker.log").read_text(
                errors="replace")[-1500:]
            return _finish(report, out_path)
        time.sleep(0.5)
        measured["socket"] = {
            "directory": _mode(Path(socket_path).parent),
            "socket": _mode(Path(socket_path))}
        measured["instance_present_while_running"] = INSTANCE.is_dir()

        # A -- the core's uid, by itself.
        controls = run_role("controls", CORE_ID, CORE_ID, [])
        measured["core_uid_controls"] = controls
        answers["core_uid_cannot_reach_tracing_or_the_packet_filter"] = \
            judge_controls(controls)
        measured["probe_table_exists_after_controls"] = \
            _nft("list", "table", "inet", "annulon_core_probe").returncode == 0

        # B -- the pre-ADR-067 agent, unprivileged.
        old = subprocess.run(
            ["setpriv", f"--reuid={CORE_ID}", f"--regid={CORE_ID}",
             "--clear-groups", sys.executable, "-m", "annulon.cli.agent",
             "--config", str(work / "agent-old.json"), "--once"],
            env=env, capture_output=True, text=True, timeout=60)
        measured["self_provisioning_agent_unprivileged"] = {
            "exit": old.returncode, "says": old.stderr.strip()[-300:]}
        answers["the_self_provisioning_agent_refuses_to_run_unprivileged"] = \
            judge(old.returncode != 0
                  and "network sensor unavailable" in old.stderr
                  and "telemetry_from_broker" in old.stderr,
                  ran=old.returncode is not None)

        # C -- a uid the broker does not know.
        inside = run_role("stranger", STRANGER_ID, CORE_ID, [], socket_path)
        outside = run_role("stranger", STRANGER_ID, STRANGER_ID, [],
                           socket_path)
        measured["stranger_in_socket_group"] = inside
        measured["stranger_outside_socket_group"] = outside
        answers["an_unknown_uid_is_refused_by_the_broker"] = \
            judge_stranger_inside(inside)
        answers["a_uid_outside_the_socket_group_cannot_reach_the_broker"] = \
            judge_stranger_outside(outside)

        # -- what the granted descriptor allows, as the core's uid.
        holder = run_role("holder", CORE_ID, CORE_ID, [], socket_path)
        measured["descriptor_holder"] = holder
        answers["the_granted_descriptor_only_reads"] = judge_holder(holder)

        # D -- the agent itself.
        logs["agent_out"] = open(work / "agent.jsonl", "wb")
        logs["agent_err"] = open(work / "agent.err", "wb")
        agent = subprocess.Popen(
            ["setpriv", f"--reuid={CORE_ID}", f"--regid={CORE_ID}",
             "--clear-groups", "--inh-caps=-all", "--bounding-set=-all",
             "--no-new-privs", sys.executable, "-m", "annulon.cli.agent",
             "--config", str(work / "agent.json"), "--interval", "1"],
            env=env, stdout=logs["agent_out"], stderr=logs["agent_err"])
        started = _wait_for(
            lambda: (work / "agent.jsonl").stat().st_size > 0
            or agent.poll() is not None, 20) and agent.poll() is None
        measured["agent_started"] = started
        if not started:
            measured["agent_stderr_tail"] = (work / "agent.err").read_text(
                errors="replace")[-800:]
            answers["the_agent_runs_with_no_privilege"] = "NOT_RUN"
            return _finish(report, out_path)
        status = _proc_status(agent.pid)
        measured["agent_process"] = {
            k: status.get(k) for k in ("Uid", "Gid", "Groups", "CapInh",
                                       "CapPrm", "CapEff", "CapBnd",
                                       "CapAmb", "NoNewPrivs")}
        held = _held_files(agent.pid)
        measured["agent_holds_trace_pipe"] = any(
            h.endswith("/annulon_net/trace_pipe") for h in held)
        measured["agent_tracing_files_held"] = [
            h for h in held if "/tracing/" in h]
        answers["the_agent_runs_with_no_privilege"] = \
            judge_agent_identity(status)
        answers["the_agent_reads_the_brokers_descriptor"] = judge(
            measured["agent_holds_trace_pipe"]
            and len(measured["agent_tracing_files_held"]) == 1)
        time.sleep(3)

        # E -- the chain. The harness tells the detector nothing.
        attempts = []
        for _ in range(3):
            attempts.append(spawn_role("workload", workload_uid,
                                       workload_uid, [], address))
            time.sleep(1.5)
        measured["workload_attempts"] = [
            finish_role("workload", p) for p in attempts]
        time.sleep(3)
        measured["drop_rules_contained"] = _drop_rules()
        traffic["contained_workload"] = probe(workload_uid)
        traffic["contained_bystander"] = probe(BYSTANDER_ID)
        # Still as it was, mid-run: nothing about the agent changed.
        measured["agent_process_while_contained"] = {
            k: _proc_status(agent.pid).get(k) for k in ("Uid", "CapEff")}
        time.sleep(TTL + 6)
        measured["drop_rules_after_ttl"] = _drop_rules()
        traffic["recovered_workload"] = probe(workload_uid)
        # After release, the bystander too: a release that freed the
        # workload and left anyone else blocked is not a clean recovery
        # (raised in Codex's review, 2026-12-27).
        traffic["recovered_bystander"] = probe(BYSTANDER_ID)
        report["traffic"] = traffic

        turns = []
        for line in (work / "agent.jsonl").read_text().splitlines():
            try:
                turns.append(json.loads(line))
            except ValueError:
                pass
        last = turns[-1] if turns else {}
        applied = [o for t in turns for o in t.get("outcomes", [])
                   if o.get("action") in ("applied", "verified")]
        measured["agent"] = {
            "turns": len(turns),
            "supported_findings": sum(t.get("findings", 0) for t in turns),
            "broker_applied": len(applied),
            "liveness_seen": sorted({t.get("liveness") for t in turns
                                     if t.get("liveness")}),
            "trustworthy_absence_last": last.get("trustworthy_absence"),
            "attribution_tier": last.get("attribution_tier"),
            "outcome_actions": sorted({o.get("action") for t in turns
                                       for o in t.get("outcomes", [])})}
        # Containment needs attribution, and attribution needs the
        # kernel's process connector. On a kernel without it the agent
        # stays at PID_ONLY and must, by design, request nothing: that is
        # the fail-safe working, and scoring it REFUTED would call correct
        # behaviour a failure. The chain questions are then NOT_RUN with
        # the reason, and the property that *does* apply is asked instead.
        attributable = chain_is_testable(last.get("attribution_tier"))
        measured["chain_testable_on_this_kernel"] = attributable
        if not attributable:
            report["notes"].append(
                "this kernel gives the agent no process connector, so it "
                "cannot attribute and must not contain; the containment "
                "questions are NOT_RUN here")
        # Only the questions that apply to this kernel are asked. Asking
        # all three made one of them NOT_RUN on every kernel, so no run
        # could ever be VERIFIED (found on REF-VM, 2026-12-27; the run is
        # kept as kf-132-refvm-run5-verifier-asked-both-alternatives).
        answers["the_workload_was_contained_and_released"] = \
            judge_traffic(traffic) if attributable else "NOT_RUN"
        answers["the_unprivileged_core_requested_and_was_granted_containment"] = \
            judge(len(applied) >= 1, ran=bool(turns) and attributable)
        if not attributable:
            answers["without_attribution_nothing_was_contained"] = \
                judge_fail_safe(attributable, applied, traffic)
        # F -- HEALTHY is only reachable with loss counters read through
        # the broker on both sides of a probe.
        answers["the_agent_accounted_for_loss_through_the_broker"] = judge(
            "HEALTHY" in measured["agent"]["liveness_seen"], ran=bool(turns))

        # G -- stop the core first, as the units order it, then the broker.
        agent.send_signal(signal.SIGTERM)
        agent.wait(timeout=20)
        measured["agent_exit"] = agent.returncode
        agent = None
        broker.send_signal(signal.SIGTERM)
        broker.wait(timeout=30)
        measured["broker_exit"] = broker.returncode
        broker = None
        measured["instance_present_after_stop"] = INSTANCE.is_dir()
        measured["drop_rules_after_stop"] = _drop_rules()
        measured["broker_log_tail"] = (work / "broker.log").read_text(
            errors="replace")[-900:]
        answers["stopping_left_no_trace_instance"] = judge(
            not measured["instance_present_after_stop"],
            ran=measured["instance_present_while_running"])
        answers["stopping_left_no_packet_filter_rule"] = judge(
            measured["drop_rules_after_stop"] == 0,
            ran=measured["drop_rules_after_stop"] is not None)

        # H -- kill a broker outright, fill its unread buffer, restart.
        recovery: dict = {}
        measured["crash_recovery"] = recovery
        logs["broker2"] = open(work / "broker2.log", "wb")
        broker = subprocess.Popen(
            [sys.executable, "-m", "annulon.cli.broker", "--config",
             str(work / "broker.json")], env=env,
            stdout=logs["broker2"], stderr=logs["broker2"])
        _wait_for(lambda: _connectable(socket_path)
                  or broker.poll() is not None, 15)
        time.sleep(0.5)
        broker.kill()
        broker.wait()
        broker = None
        recovery["instance_present_after_kill"] = INSTANCE.is_dir()
        recovery["events_enabled_after_kill"] = INSTANCE.is_dir() and all(
            (INSTANCE / "events" / e / "enable").read_text().strip() == "1"
            for e in ("syscalls/sys_enter_connect",
                      "syscalls/sys_exit_connect",
                      "sock/inet_sock_set_state"))
        stale = [run_role("probe", BYSTANDER_ID, BYSTANDER_ID, [], address)
                 for _ in range(5)]
        recovery["stale_pids"] = [r["pid"] for r in stale if "pid" in r]
        try:
            before_text = (INSTANCE / "trace").read_text(errors="replace")
        except OSError:
            before_text = ""
        recovery["stale_lines_before_restart"] = sum(
            1 for line in before_text.splitlines()
            if any(f"-{pid} " in line for pid in recovery["stale_pids"]))
        try:
            os.unlink(socket_path)
        except OSError:
            pass
        logs["broker3"] = open(work / "broker3.log", "wb")
        broker = subprocess.Popen(
            [sys.executable, "-m", "annulon.cli.broker", "--config",
             str(work / "broker.json")], env=env,
            stdout=logs["broker3"], stderr=logs["broker3"])
        came_up = _wait_for(lambda: _connectable(socket_path)
                            or broker.poll() is not None, 15) \
            and broker.poll() is None
        recovery["next_broker_came_up"] = came_up
        time.sleep(0.5)
        status_line = _telemetry_line(work / "broker3.log")
        recovery["next_broker_telemetry"] = status_line
        recovery["adopted"] = bool(status_line and status_line.get("adopted"))
        recovery["reader"] = run_role("reader", CORE_ID, CORE_ID, [],
                                      socket_path, "2.0") if came_up \
            else {"error": "the next broker did not come up"}
        answers["a_killed_brokers_old_events_are_not_handed_to_the_core"] = \
            judge_recovery(recovery)
        if broker.poll() is None:
            broker.send_signal(signal.SIGTERM)
            broker.wait(timeout=30)
        broker = None
        recovery["instance_present_after_final_stop"] = INSTANCE.is_dir()
        answers["the_recovered_broker_removed_the_instance_on_stop"] = judge(
            not recovery["instance_present_after_final_stop"],
            ran=recovery["instance_present_after_kill"] and came_up)
        return _finish(report, out_path)
    finally:
        for proc in (agent, broker):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
        try:
            os.kill(service, signal.SIGTERM)
            os.waitpid(service, 0)
        except OSError:
            pass
        for handle in logs.values():
            handle.close()
        _nft("delete", "table", "inet", "annulon_core_probe")
        if "agent" not in report["measurements"]:
            err = work / "agent.err"
            if err.exists():
                print("--- agent.err\n" + err.read_text(errors="replace")[-800:],
                      file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)


def _connectable(socket_path: str) -> bool:
    probe = socket.socket(socket.AF_UNIX)
    try:
        probe.connect(socket_path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _telemetry_line(log: Path) -> dict | None:
    try:
        lines = log.read_text(errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        if line.startswith("[telemetry] {"):
            try:
                return json.loads(line[len("[telemetry] "):])
            except ValueError:
                return None
    return None


def _mode(path: Path) -> dict:
    try:
        found = os.lstat(path)
    except OSError as exc:
        return {"error": _name(exc.errno)}
    return {"mode": oct(found.st_mode & 0o7777), "uid": found.st_uid,
            "gid": found.st_gid}


def _finish(report: dict, out: Path) -> int:
    answers = report["answers"]
    separation = ("core_uid_cannot_reach_tracing_or_the_packet_filter",
                  "the_agent_runs_with_no_privilege",
                  "the_agent_reads_the_brokers_descriptor",
                  "the_unprivileged_core_requested_and_was_granted_containment")
    report["privilege_separation_exercised"] = all(
        answers.get(k) == "VERIFIED" for k in separation)
    if not answers or any(v == "NOT_RUN" for v in answers.values()) \
            or len(answers) < 14:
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
    print(f"\ntraffic: {report.get('traffic')}")
    for note in report["notes"]:
        print(f"  note: {note}")
    print(f"verdict: {verdict}   evidence: {out}")
    return 0 if verdict == "VERIFIED" else 1


if __name__ == "__main__":
    if len(sys.argv) >= 6 and sys.argv[1] == "--role":
        role = sys.argv[2]
        uid, gid = int(sys.argv[3]), int(sys.argv[4])
        groups = [int(g) for g in sys.argv[5].split(",") if g]
        if role not in ROLES:
            raise SystemExit(f"unknown role {role}")
        if role in NEEDS_PRODUCT:
            sys.path.insert(0, str(SRC))
            import annulon.response.client  # noqa: F401
        _drop(uid, gid, groups)
        print(json.dumps(ROLES[role](*sys.argv[6:])))
        raise SystemExit(0)
    raise SystemExit(main())
