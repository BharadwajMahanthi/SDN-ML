#!/usr/bin/env python3
"""Device verifier for ADR-065: the broker provisions, the core reads.

    sudo python3 development/infra/lab/refmac_broker_verify.py [evidence.json]

**Platform: Darwin, as root, started through sudo** (it needs the
invoking user's uid to play the unprivileged core). It refuses to run
otherwise.

Written from ADR-065 for this round; it replaces the earlier probe
(ADR-063) and shares no code with it. It holds **no provisioning
logic**: it starts the product's own broker as a separate process and
judges what that broker did. The only audit system calls it makes itself
are *reads*, so that the kernel's state before and after is established
by a reader that is not the code under test -- plus one emergency
``A_SETCOND(AUC_NOAUDIT)`` if the product leaves auditing on.

What it tries to make fail:

  1. the core's uid can reach the audit device or the audit syscalls
     without the broker                                   (must be refused)
  2. a uid the broker does not know is given a descriptor  (must be refused)
  3. the descriptor the core gets is writable              (must not be)
  4. a process that was already running, and is no descendant of the
     broker, goes unattributed                      (ADR-065 HYPOTHESIS)
  5. a short-lived process is missed, or attributed to the wrong
     destination -- over enough trials to bound the miss rate
  6. connections made before the descriptor existed show up (must not)
  7. the decoders corrected after run 6 are still wrong on the device
     (refused connect, IPv6 port)
  8. stopping the broker leaves the host changed
  9. killing the broker leaves a host the next broker cannot restore

Every answer is VERIFIED, REFUTED or NOT_RUN. Nothing is inferred.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import json
import os
import platform
import shutil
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
#: ``nobody``: a uid and gid the broker's configuration never names.
STRANGER_ID = 4294967294
#: What the kernel says when it refuses, as opposed to a missing answer.
REFUSALS = frozenset({"EACCES", "EPERM", "EBADF"})
DEFAULT_OUT = REPO / "docs" / "evidence" / "v2-tel-01-refmac-broker-verify.json"

#: Short-lived processes. 299 clean trials bound the miss rate below 1%
#: at 95% (1 - 0.05**(1/299) = 0.00997); see docs/RESEARCH_LOG.md.
TRIALS = 300
LISTENERS = 16
STATE_DIR = "/var/db/annulon-audit-verify"

# Read-only auditon commands, from bsm/audit.h. No setter is defined in
# this file except the emergency suspend at the bottom.
A_GETKMASK, A_GETCLASS, A_GETPINFO, A_GETPOLICY, A_GETCOND = 4, 22, 24, 33, 37
EVENTS = (1, 2, 7, 23, 25, 32, 40, 183, 200, 215, 43190)
CLASSES = 0x80 | 0x100

_lib = None


def _libsystem():
    global _lib
    if _lib is None:
        _lib = ctypes.CDLL(ctypes.util.find_library("System"), use_errno=True)
        _lib.auditon.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        _lib.auditon.restype = ctypes.c_int
    return _lib


def _read(command: int, payload: bytes) -> tuple[int, bytes]:
    buf = ctypes.create_string_buffer(payload, len(payload))
    ctypes.set_errno(0)
    rc = _libsystem().auditon(command, ctypes.cast(buf, ctypes.c_void_p),
                              len(payload))
    return (ctypes.get_errno() if rc else 0), buf.raw[:len(payload)]


def _name(code: int) -> str:
    return "OK" if code == 0 else errno.errorcode.get(code, str(code))


def kernel_snapshot(pids: dict[str, int]) -> dict:
    """The host's audit configuration, read independently of the product."""
    out: dict = {}
    code, raw = _read(A_GETCOND, bytes(4))
    out["condition"] = struct.unpack("i", raw)[0] if not code else _name(code)
    code, raw = _read(A_GETPOLICY, bytes(4))
    out["policy"] = struct.unpack("i", raw)[0] if not code else _name(code)
    code, raw = _read(A_GETKMASK, bytes(8))
    out["kernel_mask"] = list(struct.unpack("II", raw)) if not code \
        else _name(code)
    classes = {}
    for event in EVENTS:
        code, raw = _read(A_GETCLASS, struct.pack("HxxI", event, 0))
        classes[str(event)] = struct.unpack("HxxI", raw)[1] if not code \
            else _name(code)
    out["event_classes"] = classes
    masks = {}
    for label, pid in pids.items():
        code, raw = _read(A_GETPINFO, struct.pack("iIIIIIi", pid, 0, 0, 0, 0, 0, 0))
        masks[label] = list(struct.unpack("iIIIIIi", raw)[2:4]) if not code \
            else _name(code)
    out["process_masks"] = masks
    return out


# ---------------------------------------------------------------------------
# Child roles. Each runs in its own process, as the unprivileged uid.

def _drop(uid: int, gid: int) -> None:
    os.setgroups([gid])
    os.setgid(gid)
    os.setuid(uid)
    if os.geteuid() != uid or os.getuid() != uid:
        raise SystemExit("privilege was not dropped")
    try:
        os.setuid(0)
    except OSError:
        return
    raise SystemExit("privilege could be regained after the drop")


def role_unprivileged_controls() -> dict:
    """What the core's uid can do with no broker. Everything must fail."""
    out: dict = {"uid": os.getuid()}
    try:
        fd = os.open("/dev/auditpipe", os.O_RDONLY)
        os.close(fd)
        out["open_device"] = "OK"
    except OSError as exc:
        out["open_device"] = _name(exc.errno)
    for label, command, size in (("getcond", A_GETCOND, 4),
                                 ("getpolicy", A_GETPOLICY, 4),
                                 ("getkmask", A_GETKMASK, 8)):
        out[label] = _name(_read(command, bytes(size))[0])
    # A write attempt, to show the kernel refuses rather than that we did
    # not ask. AUC_NOAUDIT is what the host already is before the broker.
    out["setcond_noaudit"] = _name(_read(38, struct.pack("i", 2))[0])
    return out


def role_stranger(socket_path: str) -> dict:
    """Ask for the descriptor as a uid the broker was never told about.

    Two separate things are recorded, because they are refusals by two
    different parties: whether the socket could be reached at all (the
    filesystem's answer) and what the broker said to the request (the
    broker's). The product's client was imported before privilege was
    dropped -- this uid cannot read the checkout, and run 1 of this
    verifier crashed here and scored the crash as a refusal (KF-138).
    """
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
    try:
        grant = BrokerClient(socket_path).request_telemetry_descriptor("bsm_audit")
    except TelemetryRefused as exc:
        out.update(granted=False, reason=exc.reason)
        return out
    os.close(grant.descriptor)
    out["granted"] = True
    return out


def judge_stranger_refused_by_broker(result: dict) -> str:
    """VERIFIED only when the broker itself answered and said no.

    A prober that crashed, never reached the socket, or was refused for
    some other reason has not measured the broker's authorization.
    """
    if not isinstance(result, dict) or "error" in result:
        return "NOT_RUN"
    if result.get("granted") is True:
        return "REFUTED"
    if (result.get("granted") is False and result.get("connect") == "OK"
            and result.get("reason") == "unauthorized_caller"):
        return "VERIFIED"
    return "NOT_RUN"


def judge_stranger_stopped_by_filesystem(result: dict) -> str:
    if not isinstance(result, dict) or "error" in result:
        return "NOT_RUN"
    if result.get("granted") is True or result.get("connect") == "OK":
        return "REFUTED"
    if result.get("connect") == "EACCES" and result.get("granted") is False:
        return "VERIFIED"
    return "NOT_RUN"


def role_bystander() -> None:
    """Started before the broker. On each line of stdin, runs one batch of
    short-lived connecting children and reports their pids."""
    for line in sys.stdin:
        job = json.loads(line)
        results = []
        for port in job["ports"]:
            child = subprocess.Popen(
                [sys.executable, "-c",
                 "import socket,sys\n"
                 "s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] "
                 "else socket.AF_INET)\n"
                 "try:\n s.connect((sys.argv[1],int(sys.argv[2])))\n"
                 " print('ok')\n"
                 "except OSError as e:\n print(e.errno)\n",
                 job["host"], str(port)],
                stdout=subprocess.PIPE, text=True)
            output, _ = child.communicate()
            results.append({"pid": child.pid, "port": port,
                            "result": output.strip()})
        print(json.dumps({"pid": os.getpid(), "children": results}), flush=True)


def role_core(socket_path: str) -> None:
    """The unprivileged core: get the descriptor, try to abuse it, then
    read the stream until told to stop."""
    import fcntl
    sys.path.insert(0, str(SRC))
    from annulon.collectors.bsm.sensor import BsmAuditSensor
    from annulon.response.client import BrokerClient, TelemetryRefused

    report: dict = {"uid": os.getuid(), "euid": os.geteuid()}
    try:
        grant = BrokerClient(socket_path).request_telemetry_descriptor("bsm_audit")
    except TelemetryRefused as exc:
        print(json.dumps({"granted": False, "reason": exc.reason,
                          "detail": exc.detail}), flush=True)
        return
    fd = grant.descriptor
    report["granted"] = True
    report["configuration"] = grant.configuration
    report["access_mode"] = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
    try:
        os.write(fd, b"x")
        report["write"] = "OK"
    except OSError as exc:
        report["write"] = _name(exc.errno)
    report["auditon_getcond"] = _name(_read(A_GETCOND, bytes(4))[0])
    report["auditon_setcond"] = _name(_read(38, struct.pack("i", 2))[0])
    try:
        os.close(os.open("/dev/auditpipe", os.O_RDONLY))
        report["open_device_directly"] = "OK"
    except OSError as exc:
        report["open_device_directly"] = _name(exc.errno)
    # ADR-065 open question: does a read-only descriptor accept the
    # pipe's own configuration ioctls? Asked with the value the broker
    # already set, so the answer changes nothing whichever it is.
    try:
        fcntl.ioctl(fd, 0x80084107, struct.pack("II", CLASSES, CLASSES))
        report["ioctl_set_preselect_on_readonly_fd"] = "OK"
    except OSError as exc:
        report["ioctl_set_preselect_on_readonly_fd"] = _name(exc.errno)

    sensor = BsmAuditSensor(fd=fd, configure_pipe=False,
                            host_id=platform.node())
    sensor.start()
    print(json.dumps(report), flush=True)             # line 1: ready

    observations: list[dict] = []
    events = 0
    stop = False

    def _stop(_s, _f):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    while not stop:
        batch = sensor.drain_all(timeout=0.2)
        events += len(batch.events)
        for item in batch.observations:
            observations.append({
                "pid": item.process.pid,
                "address": item.remote.address if item.remote else None,
                "port": item.remote.port if item.remote else None,
                "outcome": item.outcome.value,
            })
    batch = sensor.drain_all(timeout=0.5)
    for item in batch.observations:
        observations.append({
            "pid": item.process.pid,
            "address": item.remote.address if item.remote else None,
            "port": item.remote.port if item.remote else None,
            "outcome": item.outcome.value})
    health = sensor.health()
    print(json.dumps({
        "observations": observations, "process_events": events,
        "attests_completeness": health.attests_completeness,
        "health_detail": health.detail, "blind_spot": health.blind_spot,
        "kernel_stats": sensor.kernel_stats(),
    }), flush=True)                                   # line 2: results
    sensor.stop()
    os.close(fd)


# ---------------------------------------------------------------------------

def spawn_role(role: str, uid: int, gid: int, *args: str, **popen):
    return subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--role", role,
         str(uid), str(gid), *args],
        stdout=subprocess.PIPE, text=True, **popen)


def run_role(role: str, uid: int, gid: int, *args: str) -> dict:
    proc = spawn_role(role, uid, gid, *args, stderr=subprocess.PIPE)
    out, err = proc.communicate(timeout=60)
    try:
        result = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        result = None
    if not isinstance(result, dict) or proc.returncode != 0:
        return {"error": f"role {role} produced no result",
                "exit": proc.returncode, "stderr_tail": (err or "")[-400:]}
    return result


class BrokerProcess:
    def __init__(self, config_path: Path, log_path: Path) -> None:
        self.log_path = log_path
        self.log = open(log_path, "ab")
        env = dict(os.environ, PYTHONPATH=str(SRC))
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "annulon.cli.broker", "--config",
             str(config_path)], stderr=self.log, stdout=self.log, env=env)

    def wait_ready(self, socket_path: str, timeout: float = 20.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                return False
            if os.path.exists(socket_path):
                probe = socket.socket(socket.AF_UNIX)
                try:
                    probe.connect(socket_path)
                    return True
                except OSError:
                    pass
                finally:
                    probe.close()
            time.sleep(0.1)
        return False

    def telemetry_line(self) -> dict | None:
        for line in self.log_path.read_text(errors="replace").splitlines():
            if line.startswith("[telemetry] {"):
                try:
                    return json.loads(line[len("[telemetry] "):])
                except ValueError:
                    return None
        return None

    def stop(self, sig=signal.SIGTERM) -> int | None:
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()
        return self.proc.returncode


def verdict(passed, ran: bool = True) -> str:
    if not ran or passed is None:
        return "NOT_RUN"
    return "VERIFIED" if passed else "REFUTED"


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    if sys.platform != "darwin":
        raise SystemExit("this verifier is for Darwin")
    if os.geteuid() != 0:
        raise SystemExit("run with sudo: it starts the privileged broker")
    try:
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        raise SystemExit("start it through sudo from a normal account; "
                         "that account plays the unprivileged core")
    if uid == 0:
        raise SystemExit("the invoking account is root; an unprivileged "
                         "core cannot be simulated")

    report: dict = {
        "$comment": "Device verifier for ADR-065. The broker under test is "
                    "the product's own, run as a separate process.",
        "profile": "REF-MAC", "kernel": platform.release(),
        "machine": platform.machine(), "trials_planned": TRIALS,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "answers": {}, "measurements": {}, "notes": [],
    }
    answers, measured = report["answers"], report["measurements"]

    work = Path(tempfile.mkdtemp(prefix="anv", dir="/var/run"))
    os.chmod(work, 0o755)
    run_dir = work / "s"
    # The broker creates this directory 0750 root:wheel, which the core's
    # uid cannot enter. Creating it first with the core's group is an
    # operator step the product has no setting for yet (recorded as a gap).
    run_dir.mkdir(mode=0o750)
    os.chown(run_dir, 0, gid)
    socket_path = str(run_dir / "b.sock")
    config = work / "broker.json"
    config.write_text(json.dumps({
        "host_id": platform.node(), "socket_path": socket_path,
        "journal_path": str(work / "journal" / "actions.jsonl"),
        "caller_uids": {str(uid): "annulon-core"},
        "backend": "unavailable", "require_privilege": True,
        "telemetry": {"stream": "bsm_audit", "state_dir": STATE_DIR,
                      "callers": ["annulon-core"], "sweep_seconds": 1.0},
    }))
    report["notes"].append(
        "GAP: the socket directory's group had to be set by the verifier; "
        "the broker has no configuration for it")

    bystander = spawn_role("bystander", uid, gid, stdin=subprocess.PIPE)
    listeners: list[socket.socket] = []
    broker = None
    core = None
    pids = {"verifier": os.getpid(), "bystander": bystander.pid}
    before = kernel_snapshot(pids)
    measured["kernel_before"] = before
    status = 1
    try:
        if before["condition"] == 1:
            report["notes"].append("auditing was already active; stopping "
                                   "without changing anything")
            return _finish(report, out_path, 1)

        # 1 -- the core's uid, with no broker.
        controls = run_role("controls", uid, gid)
        measured["unprivileged_controls"] = controls
        answers["core_uid_cannot_open_the_audit_device"] = verdict(
            controls.get("open_device") in ("EACCES", "EPERM"))
        answers["core_uid_cannot_read_or_set_audit_configuration"] = verdict(
            all(controls.get(k) == "EPERM" for k in
                ("getcond", "getpolicy", "getkmask", "setcond_noaudit")))

        # -- start the product's broker.
        broker = BrokerProcess(config, work / "broker.log")
        if not broker.wait_ready(socket_path):
            report["notes"].append("the broker did not come up; see its log")
            measured["broker_log_tail"] = (work / "broker.log").read_text(
                errors="replace")[-1500:]
            return _finish(report, out_path, 1)
        time.sleep(0.5)
        telemetry = broker.telemetry_line()
        measured["broker_telemetry_status"] = telemetry
        provisioned = bool(telemetry and telemetry.get("available"))
        answers["broker_provisioned_kernel_auditing"] = verdict(provisioned)
        during = kernel_snapshot(pids)
        measured["kernel_while_provisioned"] = during
        answers["kernel_reports_auditing_active"] = verdict(
            during["condition"] == 1)
        answers["halt_on_audit_failure_was_not_set"] = verdict(
            isinstance(during["policy"], int) and not during["policy"] & 0x2)
        mask = during["process_masks"].get("bystander")
        answers["a_process_the_broker_did_not_start_was_selected"] = verdict(
            isinstance(mask, list) and mask[0] & CLASSES == CLASSES
            and mask[1] & CLASSES == CLASSES)
        if not provisioned:
            return _finish(report, out_path, 1)

        # 2 -- a uid the broker does not know.
        #      First inside the socket directory's group, so the request
        #      reaches the broker and the broker has to be the one to say
        #      no; then outside it, where the filesystem should say no
        #      first. A role that failed to run answers neither.
        stranger = run_role("stranger", STRANGER_ID, gid, socket_path)
        measured["stranger_in_socket_group"] = stranger
        answers["an_unknown_uid_is_given_no_descriptor"] = \
            judge_stranger_refused_by_broker(stranger)
        outsider = run_role("stranger", STRANGER_ID, STRANGER_ID, socket_path)
        measured["stranger_outside_socket_group"] = outsider
        answers["a_uid_outside_the_socket_group_cannot_reach_the_broker"] = \
            judge_stranger_stopped_by_filesystem(outsider)

        # 6 -- connections made before the descriptor exists.
        for _ in range(LISTENERS):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            listeners.append(listener)
        ports = [l.getsockname()[1] for l in listeners]
        early_port = ports[0]
        bystander.stdin.write(json.dumps(
            {"host": "127.0.0.1", "ports": [early_port] * 5}) + "\n")
        bystander.stdin.flush()
        early = json.loads(bystander.stdout.readline())
        early_pids = {c["pid"] for c in early["children"]}

        # 3 -- the core.
        core = spawn_role("core", uid, gid, socket_path)
        ready = json.loads(core.stdout.readline() or "{}")
        measured["core"] = ready
        answers["the_core_was_granted_one_descriptor"] = verdict(
            ready.get("granted") is True)
        if ready.get("granted") is not True:
            return _finish(report, out_path, 1)
        answers["the_descriptor_is_read_only"] = verdict(
            ready.get("access_mode") == os.O_RDONLY
            and ready.get("write") in REFUSALS)
        answers["holding_the_descriptor_grants_no_audit_control"] = verdict(
            ready.get("auditon_getcond") == "EPERM"
            and ready.get("auditon_setcond") == "EPERM"
            and ready.get("open_device_directly") in REFUSALS)
        measured["readonly_descriptor_accepts_pipe_ioctls"] = ready.get(
            "ioctl_set_preselect_on_readonly_fd")
        still = kernel_snapshot(pids)
        answers["the_cores_attempts_changed_nothing"] = verdict(still == during)

        # 5 -- the workload: short-lived children of the bystander.
        time.sleep(0.5)
        plan = [ports[i % LISTENERS] for i in range(TRIALS)]
        bystander.stdin.write(json.dumps(
            {"host": "127.0.0.1", "ports": plan}) + "\n")
        bystander.stdin.flush()
        batch = json.loads(bystander.stdout.readline())

        # 7 -- the corrected decoders.
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        bystander.stdin.write(json.dumps(
            {"host": "127.0.0.1", "ports": [closed_port] * 3}) + "\n")
        bystander.stdin.flush()
        refused = json.loads(bystander.stdout.readline())
        v6 = None
        try:
            v6 = socket.socket(socket.AF_INET6)
            v6.bind(("::1", 0))
            v6.listen(8)
            v6_port = v6.getsockname()[1]
            bystander.stdin.write(json.dumps(
                {"host": "::1", "ports": [v6_port] * 3}) + "\n")
            bystander.stdin.flush()
            six = json.loads(bystander.stdout.readline())
        except OSError as exc:
            six, v6_port = None, None
            report["notes"].append(f"IPv6 loopback unavailable: {exc}")

        time.sleep(1.5)
        core.send_signal(signal.SIGTERM)
        result = json.loads(core.stdout.readline() or "{}")
        core.wait(timeout=30)
        observations = result.get("observations", [])
        by_pid: dict[int, list[dict]] = {}
        for item in observations:
            by_pid.setdefault(item["pid"], []).append(item)

        attributed = wrong_destination = missed = 0
        for child in batch["children"]:
            seen = by_pid.get(child["pid"], [])
            if any(o["port"] == child["port"] and o["address"] == "127.0.0.1"
                   for o in seen):
                attributed += 1
            elif seen:
                wrong_destination += 1
            else:
                missed += 1
        n = len(batch["children"])
        measured["attribution"] = {
            "trials": n, "attributed": attributed, "missed": missed,
            "attributed_to_a_different_destination": wrong_destination,
            "children_that_connected": sum(
                1 for c in batch["children"] if c["result"] == "ok"),
            "upper_95_bound_on_miss_rate_if_none_missed":
                round(1 - 0.05 ** (1 / n), 5) if n else None,
            "bystander_pid": batch["pid"],
        }
        answers["every_short_lived_process_was_attributed"] = verdict(
            n >= 299 and attributed == n)
        answers["no_connection_was_attributed_to_the_wrong_destination"] = \
            verdict(wrong_destination == 0, ran=n > 0)
        # Only a statement about connections that were really made: five
        # children that each connected, none of whose pids came back.
        early_connected = [c for c in early["children"] if c["result"] == "ok"]
        measured["early_connections"] = {
            "children": len(early["children"]),
            "connected": len(early_connected),
            "reported": sorted(early_pids & set(by_pid))}
        answers["connections_before_the_descriptor_are_not_reported"] = \
            verdict(not (early_pids & set(by_pid)),
                    ran=len(early_connected) == 5 and len(early_pids) == 5)

        refused_seen = [o for c in refused["children"]
                        for o in by_pid.get(c["pid"], [])
                        if o["port"] == closed_port]
        measured["refused_connect"] = {
            "children": refused["children"], "observed": refused_seen}
        answers["a_refused_connect_is_reported_as_refused"] = verdict(
            len(refused_seen) == 3
            and all(o["outcome"] == "refused" for o in refused_seen),
            ran=all(c["result"] == str(errno.ECONNREFUSED)
                    for c in refused["children"]))
        if six is not None:
            six_seen = [o for c in six["children"]
                        for o in by_pid.get(c["pid"], [])]
            measured["ipv6_connect"] = {"port": v6_port, "observed": six_seen}
            answers["an_ipv6_destination_port_is_reported_correctly"] = verdict(
                len(six_seen) == 3
                and all(o["port"] == v6_port for o in six_seen))
        else:
            answers["an_ipv6_destination_port_is_reported_correctly"] = "NOT_RUN"

        stats = result.get("kernel_stats", {})
        measured["sensor"] = {k: result.get(k) for k in (
            "attests_completeness", "health_detail", "blind_spot",
            "process_events")}
        measured["sensor"]["kernel_stats"] = stats
        measured["sensor"]["observations_total"] = len(observations)
        answers["the_sensor_attested_a_complete_read"] = verdict(
            result.get("attests_completeness") is True)

        # 8 -- stop, and compare.
        telemetry_after = None
        code = broker.stop()
        broker = None
        measured["broker_exit"] = code
        after = kernel_snapshot(pids)
        measured["kernel_after_stop"] = after
        answers["stopping_the_broker_restored_the_host"] = verdict(
            after == before)
        leftovers = sorted(os.listdir(STATE_DIR)) if os.path.isdir(STATE_DIR) \
            else []
        measured["state_dir_after_stop"] = leftovers
        answers["no_trail_or_restore_record_was_left"] = verdict(not leftovers)

        # 9 -- kill, then recover.
        broker = BrokerProcess(config, work / "broker2.log")
        if broker.wait_ready(socket_path):
            time.sleep(1.0)
            broker.stop(signal.SIGKILL)
            broker = None
            killed = kernel_snapshot(pids)
            measured["kernel_after_kill"] = killed
            measured["state_dir_after_kill"] = sorted(os.listdir(STATE_DIR)) \
                if os.path.isdir(STATE_DIR) else []
            try:
                os.unlink(socket_path)
            except OSError:
                pass
            broker = BrokerProcess(config, work / "broker3.log")
            came_up = broker.wait_ready(socket_path)
            time.sleep(1.0)
            recovered_status = broker.telemetry_line()
            measured["broker_after_recovery"] = recovered_status
            broker.stop()
            broker = None
            final = kernel_snapshot(pids)
            measured["kernel_after_recovery"] = final
            answers["a_killed_broker_left_auditing_on"] = verdict(
                killed["condition"] == 1)
            answers["the_next_broker_recovered_and_restored_the_host"] = \
                verdict(came_up and final == before
                        and bool(recovered_status
                                 and recovered_status.get("recovered")))
        else:
            answers["the_next_broker_recovered_and_restored_the_host"] = \
                "NOT_RUN"

        status = 0 if all(v == "VERIFIED" for v in answers.values()) else 1
        return _finish(report, out_path, status)
    finally:
        for proc in (core, bystander):
            if proc is not None and proc.poll() is None:
                proc.kill()
        if broker is not None:
            broker.stop()
        for listener in listeners:
            listener.close()
        end = kernel_snapshot(pids)
        if end.get("condition") == 1:
            # The product left auditing on. One call, to suspend it; the
            # rest is reported, not repaired, so the defect stays visible.
            code, _ = _read(38, struct.pack("i", 2))
            print(f"!! auditing was still active; emergency suspend: "
                  f"{_name(code)}. Start and stop the broker once more to "
                  f"let it restore from {STATE_DIR}.", file=sys.stderr)
        for name in ("broker.log", "broker2.log", "broker3.log"):
            log = work / name
            if log.exists():
                tail = log.read_text(errors="replace")[-800:]
                print(f"--- {name} (tail)\n{tail}", file=sys.stderr)
        shutil.rmtree(work, ignore_errors=True)


def _finish(report: dict, out: Path, status: int) -> int:
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    report["exit_status"] = status
    text = json.dumps(report, indent=2, sort_keys=True)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n")
        uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
        os.chown(out, uid, gid)
    except (OSError, KeyError, ValueError) as exc:
        print(f"could not write {out}: {exc}", file=sys.stderr)
    print("\nANSWERS")
    for question, answer in report["answers"].items():
        print(f"  {answer:9s} {question}")
    attribution = report["measurements"].get("attribution")
    if attribution:
        print(f"\n  attributed {attribution['attributed']} of "
              f"{attribution['trials']}; missed {attribution['missed']}; "
              f"wrong destination "
              f"{attribution['attributed_to_a_different_destination']}")
    for note in report["notes"]:
        print(f"  note: {note}")
    print(f"\nevidence: {out}")
    return status


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "--role":
        role, role_uid, role_gid = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
        if role == "stranger":
            # Loaded while still root: the stranger's uid cannot read the
            # checkout, and must not need to in order to be refused.
            sys.path.insert(0, str(SRC))
            import annulon.response.client  # noqa: F401
        _drop(role_uid, role_gid)
        if role == "controls":
            print(json.dumps(role_unprivileged_controls()))
        elif role == "stranger":
            print(json.dumps(role_stranger(sys.argv[5])))
        elif role == "bystander":
            role_bystander()
        elif role == "core":
            role_core(sys.argv[5])
        else:
            raise SystemExit(f"unknown role {role}")
        raise SystemExit(0)
    raise SystemExit(main())
