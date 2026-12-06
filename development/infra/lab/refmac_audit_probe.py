"""REF-MAC live probe: the macOS in-kernel flow tier, measured.

    sudo python3 development/infra/lab/refmac_audit_probe.py [evidence.json]

**Why this replaced the auditd approach.** The first version configured
``/etc/security/audit_control`` and started ``/usr/sbin/auditd``. On
Darwin 27.2.0 the kernel kills that immediately:

    AMFI: Launch Constraint Violation (enforcing)
    (Constraint not matched) launching /usr/sbin/auditd, launch type 0

Apple's launch constraints restrict which parent may start that binary
and how, there is no ``com.apple.auditd`` launchd job to use instead, and
the constraint is enforcing. The daemon path is closed by platform
policy, not by configuration (KF-112).

``auditd`` was never the requirement. It manages *trail files*. What an
audit pipe needs is the kernel in ``AUC_AUDITING``, which is a direct
``auditon(2)`` call -- so this probe skips the daemon, and in doing so
touches less of the machine than the version it replaces: no file under
``/etc``, no daemon, and **no audit trail written to disk**, because
without ``auditd`` no trail vnode is ever configured and records go only
to open pipes.

Each question is answered independently, so a failure at one step still
yields evidence from the others. The ioctl request numbers, in
particular, are validated by opening the device even if auditing itself
cannot be enabled.

**Safety.** ``AUDIT_AHLT`` means *halt the system when an audit record
cannot be written*. This probe never sets it, asserts it is absent from
any policy it writes, and sets ``AUDIT_CNT`` so the kernel counts drops
instead of blocking threads. The original audit condition, preselection
mask and policy are captured at start and restored from a ``finally``
block, so an interrupted run does not leave auditing enabled.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "development" / "src"))

# auditon(2) commands, from bsm/audit.h in the macOS SDK.
A_GETKMASK = 4
A_SETKMASK = 5
A_GETPOLICY = 33
A_SETPOLICY = 34
A_GETCOND = 37
A_SETCOND = 38

AUC_UNSET = 0
AUC_AUDITING = 1
AUC_NOAUDIT = 2
AUC_DISABLED = -1
_CONDITIONS = {AUC_UNSET: "AUC_UNSET", AUC_AUDITING: "AUC_AUDITING",
               AUC_NOAUDIT: "AUC_NOAUDIT", AUC_DISABLED: "AUC_DISABLED"}

AUDIT_CNT = 0x0001
AUDIT_AHLT = 0x0002      # never set: halts the system on audit failure
AUDIT_ARGV = 0x0004

CLASS_PROCESS = 0x00000080   # pc
CLASS_NETWORK = 0x00000100   # nt

_libc = ctypes.CDLL(ctypes.util.find_library("System"), use_errno=True)
_libc.auditon.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
_libc.auditon.restype = ctypes.c_int


class AuditonError(OSError):
    pass


def auditon(cmd: int, payload: bytes | None, size: int) -> tuple[int, bytes]:
    """One ``auditon`` call, returning (errno, out_bytes).

    errno 0 means success. The errno is *returned* rather than raised so
    that a refusal is evidence rather than a traceback: whether this
    syscall is gated by Apple's private ``protected-audit-control``
    entitlement is precisely what the probe is measuring.
    """
    buf = ctypes.create_string_buffer(payload or b"\x00" * size, size)
    ctypes.set_errno(0)
    rc = _libc.auditon(cmd, ctypes.cast(buf, ctypes.c_void_p), size)
    err = ctypes.get_errno() if rc != 0 else 0
    return err, buf.raw[:size]


def _u32(value: int) -> bytes:
    return int(value).to_bytes(4, sys.byteorder, signed=False)


def _i32(value: int) -> bytes:
    return int(value).to_bytes(4, sys.byteorder, signed=True)


def _as_i32(raw: bytes) -> int:
    return int.from_bytes(raw[:4], sys.byteorder, signed=True)


def _errname(err: int) -> str:
    import errno as e

    return e.errorcode.get(err, str(err)) if err else "OK"


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else (
        REPO / "docs" / "evidence" / "v2-tel-01-refmac-audit-probe.json")

    if sys.platform != "darwin":
        print(f"REFUSED: Darwin-only; this is {sys.platform}", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("REFUSED: /dev/auditpipe is crw------- root:wheel, so this "
              "needs root.\nRun: sudo python3 " + str(Path(__file__).resolve()),
              file=sys.stderr)
        return 2

    uname = os.uname()
    report: dict = {
        "task": "V2-TEL-01",
        "profile": "REF-MAC/darwin-native",
        "kernel": uname.release,
        "machine": uname.machine,
        "mechanism": "BSM kernel audit via /dev/auditpipe, auditon(2) direct",
        "daemon": "none -- auditd is blocked by AMFI launch constraints "
                  "(KF-112); this probe does not use it",
        "entry_points": ["annulon.collectors.bsm.sensor:BsmAuditSensor"],
        "questions": {},
        "measurements": {},
        "limitations": [],
    }

    # ---- capture what we must put back -----------------------------
    err, raw = auditon(A_GETCOND, None, 4)
    original_cond = _as_i32(raw) if not err else None
    report["audit_condition_at_start"] = {
        "errno": _errname(err),
        "value": original_cond,
        "name": _CONDITIONS.get(original_cond, "unknown"),
    }
    # This single answer decides whether the mechanism is reachable at
    # all without an Apple-granted entitlement.
    report["questions"]["auditon_readable_as_root"] = err == 0

    err_pol, raw_pol = auditon(A_GETPOLICY, None, 4)
    original_policy = _as_i32(raw_pol) if not err_pol else None
    report["audit_policy_at_start"] = {
        "errno": _errname(err_pol), "value": original_policy}

    err_mask, raw_mask = auditon(A_GETKMASK, None, 8)
    original_mask = raw_mask if not err_mask else None
    report["audit_kmask_at_start"] = {
        "errno": _errname(err_mask),
        "success": int.from_bytes(raw_mask[0:4], sys.byteorder) if not err_mask else None,
        "failure": int.from_bytes(raw_mask[4:8], sys.byteorder) if not err_mask else None,
    }

    enabled_by_us = False
    policy_set_by_us = False
    mask_set_by_us = False

    try:
        # ---- policy: count drops, never halt the machine -----------
        if original_policy is not None:
            policy = (original_policy | AUDIT_CNT | AUDIT_ARGV) & ~AUDIT_AHLT
            assert not (policy & AUDIT_AHLT), (
                "refusing to set AUDIT_AHLT: it halts the system when an "
                "audit record cannot be written")
            err_sp, _ = auditon(A_SETPOLICY, _i32(policy), 4)
            report["policy_set"] = {"errno": _errname(err_sp),
                                    "value": policy,
                                    "ahlt_set": bool(policy & AUDIT_AHLT)}
            policy_set_by_us = err_sp == 0

        # ---- global preselection: process + network ----------------
        classes = CLASS_PROCESS | CLASS_NETWORK
        err_sm, _ = auditon(A_SETKMASK, _u32(classes) + _u32(classes), 8)
        report["kmask_set"] = {"errno": _errname(err_sm), "classes": classes}
        mask_set_by_us = err_sm == 0

        # ---- enable auditing ---------------------------------------
        if original_cond != AUC_AUDITING:
            err_sc, _ = auditon(A_SETCOND, _i32(AUC_AUDITING), 4)
            report["questions"]["auditon_setcond_permitted"] = err_sc == 0
            report["setcond"] = {"errno": _errname(err_sc)}
            enabled_by_us = err_sc == 0
            if err_sc:
                report["limitations"].append(
                    f"auditon(A_SETCOND, AUC_AUDITING) refused with "
                    f"{_errname(err_sc)}. /usr/sbin/auditd carries the "
                    f"Apple-private entitlement "
                    f"com.apple.private.protected-audit-control, so audit "
                    f"control is plausibly gated on an entitlement no "
                    f"third party can obtain. If so this mechanism is "
                    f"closed to us and ADR-062's ALTERNATIVE_ANALYSIS must "
                    f"be reopened.")
        else:
            report["questions"]["auditon_setcond_permitted"] = (
                "NOT_NEEDED: auditing was already enabled")

        err_c2, raw_c2 = auditon(A_GETCOND, None, 4)
        now_cond = _as_i32(raw_c2) if not err_c2 else None
        report["audit_condition_after_enable"] = {
            "value": now_cond, "name": _CONDITIONS.get(now_cond, "unknown")}

        # ---- the device, and our reconstructed ioctl numbers -------
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        sensor = BsmAuditSensor(host_id=uname.nodename)
        ok, detail = sensor.preflight()
        report["preflight"] = {"ok": ok, "detail": detail}
        if not ok:
            report["questions"]["records_arrive"] = "BLOCKED: preflight"
            return _finish(report, out, 1)

        sensor.start()
        report["configuration"] = sensor.configuration()
        report["ioctl_support"] = dict(sensor._pipe.ioctl_support)
        stats0 = sensor.kernel_stats()
        report["kernel_stats_at_start"] = stats0

        # Question 2: were the reconstructed request numbers right?
        answered = [k for k, v in sensor._pipe.ioctl_support.items() if v]
        report["questions"]["auditpipe_ioctls_answered"] = sorted(answered)
        report["questions"]["auditpipe_ioctl_numbers_correct"] = bool(answered)

        # Question 3: can this tier ever attest completeness?
        measurable = bool(stats0.get("loss_is_measurable"))
        report["questions"]["drop_counter_readable"] = measurable
        if not measurable:
            report["limitations"].append(
                "the kernel drop and truncate counters are unreadable on "
                "this pipe, so loss is unknown rather than zero and "
                "absence from this tier is not evidence")

        # ---- workloads ---------------------------------------------
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)
        port = listener.getsockname()[1]
        report["positive_control"] = {
            "destination": f"127.0.0.1:{port}",
            "reachable": True,
            "note": "a real listener. A connect to an unroutable address "
                    "cannot fail and therefore measures nothing; "
                    "V2-REL-01 made that mistake with TEST-NET-3.",
        }

        sensor._pipe.flush()
        time.sleep(0.2)

        held = _connect_hold(port, 0.4)
        quick = [_connect_die(port) for _ in range(20)]
        v6_port, v6_ran = _connect_v6()

        # Accept pending connections so nothing blocks.
        listener.setblocking(False)
        for _ in range(64):
            try:
                conn, _addr = listener.accept()
                conn.close()
            except OSError:
                break
        time.sleep(0.5)

        records = 0
        process_events = 0
        connects = []
        deadline = time.time() + 6.0
        while time.time() < deadline:
            batch = sensor.drain_all(timeout=0.3, limit=20000)
            records += batch.records
            process_events += len(batch.events)
            connects.extend(batch.observations)
            if not batch.records and connects:
                break

        health = sensor.health()
        report["measurements"] = {
            "records_read": records,
            "process_events": process_events,
            "connect_observations": len(connects),
            "decode_errors": health.stats.decode_errors,
            "partial_tails": sensor._pipe.partial_tails,
            "backpressure_events": sensor._pipe.backpressure_events,
            "attests_completeness": health.attests_completeness,
            "trustworthy_absence": health.trustworthy_absence,
            "blind_spot": health.blind_spot,
            "kernel_stats_at_end": sensor.kernel_stats(),
        }
        report["questions"]["records_arrive"] = records > 0
        report["questions"]["connect_records_arrive"] = len(connects) > 0

        # Question 5: the entire point of the tier.
        seen = {o.process.pid for o in connects}
        attributed = [p for p in quick if p in seen]
        report["measurements"]["short_lived_workloads"] = len(quick)
        report["measurements"]["short_lived_attributed"] = len(attributed)
        report["questions"]["short_lived_attributed"] = (
            f"{len(attributed)} of {len(quick)}")
        report["questions"]["long_lived_attributed"] = held in seen
        report["questions"]["note"] = (
            "short-lived workloads connect and _exit immediately. On the "
            "Linux tracefs tier these carry no uid because the process is "
            "gone before /proc can be read: V2-REL-01 measured 37 of 54 "
            "starts unenrichable. Reported separately from the long-lived "
            "case so 'the easy one worked' cannot read as success.")

        # Question 4: KF-107.
        report["questions"]["kf_107_ipv6_port"] = _kf107(connects, v6_port,
                                                        v6_ran)

        report["sample_observations"] = [
            {"pid": o.process.pid,
             "confidence": o.process.confidence.value,
             "remote": f"{o.remote.address}:{o.remote.port}" if o.remote else None,
             "transport": o.transport.value,
             "outcome": o.outcome.value,
             "destination_semantic": o.destination_semantic}
            for o in connects[:6]
        ]

        if not records:
            report["limitations"].append(
                "no audit records were read at all. The subsystem may be "
                "present but inert on this release, which would make the "
                "mechanism unavailable regardless of the adapter's "
                "correctness.")

        sensor.stop()
        listener.close()
        return _finish(report, out, 0)

    finally:
        notes = []
        if mask_set_by_us and original_mask is not None:
            e, _ = auditon(A_SETKMASK, original_mask, 8)
            notes.append(f"kmask restored: {_errname(e)}")
        if policy_set_by_us and original_policy is not None:
            e, _ = auditon(A_SETPOLICY, _i32(original_policy), 4)
            notes.append(f"policy restored: {_errname(e)}")
        if enabled_by_us and original_cond is not None:
            e, _ = auditon(A_SETCOND, _i32(original_cond), 4)
            notes.append(
                f"audit condition restored to "
                f"{_CONDITIONS.get(original_cond, original_cond)}: "
                f"{_errname(e)}")
        if notes:
            print("[refmac-probe] cleanup: " + "; ".join(notes),
                  file=sys.stderr)
        else:
            print("[refmac-probe] cleanup: nothing to restore",
                  file=sys.stderr)


def _connect_hold(port: int, seconds: float) -> int:
    code = (f"import socket,time,os\n"
            f"s=socket.create_connection(('127.0.0.1',{port}),timeout=2)\n"
            f"time.sleep({seconds})\ns.close()\nprint(os.getpid())\n")
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return -1


def _connect_die(port: int) -> int:
    """Connect and leave immediately, with no cleanup.

    ``os._exit`` skips interpreter shutdown so the process is gone as
    fast as the platform allows -- this is the case the tier exists for.
    """
    code = (f"import socket,os\n"
            f"s=socket.create_connection(('127.0.0.1',{port}),timeout=2)\n"
            f"os.write(1,str(os.getpid()).encode())\nos._exit(0)\n")
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return -1


def _connect_v6() -> tuple[int, bool]:
    try:
        v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        v6.bind(("::1", 0))
        v6.listen(8)
        port = v6.getsockname()[1]
        code = (f"import socket\n"
                f"s=socket.create_connection(('::1',{port}),timeout=2)\n"
                f"s.close()\n")
        subprocess.run([sys.executable, "-c", code], capture_output=True)
        v6.close()
        return port, True
    except OSError:
        return 0, False


def _kf107(connects, v6_port: int, ran: bool) -> object:
    """Which byte order the *kernel* uses for an IPv6 port.

    libbsm omits the conversion here that it applies to sock_inet32 and
    socket_ex, so the golden fixtures cannot settle it. Only a record the
    kernel wrote can.
    """
    if not ran or not v6_port:
        return "NOT_RUN: no IPv6 connect was attempted"
    seen = [o for o in connects
            if o.remote and ":" in (o.remote.address or "")]
    if not seen:
        return "NOT_RUN: no IPv6 connect record was captured"
    ports = sorted({o.remote.port for o in seen})
    swapped = ((v6_port & 0xFF) << 8) | (v6_port >> 8)
    if v6_port in ports:
        verdict = ("big-endian confirmed: the parser is right and libbsm is "
                   "the outlier")
    elif swapped in ports:
        verdict = ("byte-swapped: the kernel agrees with libbsm and the "
                   "parser must change")
    else:
        verdict = "inconclusive: no captured port matched either reading"
    return {"listener_port": v6_port, "ports_reported": ports,
            "big_endian_matches": v6_port in ports,
            "byte_swapped_matches": swapped in ports, "verdict": verdict}


def _finish(report: dict, out: Path, status: int) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    print(f"\n[refmac-probe] evidence written to {out}", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
