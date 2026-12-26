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

``auditd`` was never the requirement. It manages *trail files*, so this
probe does that part itself and skips the daemon: no file under ``/etc``
and no process Apple's launch constraints can veto.

It does write a trail, and the second run is why. Run 1 assumed
``auditon(A_SETCOND, AUC_AUDITING)`` was the enabling act; it returned
success and the condition stayed ``AUC_NOAUDIT`` (KF-113), because
``audit_enabled`` is set by attaching a trail vnode through
``auditctl(2)``. Run 2 made that call and it refused with ``ENOENT``:
the kernel opens the path with ``FWRITE | O_APPEND`` and no ``O_CREAT``,
so the file has to exist first (KF-115). The trail therefore lives in a
directory this probe creates, owns at mode 0700, truncates and deletes.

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
import errno as _errno
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "development" / "src"))

# auditon(2) commands, from bsm/audit.h in the macOS SDK.
A_GETKMASK = 4
A_SETKMASK = 5
A_GETCLASS = 22
A_SETCLASS = 23
A_GETPINFO = 24
A_SETPMASK = 25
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
_libc.auditctl.argtypes = [ctypes.c_char_p]
_libc.auditctl.restype = ctypes.c_int
_libc.getaudit_addr.argtypes = [ctypes.c_void_p, ctypes.c_int]
_libc.getaudit_addr.restype = ctypes.c_int

#: sizeof(auditinfo_addr_t) and its field offsets, from compiling
#: bsm/audit.h on this SDK: auid@0, mask@4 (two u32), asid@36, flags@40.
_AUDITINFO_ADDR_SIZE = 48

AUDIT_CLASS_FILE = Path("/etc/security/audit_class")
AUDIT_EVENT_FILE = Path("/etc/security/audit_event")

#: Where the kernel writes the audit trail while this probe runs. A trail
#: is unavoidable: ``A_SETCOND`` alone only clears the *suspended* flag,
#: and the kernel's ``audit_enabled`` is set when a trail vnode is
#: attached. The first run proved this -- ``A_SETCOND`` returned success
#: and ``A_GETCOND`` still reported ``AUC_NOAUDIT`` (KF-113). So the
#: trail goes somewhere this probe owns and deletes, never the system
#: default location.
TRAIL_DIR = Path("/var/audit/annulon-probe")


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


def auditctl(path: bytes | None) -> int:
    """Attach or detach the kernel audit trail. Returns errno, 0 on success.

    ``auditctl(NULL)`` detaches. This is the call that actually turns
    auditing on: it is normally made by ``auditd``, which AMFI will not
    let us run (KF-112), but the syscall itself is declared in
    ``bsm/audit.h`` and exported by libSystem, so the daemon is not
    required to reach it.
    """
    ctypes.set_errno(0)
    rc = _libc.auditctl(path)
    return ctypes.get_errno() if rc != 0 else 0


def _own_audit_session() -> dict:
    """This process's audit identity and preselection mask.

    Children inherit it, so it is what the workloads run under. Reported
    because run 3 read zero records and the first thing to rule out is
    that the processes being watched were never selected for audit.
    """
    buf = ctypes.create_string_buffer(_AUDITINFO_ADDR_SIZE)
    ctypes.set_errno(0)
    rc = _libc.getaudit_addr(ctypes.cast(buf, ctypes.c_void_p),
                             _AUDITINFO_ADDR_SIZE)
    if rc != 0:
        return {"errno": _errname(ctypes.get_errno())}
    raw = buf.raw
    u32 = lambda off: int.from_bytes(raw[off:off + 4], sys.byteorder)
    return {
        "errno": "OK",
        "auid": u32(0),
        "mask_success": f"{u32(4):#010x}",
        "mask_failure": f"{u32(8):#010x}",
        "asid": u32(36),
        "selects_process_class": bool(u32(4) & CLASS_PROCESS),
        "selects_network_class": bool(u32(4) & CLASS_NETWORK),
    }


#: sizeof(auditpinfo_t) from compiling bsm/audit.h on this SDK:
#: pid@0, auid@4, mask@8 (two u32), termid@16, asid@24.
_AUDITPINFO_SIZE = 28


def _process_mask(pid: int) -> dict:
    """The preselection mask the kernel holds for ``pid`` (A_GETPINFO)."""
    payload = int(pid).to_bytes(4, sys.byteorder, signed=True) + bytes(24)
    err, raw = auditon(A_GETPINFO, payload, _AUDITPINFO_SIZE)
    if err:
        return {"errno": _errname(err)}
    u32 = lambda off: int.from_bytes(raw[off:off + 4], sys.byteorder)
    return {"errno": "OK", "pid": pid, "auid": u32(4),
            "success": u32(8), "failure": u32(12), "asid": u32(24)}


def _set_process_mask(pid: int, success: int, failure: int) -> int:
    payload = (int(pid).to_bytes(4, sys.byteorder, signed=True) + bytes(4)
               + _u32(success) + _u32(failure) + bytes(12))
    err, _ = auditon(A_SETPMASK, payload, _AUDITPINFO_SIZE)
    return err


def _child_reported_mask() -> dict:
    """What a freshly spawned child says its own mask is. The workloads
    are children, so this -- not the parent's view -- is the mask the
    measurement actually runs under."""
    code = ("import ctypes,ctypes.util,sys\n"
            "l=ctypes.CDLL(ctypes.util.find_library('System'),use_errno=True)\n"
            "b=ctypes.create_string_buffer(48)\n"
            "rc=l.getaudit_addr(b,48)\n"
            "r=b.raw\n"
            "f=lambda o:int.from_bytes(r[o:o+4],sys.byteorder)\n"
            "print(rc,f(4),f(8))\n")
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    try:
        rc, ok, fail = (int(x) for x in proc.stdout.split())
    except ValueError:
        return {"error": (proc.stderr or proc.stdout).strip()[:120]}
    return {"rc": rc, "success": f"{ok:#010x}", "failure": f"{fail:#010x}"}


def _system_event_classes() -> tuple[dict[int, int], str]:
    """The event-to-class mapping the system itself ships, parsed from
    ``/etc/security``. Quoted from the host rather than remembered:
    the lesson of KF-118.

    Returns ``({event: class_mask}, source_note)``; an empty mapping if
    the files cannot be read, which the caller reports and does not
    paper over.
    """
    try:
        names: dict[str, int] = {}
        for line in AUDIT_CLASS_FILE.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            mask, name, *_ = line.split(":")
            names[name] = int(mask, 16)
        mapping: dict[int, int] = {}
        for line in AUDIT_EVENT_FILE.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            mask = 0
            for cls in parts[3].split(","):
                mask |= names.get(cls.strip(), 0)
            mapping[int(parts[0])] = mask
        return mapping, f"{AUDIT_EVENT_FILE} + {AUDIT_CLASS_FILE}"
    except (OSError, ValueError) as exc:
        return {}, f"UNREADABLE: {exc}"


def _get_event_class(event: int) -> tuple[int, int | None]:
    """(errno, class mask) the kernel currently maps ``event`` to."""
    err, raw = auditon(A_GETCLASS, _u32(event) + _u32(0), 8)
    if err:
        return err, None
    return 0, int.from_bytes(raw[4:8], sys.byteorder)


def _set_event_class(event: int, mask: int) -> int:
    err, _ = auditon(A_SETCLASS, _u32(event) + _u32(mask), 8)
    return err


def _u32(value: int) -> bytes:
    return int(value).to_bytes(4, sys.byteorder, signed=False)


def _i32(value: int) -> bytes:
    return int(value).to_bytes(4, sys.byteorder, signed=True)


def _as_i32(raw: bytes) -> int:
    return int.from_bytes(raw[:4], sys.byteorder, signed=True)


_EPERM = _errno.EPERM
_EACCES = _errno.EACCES
_EINVAL = _errno.EINVAL
_ENOTTY = _errno.ENOTTY


def _errname(err: int) -> str:
    return _errno.errorcode.get(err, str(err)) if err else "OK"


# The _IOC encoding, duplicated here deliberately. The sweep's job is to
# audit the numbers auditpipe.py uses, so importing its helpers would
# make it agree with itself by construction.
_IOCPARM_MASK = 0x1FFF
_IOC_OUT = 0x40000000


def _ior_raw(group: str, number: int, size: int) -> int:
    return (_IOC_OUT | ((size & _IOCPARM_MASK) << 16)
            | (ord(group) << 8) | number)


#: Command numbers to sweep: the main block, a margin past it, and the
#: separate statistics block the header puts at 100-103.
_SWEEP_RANGES = (range(1, 27), range(98, 108))


def _sweep_ioctl_table(fd: int) -> dict:
    """Ask ``/dev/auditpipe`` which command numbers it implements.

    The numbers in ``auditpipe.py`` are now quoted from Apple's header --
    ``security/audit/audit_ioctl.h``, which does ship in the public SDK
    under that path even though ``bsm/audit_ioctl.h`` does not (KF-118).
    So this sweep is no longer how the numbers are *found*. It is how the
    header is checked against the kernel actually running, which is a
    different claim: a header is a compile-time assertion, and only the
    device can say what it implements.

    For each command number it issues a read-type ioctl at both widths
    and records the errno:

    * ``ENOTTY`` -- the kernel has no such command. Our number is wrong,
      or the command does not exist on this release.
    * anything else, or success -- the command *is* implemented. The
      argument may be wrong, which is a far smaller problem than a wrong
      number and a different one.

    A read-type ioctl with a zeroed buffer is chosen because it cannot
    change kernel state: nothing here reconfigures the pipe. Only the
    numbers are being asked about.
    """
    table: dict[str, dict] = {}
    for number in [n for r in _SWEEP_RANGES for n in r]:
        widths: dict[str, str] = {}
        for size in (4, 8):
            try:
                fcntl.ioctl(fd, _ior_raw("A", number, size),
                            struct.pack(f"{size}s", b"\x00" * size), True)
                widths[f"{size}B"] = "OK"
            except OSError as exc:
                widths[f"{size}B"] = _errname(exc.errno)
        implemented = any(v != "ENOTTY" for v in widths.values())
        table[str(number)] = {"implemented": implemented, "read": widths}
    present = [n for n, v in table.items() if v["implemented"]]
    return {
        "method": "read-type ioctl at 4 and 8 bytes per command number; "
                  "ENOTTY at both widths means the command does not "
                  "exist. No write-type request is issued, so the sweep "
                  "cannot reconfigure the pipe.",
        "numbers_tried": [[r.start, r.stop - 1] for r in _SWEEP_RANGES],
        "implemented_commands": present,
        "absent_commands": [n for n, v in table.items()
                            if not v["implemented"]],
        "detail": table,
    }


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

    report["own_audit_session"] = _own_audit_session()

    enabled_by_us = False
    policy_set_by_us = False
    mask_set_by_us = False
    #: event -> the class the kernel held before this probe changed it.
    classes_changed: dict[int, int] = {}
    trail = None
    #: this process's mask before the probe changed it, if it did.
    own_mask_before: tuple[int, int] | None = None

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

        # ---- the kernel's event-to-class table ---------------------
        # Run 3's result: auditing on, every ioctl answering, this
        # process's own mask selecting everything -- and the kernel
        # inserted nothing into the pipe. Preselection asks whether an
        # event's CLASS is in a mask, and the kernel's event-to-class
        # table is not built in: auditd loads it from
        # /etc/security/audit_event with A_SETCLASS at startup. auditd
        # cannot run here (KF-112), so the hypothesis is that every
        # event maps to class 0 and therefore matches no mask at all,
        # however permissive. This block tests that instead of assuming
        # it: read the table first, and change only what differs.
        from annulon.collectors.bsm.records import AuditEvent

        wanted_events = sorted({int(e) for e in AuditEvent})
        system_classes, class_source = _system_event_classes()
        table: dict[str, dict] = {}
        for event in wanted_events:
            err_g, before = _get_event_class(event)
            entry: dict = {"kernel_class_before":
                           f"{before:#010x}" if before is not None
                           else _errname(err_g)}
            want = system_classes.get(event)
            entry["system_file_class"] = (
                f"{want:#010x}" if want is not None else "NOT_LISTED")
            if before is not None and want and before != want:
                err_s = _set_event_class(event, want)
                entry["set"] = _errname(err_s)
                if err_s == 0:
                    classes_changed[event] = before
                # Read it back. A_SETCOND returned OK and changed
                # nothing (KF-113); a set is not believed until re-read.
                _, after = _get_event_class(event)
                entry["kernel_class_after"] = (
                    f"{after:#010x}" if after is not None else "UNREADABLE")
            table[str(event)] = entry
        unmapped = [e for e, v in table.items()
                    if v["kernel_class_before"] == "0x00000000"]
        report["event_class_table"] = {
            "source": class_source,
            "events": table,
            "unmapped_at_start": unmapped,
            "note": "an event the kernel maps to class 0 matches no "
                    "preselection mask, so it is never audited whatever "
                    "the masks say. auditd normally loads this table.",
        }
        report["questions"]["class_table_was_populated"] = (
            not unmapped if table else "NOT_RUN: no events queried")
        if unmapped:
            report["limitations"].append(
                f"{len(unmapped)} of {len(table)} events this adapter "
                f"consumes were mapped to class 0 in the kernel at start "
                f"-- the table auditd would have loaded was empty. An "
                f"adapter that does not load it itself reads nothing on "
                f"a host where auditd cannot run, while every health "
                f"check passes.")

        # ---- this process's own preselection mask ------------------
        # Run 4 measured, as root, that this process carries mask 0/0.
        # The same call made unprivileged in the same audit session
        # returns 0xffffffff, and run 3's "preselection is ruled out"
        # rested on that unprivileged reading (KF-121). Which of the two
        # the kernel acts on is not assumed here: the mask is read three
        # ways, set for this pid only, re-read, and a child is asked
        # what it inherited. The parent's mask is read before and after
        # so that a change wider than this one process is visible.
        me, parent = os.getpid(), os.getppid()
        before_me = _process_mask(me)
        before_parent = _process_mask(parent)
        mask_report: dict = {"self_before": before_me,
                             "parent_before": before_parent,
                             "child_before": _child_reported_mask()}
        if before_me.get("errno") == "OK":
            want = CLASS_PROCESS | CLASS_NETWORK
            err_pm = _set_process_mask(
                me, before_me["success"] | want, before_me["failure"] | want)
            mask_report["set"] = _errname(err_pm)
            if err_pm == 0:
                own_mask_before = (before_me["success"],
                                   before_me["failure"])
            mask_report["self_after"] = _process_mask(me)
            mask_report["parent_after"] = _process_mask(parent)
            mask_report["child_after"] = _child_reported_mask()
            mask_report["changed_beyond_this_process"] = (
                mask_report["parent_after"] != before_parent)
        report["process_mask"] = mask_report

        # ---- enable auditing ---------------------------------------
        # Two steps, and the first run showed why both are needed.
        # A_SETCOND clears the kernel's "suspended" flag; it does NOT set
        # `audit_enabled`, which is what A_GETCOND actually reports on.
        # That is set when a trail vnode is attached via auditctl(2).
        # Hence the first run's result: A_SETCOND returned success and
        # the condition stayed AUC_NOAUDIT (KF-113).
        if original_cond != AUC_AUDITING:
            err_sc, _ = auditon(A_SETCOND, _i32(AUC_AUDITING), 4)
            report["questions"]["auditon_setcond_permitted"] = err_sc == 0
            report["setcond"] = {"errno": _errname(err_sc)}
            enabled_by_us = err_sc == 0
        else:
            report["questions"]["auditon_setcond_permitted"] = (
                "NOT_NEEDED: auditing was already enabled")

        TRAIL_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(TRAIL_DIR, 0o700)
        trail = TRAIL_DIR / (
            time.strftime("%Y%m%d%H%M%S") + ".not_terminated")
        # The kernel opens this path with FWRITE | O_APPEND and no
        # O_CREAT, so it must already exist. Run 2 did not create it and
        # auditctl refused with ENOENT (KF-115).
        trail_created = None
        try:
            fd = os.open(str(trail), os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            os.close(fd)
            trail_created = True
        except OSError as exc:
            trail_created = _errname(exc.errno)

        err_ctl = auditctl(str(trail).encode())
        trail_attached = err_ctl == 0
        report["auditctl"] = {
            "errno": _errname(err_ctl),
            "trail": str(trail),
            "trail_file_created": trail_created,
            "note": "attaching a trail vnode is what sets the kernel's "
                    "audit_enabled flag; A_SETCOND alone does not "
                    "(KF-113). The kernel opens the path without O_CREAT, "
                    "so the file is created here first (KF-115). The "
                    "trail is written here, never to the system default "
                    "location, and is truncated and deleted on exit."}
        report["questions"]["auditctl_permitted"] = trail_attached
        if not trail_attached:
            # Run 2 recorded this refusal as possible evidence of an
            # Apple-private entitlement gate. ENOENT does not support
            # that reading and the limitation should not have said it did
            # (KF-116). Only a permission errno is evidence about
            # permission.
            if err_ctl in (_EPERM, _EACCES):
                report["limitations"].append(
                    f"auditctl refused with {_errname(err_ctl)}, a "
                    f"permission refusal. /usr/sbin/auditd carries the "
                    f"Apple-private entitlement "
                    f"com.apple.private.protected-audit-control, so the "
                    f"enable path may be gated on an entitlement no "
                    f"third party can obtain. If so this mechanism is "
                    f"closed to us and ADR-062's ALTERNATIVE_ANALYSIS "
                    f"must be reopened.")
            else:
                report["limitations"].append(
                    f"auditctl refused with {_errname(err_ctl)}. That is "
                    f"not a permission errno, so it is evidence about "
                    f"this probe's use of the syscall and not about "
                    f"whether the syscall is gated. The entitlement "
                    f"question stays NOT_RUN until a permission refusal "
                    f"is actually observed.")

        err_c2, raw_c2 = auditon(A_GETCOND, None, 4)
        now_cond = _as_i32(raw_c2) if not err_c2 else None
        report["audit_condition_after_enable"] = {
            "value": now_cond, "name": _CONDITIONS.get(now_cond, "unknown")}
        # The check the first run lacked: did the condition actually move?
        # A call that returns success and changes nothing is worse than
        # one that fails, because it reads as progress.
        report["questions"]["auditing_actually_enabled"] = (
            now_cond == AUC_AUDITING)
        if now_cond != AUC_AUDITING:
            report["limitations"].append(
                f"the audit condition is "
                f"{_CONDITIONS.get(now_cond, now_cond)} after both "
                f"A_SETCOND and auditctl succeeded, so no records can "
                f"flow and every measurement below is NOT_RUN rather "
                f"than a negative result")

        # ---- the device, and our reconstructed ioctl numbers -------
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        sensor = BsmAuditSensor(host_id=uname.nodename)
        ok, detail = sensor.preflight()
        report["preflight"] = {"ok": ok, "detail": detail}
        if not ok:
            report["questions"]["records_arrive"] = "BLOCKED: preflight"
            return _finish(report, out, 1)

        sensor.start()
        # Tally every record the pipe hands over, by event and by
        # whether its subject is one of ours. Run 4 read one record and
        # could not say what it was.
        event_tally: dict[int, int] = {}
        subject_pids: set[int] = set()
        #: (pid, raw return status) for every connect record, before the
        #: sensor's outcome table has interpreted it.
        connect_status: list[tuple[int | None, int | None]] = []
        _real_drain = sensor._pipe.drain

        def _tallying_drain(*args, **kwargs):
            got = _real_drain(*args, **kwargs)
            for rec in got:
                event_tally[rec.event] = event_tally.get(rec.event, 0) + 1
                if rec.subject is not None:
                    subject_pids.add(rec.subject.pid)
                if rec.event == 32:
                    connect_status.append(
                        (rec.subject.pid if rec.subject else None,
                         rec.return_status))
            return got

        sensor._pipe.drain = _tallying_drain
        report["configuration"] = sensor.configuration()
        report["ioctl_support"] = dict(sensor._pipe.ioctl_support)
        stats0 = sensor.kernel_stats()
        report["kernel_stats_at_start"] = stats0

        # Question 2: were the reconstructed request numbers right?
        #
        # Run 2 answered this with `bool(answered)`, which was True while
        # four of the ten requests were being refused -- a claim about
        # every number resting on a check that one number passed. The
        # §52 family, and it hid the very gap the probe exists to find.
        # Now the unanswered ones are named, their errnos are reported,
        # and "correct" requires all of them. The numbers themselves are
        # no longer reconstructed: they are quoted from Apple's header
        # (KF-117, KF-118).
        support = dict(sensor._pipe.ioctl_support)
        answered = sorted(k for k, v in support.items() if v)
        refused = sorted(k for k, v in support.items() if not v)
        report["ioctl_errors"] = dict(sensor._pipe.ioctl_errors)
        report["questions"]["auditpipe_ioctls_answered"] = answered
        report["questions"]["auditpipe_ioctls_refused"] = refused
        report["questions"]["auditpipe_ioctl_numbers_correct"] = (
            True if not refused else
            f"NO: {len(refused)} of {len(support)} refused -- {refused}")

        # And the measurement that replaces reconstruction entirely: ask
        # the kernel which command numbers exist. ENOTTY means no such
        # command; any other errno means the command is there and the
        # argument is what it dislikes. bsm/audit_ioctl.h is not in the
        # public SDK, so this sweep -- not my reading of OpenBSM -- is
        # the authority for every number in auditpipe.py.
        report["ioctl_table_sweep"] = _sweep_ioctl_table(sensor._pipe._fd)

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

        held = _connect_hold(port, 0.3)
        quick = [_connect_die(port) for _ in range(20)]
        refused_pid, refused_port = _connect_refused()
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
        end_stats = report["measurements"]["kernel_stats_at_end"]
        report["measurements"]["stream_is_live"] = bool(
            end_stats.get("stream_is_live"))
        # The discriminating measurement. If the trail grew while the
        # pipe received nothing, records are being generated and the
        # fault is pipe-side (preselection). If the trail is empty too,
        # nothing is being generated and the fault is upstream of both.
        try:
            report["measurements"]["trail_bytes"] = (
                os.stat(trail).st_size if trail is not None else None)
        except OSError as exc:
            report["measurements"]["trail_bytes"] = _errname(exc.errno)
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

        ours = set(quick) | {held}
        report["records_by_event"] = {
            str(k): v for k, v in sorted(event_tally.items())}
        report["subjects"] = {
            "distinct_pids_seen": len(subject_pids),
            "workload_pids": len(ours),
            "workload_pids_seen_in_any_record": len(ours & subject_pids),
        }
        report["decode_failures"] = list(sensor._pipe.decode_failures)
        refused_seen = [st for pid, st in connect_status if pid == refused_pid]
        report["questions"]["kf_124_refused_connect_status"] = (
            {"raw_status_in_record": refused_seen,
             "darwin_errno_ECONNREFUSED": 61,
             "bsm_errno_ECONNREFUSED": 146,
             "kernel_writes_bsm_numbering": (
                 True if 146 in refused_seen else
                 False if 61 in refused_seen else "UNDETERMINED")}
            if refused_seen else
            "NOT_RUN: no connect record for the refused workload")
        report["connect_status_tally"] = {
            str(k): sum(1 for _, st in connect_status if st == k)
            for k in sorted({st for _, st in connect_status
                             if st is not None})}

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
            trail_bytes = report["measurements"]["trail_bytes"]
            where = (
                "the trail file grew, so records are generated and the "
                "pipe's own preselection is what excluded them"
                if isinstance(trail_bytes, int) and trail_bytes > 0 else
                "the trail file is empty too, so no record was generated "
                "at all and the fault is upstream of the pipe")
            report["limitations"].append(
                f"no audit records were read, and the kernel reports "
                f"{end_stats.get('inserts')} inserted into this pipe; "
                f"{where}. Every attribution measurement in this "
                f"artifact is NOT_RUN, not a negative result.")

        sensor.stop()
        listener.close()
        return _finish(report, out, 0)

    finally:
        notes = []
        # Order matters, and run 2 had it wrong. Suspend record
        # generation FIRST, so the kernel has stopped writing before the
        # trail is touched; only then detach and delete.
        if enabled_by_us and original_cond is not None:
            e, _ = auditon(A_SETCOND, _i32(original_cond), 4)
            notes.append(
                f"audit condition restored to "
                f"{_CONDITIONS.get(original_cond, original_cond)}: "
                f"{_errname(e)}")
        # auditctl(NULL) is the documented *refusal* on this lineage --
        # the syscall requires a path -- so EINVAL here is expected and
        # is not a failed detach. Truncating the trail to zero before
        # unlinking bounds the disk cost whether or not the vnode is
        # still held, which is why the deletion does not depend on the
        # detach succeeding.
        e_detach = auditctl(None)
        notes.append(
            f"trail detach attempt: {_errname(e_detach)}"
            f"{' (expected: NULL path is refused)' if e_detach == _EINVAL else ''}")
        if TRAIL_DIR.exists():
            import shutil

            try:
                for child in TRAIL_DIR.iterdir():
                    if child.is_file():
                        os.truncate(child, 0)
                shutil.rmtree(TRAIL_DIR)
                notes.append(f"{TRAIL_DIR} truncated and removed")
            except OSError as exc:
                notes.append(f"{TRAIL_DIR} NOT removed: {exc}")
        if own_mask_before is not None:
            e = _set_process_mask(os.getpid(), *own_mask_before)
            notes.append(f"own audit mask restored: {_errname(e)}")
        if classes_changed:
            failed = [ev for ev, cls in classes_changed.items()
                      if _set_event_class(ev, cls) != 0]
            notes.append(
                f"event classes restored: "
                f"{len(classes_changed) - len(failed)} of "
                f"{len(classes_changed)}"
                + (f" (FAILED: {failed})" if failed else ""))
        if mask_set_by_us and original_mask is not None:
            e, _ = auditon(A_SETKMASK, original_mask, 8)
            notes.append(f"kmask restored: {_errname(e)}")
        if policy_set_by_us and original_policy is not None:
            e, _ = auditon(A_SETPOLICY, _i32(original_policy), 4)
            notes.append(f"policy restored: {_errname(e)}")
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


def _connect_refused() -> tuple[int, int]:
    """Connect to a loopback port nothing listens on. Returns (pid, port).

    The point is the *number* the kernel writes for the failure. libbsm
    maps ECONNREFUSED (61 on Darwin) to BSM error 146, and the sensor's
    outcome table is keyed on 61. If the kernel writes 146 the table is
    wrong for every network failure but EPERM and EACCES, whose numbers
    coincide (KF-124). No offline fixture can tell which it is.
    """
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()                       # nothing listens here now
    code = (f"import socket,os\n"
            f"s=socket.socket()\n"
            f"r=s.connect_ex(('127.0.0.1',{port}))\n"
            f"os.write(1,(str(os.getpid())+' '+str(r)).encode())\n"
            f"os._exit(0)\n")
    proc = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True)
    try:
        pid, _local_errno = proc.stdout.split()
        return int(pid), port
    except ValueError:
        return -1, port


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

    # Hand the artifact back to the user who invoked sudo. Run 1 left a
    # root-owned file inside the repository, which the owner could then
    # not edit or annotate -- an evidence artifact nobody can touch is a
    # poor artifact, and chowning it afterwards needs root again.
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if uid is not None and gid is not None:
        try:
            os.chown(out, int(uid), int(gid))
        except (OSError, ValueError) as exc:
            print(f"[refmac-probe] could not chown {out}: {exc}",
                  file=sys.stderr)

    print(json.dumps(report, indent=2))
    print(f"\n[refmac-probe] evidence written to {out}", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
