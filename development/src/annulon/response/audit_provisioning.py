"""Turning kernel auditing on for the telemetry tier, and off again.

**Platform: Darwin.** The decisions are here; the system calls are in
``audit_darwin.py`` behind :class:`AuditKernel` (ADR-065). This module
imports no execution primitive and is held to the privileged-action
guards like every other.

What it does is the sequence REF-MAC runs 2 to 6 measured, in the order
they measured it, with each step read back -- because ``A_SETCOND``
returned success and changed nothing in run 1 (KF-113), a set is never
believed until it is re-read:

    snapshot -> policy -> kernel mask -> event classes -> process masks
             -> AUC_AUDITING -> trail file created, then attached

and it is built around the ways that can go wrong:

* **It refuses before it changes anything** when auditing is already
  active (the trail would be taken from whoever owns it), when the
  existing policy carries ``AUDIT_AHLT`` (an audit failure would then
  halt the machine), or when any value it would later have to restore
  cannot be read.
* **A failed step undoes the earlier ones.** There is no partially
  provisioned state to be left in.
* **A snapshot is on disk before the first change.** A broker killed
  without warning leaves auditing on; the next one restores from the
  file before it does anything else.
* **``AUDIT_AHLT`` is never written**, on any path, including restore
  of a snapshot that somehow contains it.

What it has not been shown to do is listed in ADR-065 and repeated in
``status()``: setting another process's mask is unmeasured, and a
process that starts in a new audit session is unselected until the next
sweep.
"""

from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, Protocol

from annulon.collectors.bsm.auditpipe import (
    AUDITPIPE_DEVICE, CLASS_NETWORK, CLASS_PROCESS, AuditPipe)
from annulon.collectors.bsm.records import AuditEvent
from annulon.response.telemetry import TelemetryUnavailable

__all__ = [
    "AuditKernel", "AuditProvisioner", "BsmAuditTelemetry", "SweepReport",
    "ProvisioningRefused", "ProvisioningFailed", "STATE_FILE",
    "A_GETKMASK", "A_SETKMASK", "A_GETCLASS", "A_SETCLASS", "A_GETPINFO",
    "A_SETPMASK", "A_GETPOLICY", "A_SETPOLICY", "A_GETCOND", "A_SETCOND",
    "AUC_AUDITING", "AUC_NOAUDIT", "AUDIT_CNT", "AUDIT_AHLT", "AUDIT_ARGV",
    "COND", "POLICY", "MASK", "EVCLASS", "PINFO",
]

# auditon(2) commands and values, from bsm/audit.h in the macOS SDK.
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

AUC_AUDITING = 1
AUC_NOAUDIT = 2

AUDIT_CNT = 0x0001
#: Halt the system when an audit record cannot be written. Never set by
#: this module, and a host that already has it set is refused.
AUDIT_AHLT = 0x0002
AUDIT_ARGV = 0x0004

# Structure layouts, native byte order, sizes checked against the
# compiler on REF-MAC: int (4), au_mask_t (8), au_evclass_map_t (8),
# auditpinfo_t (28: pid, auid, mask, termid, asid).
COND = struct.Struct("i")
POLICY = struct.Struct("i")
MASK = struct.Struct("II")
EVCLASS = struct.Struct("HxxI")
PINFO = struct.Struct("iIIIIIi")

AUDIT_CLASS_FILE = Path("/etc/security/audit_class")
AUDIT_EVENT_FILE = Path("/etc/security/audit_event")

STATE_FILE = "provisioned.json"
STATE_VERSION = 1
#: The state file is small. One that is not is not ours.
MAX_STATE_BYTES = 64 * 1024
#: The trail is rotated at this size. Nothing reads it; the kernel only
#: requires that it exist.
DEFAULT_MAX_TRAIL_BYTES = 16 * 1024 * 1024
_TRAIL_NAME = re.compile(r"trail-[0-9a-f]{16}\.bsm")
#: Bound on the event-definition files, which are read as root.
_MAX_DEFINITION_BYTES = 4 * 1024 * 1024


class ProvisioningRefused(Exception):
    """Declined before anything on the host was changed."""


class ProvisioningFailed(Exception):
    """A step failed after changes had been made. They were undone;
    ``restore_failures`` lists anything that could not be."""

    def __init__(self, message: str,
                 restore_failures: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.restore_failures = restore_failures


class _StepFailed(Exception):
    pass


class AuditKernel(Protocol):
    def auditon(self, command: int, payload: bytes) -> tuple[int, bytes]: ...
    def auditctl(self, path: str) -> int: ...
    def process_ids(self) -> tuple[int, ...]: ...


@dataclass
class SweepReport:
    """One pass over the process list.

    ``newly_selected`` on any sweep after the first is the number of
    processes that were running unselected since the previous sweep. It
    is the measured size of the coverage gap, not an estimate of it.
    """

    seen: int = 0
    already_selected: int = 0
    newly_selected: int = 0
    vanished: int = 0
    refused: dict[int, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"seen": self.seen, "already_selected": self.already_selected,
                "newly_selected": self.newly_selected,
                "vanished": self.vanished,
                "refused": {errno.errorcode.get(code, str(code)): count
                            for code, count in sorted(self.refused.items())}}


@dataclass(frozen=True)
class _Snapshot:
    condition: int
    policy: int
    kernel_mask: tuple[int, int]
    event_classes: Mapping[int, int]

    def to_json(self, class_bits: int) -> dict:
        return {"version": STATE_VERSION, "condition": self.condition,
                "policy": self.policy,
                "kernel_mask": list(self.kernel_mask),
                "event_classes": {str(event): mask for event, mask
                                  in sorted(self.event_classes.items())},
                "class_bits": class_bits}


def _errname(code: int) -> str:
    return errno.errorcode.get(code, f"errno {code}")


def _why(exc: OSError) -> str:
    """The errno name of an ``OSError``, for a message."""
    return _errname(exc.errno if exc.errno is not None else 0)


def _is_u32(value: object) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 <= value <= 0xFFFFFFFF)


class AuditProvisioner:
    """Provision, maintain and restore kernel auditing for one broker."""

    def __init__(self, kernel: AuditKernel, *, state_dir: Path,
                 classes: int = CLASS_PROCESS | CLASS_NETWORK,
                 events: tuple[int, ...] = tuple(int(e) for e in AuditEvent),
                 event_file: Path = AUDIT_EVENT_FILE,
                 class_file: Path = AUDIT_CLASS_FILE,
                 max_trail_bytes: int = DEFAULT_MAX_TRAIL_BYTES,
                 own_pid: int | None = None) -> None:
        if not _is_u32(classes) or classes == 0:
            raise ValueError("classes must be a non-zero 32-bit mask")
        if not events:
            raise ValueError("no events to provision for")
        state_dir = Path(state_dir)
        if not state_dir.is_absolute():
            raise ValueError("state_dir must be absolute")
        if max_trail_bytes <= 0:
            raise ValueError("max_trail_bytes must be positive")
        self._kernel = kernel
        self._dir = state_dir
        self._classes = classes
        self._events = tuple(sorted(set(int(e) for e in events)))
        self._event_file = Path(event_file)
        self._class_file = Path(class_file)
        self._max_trail_bytes = max_trail_bytes
        self._own_pid = own_pid if own_pid is not None else os.getpid()
        self._active = False
        self._snapshot_taken: _Snapshot | None = None
        self._wanted: dict[int, int] = {}
        self._trail: Path | None = None
        #: pid -> the class bits (success, failure) it carried before this
        #: provisioner touched it. Restore leaves those bits alone.
        self._preexisting: dict[int, tuple[int, int]] = {}
        self._swept_once = False
        self.last_sweep: SweepReport | None = None
        self.sweeps = 0
        self.gap_processes = 0
        self.rotations = 0
        self.recovered: tuple[str, ...] = ()

    # -- state ----------------------------------------------------------

    @property
    def active(self) -> bool:
        return self._active

    @property
    def classes(self) -> int:
        return self._classes

    @property
    def trail(self) -> Path | None:
        return self._trail

    @property
    def state_path(self) -> Path:
        return self._dir / STATE_FILE

    # -- provisioning ---------------------------------------------------

    def provision(self) -> dict:
        """Turn auditing on. Returns a report; raises if it could not.

        :class:`ProvisioningRefused` means the host is exactly as it
        was. :class:`ProvisioningFailed` means changes were made and
        undone, and names anything that could not be undone.
        """
        if self._active:
            raise ProvisioningRefused("already provisioned by this broker")
        self._prepare_directory()
        self.recovered = self._recover()
        snapshot = self._snapshot()
        if snapshot.condition == AUC_AUDITING:
            raise ProvisioningRefused(
                "kernel auditing is already active and was not started by "
                "this broker; attaching a trail would take it from its "
                "current consumer")
        if snapshot.policy & AUDIT_AHLT:
            raise ProvisioningRefused(
                "the host's audit policy halts the system on audit "
                "failure (AUDIT_AHLT); auditing will not be enabled "
                "under it")
        wanted = self._wanted_classes()
        self._write_state(snapshot)
        self._snapshot_taken = snapshot
        self._wanted = wanted
        try:
            report = self._apply(snapshot, wanted)
        except BaseException as exc:
            failures = self._restore_from(snapshot)
            self._snapshot_taken = None
            if isinstance(exc, _StepFailed):
                raise ProvisioningFailed(str(exc), failures) from None
            raise
        self._active = True
        report["recovered"] = list(self.recovered)
        return report

    def _apply(self, snapshot: _Snapshot, wanted: Mapping[int, int]) -> dict:
        classes = self._classes

        policy = (snapshot.policy | AUDIT_CNT | AUDIT_ARGV) & ~AUDIT_AHLT
        if policy != snapshot.policy:
            self._set(A_SETPOLICY, POLICY.pack(policy), "audit policy")
        if self._read_policy() != policy:
            raise _StepFailed("audit policy did not read back as set")

        mask = (snapshot.kernel_mask[0] | classes,
                snapshot.kernel_mask[1] | classes)
        if mask != snapshot.kernel_mask:
            self._set(A_SETKMASK, MASK.pack(*mask), "kernel mask")
        if self._read_kernel_mask() != mask:
            raise _StepFailed("kernel mask did not read back as set")

        changed = 0
        for event, want in sorted(wanted.items()):
            target = snapshot.event_classes[event] | want
            if target != snapshot.event_classes[event]:
                self._set(A_SETCLASS, EVCLASS.pack(event, target),
                          f"class of event {event}")
                changed += 1
            if self._read_event_class(event) != target:
                raise _StepFailed(
                    f"class of event {event} did not read back as set")

        sweep = self.sweep()
        own = self._read_process(self._own_pid)
        if own is None or (own[0] & classes) != classes \
                or (own[1] & classes) != classes:
            raise _StepFailed(
                "this process's own audit mask could not be set, so "
                "nothing can be said about any other")

        self._set(A_SETCOND, COND.pack(AUC_AUDITING), "audit condition")

        trail = self._create_trail()
        self._trail = trail
        code = self._kernel.auditctl(str(trail))
        if code != 0:
            raise _StepFailed(f"attaching the trail: {_errname(code)}")

        if self._read_condition() != AUC_AUDITING:
            raise _StepFailed(
                "auditing was requested and the trail attached, and the "
                "kernel still does not report AUC_AUDITING")

        return {"policy": policy, "kernel_mask": list(mask),
                "event_classes_changed": changed,
                "events": len(wanted), "first_sweep": sweep.as_dict(),
                "trail": str(trail)}

    # -- restore --------------------------------------------------------

    def restore(self) -> tuple[str, ...]:
        """Undo provisioning. Returns what could not be undone.

        Safe to call when nothing was provisioned.
        """
        snapshot = self._snapshot_taken
        if snapshot is None:
            return ()
        failures = self._restore_from(snapshot)
        self._active = False
        self._snapshot_taken = None
        return failures

    def _restore_from(self, snapshot: _Snapshot) -> tuple[str, ...]:
        """Put the host back. Every step is attempted even if one fails.

        Auditing is suspended first, so nothing more is written while
        the rest is taken apart. The state file is removed only when
        every step succeeded, so an incomplete restore is retried by
        the next start instead of being forgotten.
        """
        failures: list[str] = []
        classes = self._classes

        code, _ = self._kernel.auditon(A_SETCOND, COND.pack(AUC_NOAUDIT))
        if code != 0:
            failures.append(f"suspending auditing: {_errname(code)}")
        condition = self._try_read(A_GETCOND, COND)
        if condition is None or condition[0] == AUC_AUDITING:
            failures.append("auditing is still reported active")

        failures.extend(self._remove_trails())
        self._trail = None

        for pid in self._kernel.process_ids():
            current = self._read_process(pid)
            if current is None:
                continue
            kept_s, kept_f = self._preexisting.get(pid, (0, 0))
            target = (current[0] & ~(classes & ~kept_s),
                      current[1] & ~(classes & ~kept_f))
            if target == current:
                continue
            code = self._set_process(pid, *target)
            if code not in (0, errno.ESRCH):
                failures.append(f"mask of pid {pid}: {_errname(code)}")
        self._preexisting.clear()
        self._swept_once = False

        for event, before in sorted(snapshot.event_classes.items()):
            if self._read_event_class_or_none(event) == before:
                continue
            code, _ = self._kernel.auditon(A_SETCLASS,
                                           EVCLASS.pack(event, before))
            if code != 0 or self._read_event_class_or_none(event) != before:
                failures.append(f"class of event {event}: "
                                f"{_errname(code) if code else 'not restored'}")

        code, _ = self._kernel.auditon(A_SETKMASK,
                                       MASK.pack(*snapshot.kernel_mask))
        mask = self._try_read(A_GETKMASK, MASK)
        if code != 0 or mask != snapshot.kernel_mask:
            failures.append(f"kernel mask: "
                            f"{_errname(code) if code else 'not restored'}")

        # A snapshot can only contain AUDIT_AHLT if the state file was
        # altered: provisioning refuses such a host. It is masked out
        # regardless, so no path through this module writes it.
        policy = snapshot.policy & ~AUDIT_AHLT
        code, _ = self._kernel.auditon(A_SETPOLICY, POLICY.pack(policy))
        read = self._try_read(A_GETPOLICY, POLICY)
        if code != 0 or read is None or read[0] != policy:
            failures.append(f"audit policy: "
                            f"{_errname(code) if code else 'not restored'}")

        if not failures:
            try:
                self.state_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                failures.append(f"state file: {_why(exc)}")
        return tuple(failures)

    def _recover(self) -> tuple[str, ...]:
        """Undo what a previous broker left behind, if it left anything."""
        try:
            raw = self._read_owned_file(self.state_path, MAX_STATE_BYTES)
        except FileNotFoundError:
            self._remove_trails()
            return ()
        except OSError as exc:
            raise ProvisioningRefused(
                f"a previous provisioning left a state file that cannot "
                f"be trusted or read ({exc}); refusing to guess what to "
                f"restore") from None
        snapshot = self._parse_state(raw)
        failures = self._restore_from(snapshot)
        if failures:
            raise ProvisioningRefused(
                "a previous provisioning could not be fully undone: "
                + "; ".join(failures))
        return ("restored the host from a previous broker's state file",)

    def _parse_state(self, raw: bytes) -> _Snapshot:
        def refuse(why: str) -> ProvisioningRefused:
            return ProvisioningRefused(
                f"the provisioning state file is not usable ({why}); "
                f"refusing to guess what to restore")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise refuse("not JSON") from None
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            raise refuse("unknown version")
        condition, policy = data.get("condition"), data.get("policy")
        mask, events = data.get("kernel_mask"), data.get("event_classes")
        if isinstance(condition, bool) or not isinstance(condition, int) \
                or not -1 <= condition <= 2:
            raise refuse("condition")
        if not _is_u32(policy):
            raise refuse("policy")
        if not isinstance(mask, list) or len(mask) != 2 \
                or not all(_is_u32(m) for m in mask):
            raise refuse("kernel mask")
        if data.get("class_bits") != self._classes:
            raise refuse("class bits differ from this broker's")
        if not isinstance(events, dict) or len(events) > 4096:
            raise refuse("event classes")
        parsed: dict[int, int] = {}
        for key, value in events.items():
            if not isinstance(key, str) or not key.isdigit() \
                    or int(key) > 0xFFFF or not _is_u32(value):
                raise refuse("event class entry")
            parsed[int(key)] = value
        return _Snapshot(condition, policy, (mask[0], mask[1]), parsed)

    # -- upkeep ---------------------------------------------------------

    def sweep(self) -> SweepReport:
        """Select every listable process for the configured classes."""
        report = SweepReport()
        classes = self._classes
        first = not self._swept_once
        pids = self._kernel.process_ids()
        live = set(pids)
        for pid in [p for p in self._preexisting if p not in live]:
            del self._preexisting[pid]
        for pid in pids:
            code, current = self._get_process(pid)
            if code == errno.ESRCH:
                report.vanished += 1
                continue
            if current is None:
                report.refused[code] = report.refused.get(code, 0) + 1
                continue
            report.seen += 1
            had = (current[0] & classes, current[1] & classes)
            if had == (classes, classes):
                report.already_selected += 1
                if first:
                    self._preexisting[pid] = had
                continue
            code = self._set_process(pid, current[0] | classes,
                                     current[1] | classes)
            if code == errno.ESRCH:
                report.vanished += 1
                report.seen -= 1
            elif code != 0:
                report.refused[code] = report.refused.get(code, 0) + 1
            else:
                report.newly_selected += 1
                if had != (0, 0):
                    self._preexisting[pid] = had
        if not first:
            self.gap_processes += report.newly_selected
        self._swept_once = True
        self.sweeps += 1
        self.last_sweep = report
        return report

    def rotate_trail(self, *, force: bool = False) -> str | None:
        """Replace the trail when it has grown past the limit.

        Returns a note when something happened, ``None`` otherwise. The
        old file is removed only after the kernel accepted the new one.
        """
        old = self._trail if self._active else None
        if old is None:
            return None
        if not force:
            try:
                if os.lstat(old).st_size < self._max_trail_bytes:
                    return None
            except OSError:
                pass            # missing or unreadable: replace it
        try:
            new = self._create_trail()
        except (_StepFailed, OSError) as exc:
            return f"trail rotation failed creating a file: {exc}"
        code = self._kernel.auditctl(str(new))
        if code != 0:
            self._discard(new)
            return f"trail rotation refused by the kernel: {_errname(code)}"
        self._trail = new
        self._discard(old)
        self.rotations += 1
        return "trail rotated"

    def verify(self) -> list[str]:
        """Read the kernel back and list every way it disagrees with a
        provisioned host. Empty means it agrees. Used by the tests and by
        the device verifier, so both ask the same question."""
        problems: list[str] = []
        classes = self._classes
        condition = self._try_read(A_GETCOND, COND)
        if condition is None or condition[0] != AUC_AUDITING:
            problems.append("auditing is not active")
        policy = self._try_read(A_GETPOLICY, POLICY)
        if policy is None:
            problems.append("policy unreadable")
        else:
            if policy[0] & AUDIT_AHLT:
                problems.append("AUDIT_AHLT is set")
            if policy[0] & (AUDIT_CNT | AUDIT_ARGV) != AUDIT_CNT | AUDIT_ARGV:
                problems.append("policy lacks AUDIT_CNT or AUDIT_ARGV")
        mask = self._try_read(A_GETKMASK, MASK)
        if mask is None or (mask[0] & classes) != classes \
                or (mask[1] & classes) != classes:
            problems.append("kernel mask does not select the classes")
        for event, want in sorted(self._wanted.items()):
            got = self._read_event_class_or_none(event)
            if got is None or (got & want) != want:
                problems.append(f"event {event} is not in its class")
        own = self._read_process(self._own_pid)
        if own is None or (own[0] & classes) != classes \
                or (own[1] & classes) != classes:
            problems.append("this process is not selected")
        if self._trail is None or not self._trail.exists():
            problems.append("no trail file")
        return problems

    def status(self) -> dict:
        return {
            "active": self._active,
            "classes": self._classes,
            "events": len(self._events),
            "sweeps": self.sweeps,
            "last_sweep": (self.last_sweep.as_dict()
                           if self.last_sweep else None),
            "processes_found_unselected_after_first_sweep":
                self.gap_processes,
            "trail_rotations": self.rotations,
            "recovered": list(self.recovered),
        }

    # -- kernel access --------------------------------------------------

    def _set(self, command: int, payload: bytes, what: str) -> None:
        code, _ = self._kernel.auditon(command, payload)
        if code != 0:
            raise _StepFailed(f"setting {what}: {_errname(code)}")

    def _try_read(self, command: int, layout: struct.Struct,
                  payload: bytes | None = None) -> tuple | None:
        code, raw = self._kernel.auditon(
            command, payload if payload is not None else bytes(layout.size))
        if code != 0 or len(raw) != layout.size:
            return None
        return layout.unpack(raw)

    def _read_condition(self) -> int | None:
        value = self._try_read(A_GETCOND, COND)
        return None if value is None else value[0]

    def _read_policy(self) -> int | None:
        value = self._try_read(A_GETPOLICY, POLICY)
        return None if value is None else value[0]

    def _read_kernel_mask(self) -> tuple[int, int] | None:
        return self._try_read(A_GETKMASK, MASK)

    def _read_event_class_or_none(self, event: int) -> int | None:
        value = self._try_read(A_GETCLASS, EVCLASS, EVCLASS.pack(event, 0))
        return None if value is None else value[1]

    _read_event_class = _read_event_class_or_none

    def _get_process(self, pid: int) -> tuple[int, tuple[int, int] | None]:
        code, raw = self._kernel.auditon(
            A_GETPINFO, PINFO.pack(pid, 0, 0, 0, 0, 0, 0))
        if code != 0 or len(raw) != PINFO.size:
            return (code or errno.EIO), None
        fields = PINFO.unpack(raw)
        return 0, (fields[2], fields[3])

    def _read_process(self, pid: int) -> tuple[int, int] | None:
        return self._get_process(pid)[1]

    def _set_process(self, pid: int, success: int, failure: int) -> int:
        code, _ = self._kernel.auditon(
            A_SETPMASK, PINFO.pack(pid, 0, success, failure, 0, 0, 0))
        return code

    def _snapshot(self) -> _Snapshot:
        condition = self._read_condition()
        policy = self._read_policy()
        mask = self._read_kernel_mask()
        if condition is None or policy is None or mask is None:
            raise ProvisioningRefused(
                "the kernel's current audit configuration cannot be read, "
                "so it could not be restored; nothing was changed")
        if policy < 0:
            raise ProvisioningRefused("the audit policy read back negative")
        classes: dict[int, int] = {}
        for event in self._events:
            value = self._read_event_class_or_none(event)
            if value is None:
                raise ProvisioningRefused(
                    f"the class of audit event {event} cannot be read, so "
                    f"it could not be restored; nothing was changed")
            classes[event] = value
        return _Snapshot(condition, policy, mask, classes)

    # -- the host's event definitions ------------------------------------

    def _wanted_classes(self) -> dict[int, int]:
        """The class each consumed event belongs to, from the host's own
        ``/etc/security`` files -- quoted, not remembered (KF-118)."""
        try:
            class_text = self._read_bounded(self._class_file)
            event_text = self._read_bounded(self._event_file)
        except OSError as exc:
            raise ProvisioningRefused(
                f"the host's audit event definitions cannot be read "
                f"({_why(exc)}); the class of each event "
                f"will not be guessed") from None
        names: dict[str, int] = {}
        # A blank line has one field and a comment's first field is not a
        # number, so neither needs a rule of its own: both fall out below.
        for line in class_text.splitlines():
            parts = line.split(":")
            if len(parts) < 2:
                continue
            try:
                names[parts[1].strip()] = int(parts[0], 16)
            except ValueError:
                continue
        listed: dict[int, int] = {}
        for line in event_text.splitlines():
            parts = line.split(":")
            if len(parts) < 4:
                continue
            try:
                number = int(parts[0])
            except ValueError:
                continue
            mask = 0
            for name in parts[3].split(","):
                mask |= names.get(name.strip(), 0)
            listed[number] = mask
        wanted: dict[int, int] = {}
        for event in self._events:
            mask = listed.get(event, 0) & self._classes
            if not mask:
                raise ProvisioningRefused(
                    f"audit event {event} is not listed by this host in "
                    f"any class this broker selects; it would never be "
                    f"recorded, and its class will not be guessed")
            wanted[event] = mask
        return wanted

    @staticmethod
    def _read_bounded(path: Path) -> str:
        with open(path, "rb") as handle:
            data = handle.read(_MAX_DEFINITION_BYTES + 1)
        if len(data) > _MAX_DEFINITION_BYTES:
            raise OSError(errno.EFBIG, "definition file too large")
        return data.decode("utf-8", errors="replace")

    # -- files ----------------------------------------------------------

    def _prepare_directory(self) -> None:
        """The directory is ours, private, and not a link to elsewhere.

        The trail and the state file are written as root. A directory
        someone else can write, or a symlink where the directory should
        be, would turn that into writing where they choose.
        """
        try:
            os.mkdir(self._dir, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ProvisioningRefused(
                f"cannot create {self._dir}: {_why(exc)}"
            ) from None
        try:
            info = os.lstat(self._dir)
        except OSError as exc:
            raise ProvisioningRefused(
                f"cannot examine {self._dir}: {_why(exc)}"
            ) from None
        if not stat.S_ISDIR(info.st_mode):
            raise ProvisioningRefused(
                f"{self._dir} is not a directory (a symlink is refused)")
        if info.st_uid != os.geteuid():
            raise ProvisioningRefused(
                f"{self._dir} is owned by uid {info.st_uid}, not by this "
                f"process")
        if info.st_mode & 0o077:
            raise ProvisioningRefused(
                f"{self._dir} is accessible to group or others "
                f"(mode {stat.S_IMODE(info.st_mode):o})")

    def _read_owned_file(self, path: Path, limit: int) -> bytes:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) \
                    or info.st_uid != os.geteuid() \
                    or info.st_mode & 0o077 or info.st_size > limit:
                raise OSError(errno.EPERM, "not a private regular file")
            return os.read(fd, limit + 1)
        finally:
            os.close(fd)

    def _write_state(self, snapshot: _Snapshot) -> None:
        body = json.dumps(snapshot.to_json(self._classes),
                          sort_keys=True).encode("utf-8")
        path = self.state_path
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                os.write(fd, body)
                os.fsync(fd)
            finally:
                os.close(fd)
            directory = os.open(self._dir, os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as exc:
            try:
                os.unlink(path)
            except OSError:
                pass
            raise ProvisioningRefused(
                f"the restore record could not be written "
                f"({_why(exc)}); nothing was changed"
            ) from None

    def _create_trail(self) -> Path:
        """The kernel opens the trail without O_CREAT, so it must already
        exist (KF-115). Created exclusively, private, never followed."""
        path = self._dir / f"trail-{secrets.token_hex(8)}.bsm"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except OSError as exc:
            raise _StepFailed(
                f"creating the trail file: {_why(exc)}"
            ) from None
        os.close(fd)
        return path

    def _discard(self, path: Path) -> str | None:
        """Empty, then remove. Emptied first because a detached trail may
        stay open in the kernel after its name is gone."""
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.ftruncate(fd, 0)
            finally:
                os.close(fd)
        except FileNotFoundError:
            return None
        except OSError:
            pass
        try:
            os.unlink(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            return f"trail {path.name}: {_why(exc)}"
        return None

    def _remove_trails(self) -> list[str]:
        failures: list[str] = []
        try:
            names = os.listdir(self._dir)
        except OSError:
            return failures
        for name in names:
            if _TRAIL_NAME.fullmatch(name):
                problem = self._discard(self._dir / name)
                if problem:
                    failures.append(problem)
        return failures


class BsmAuditTelemetry:
    """The broker's telemetry stream on Darwin: provision, then hand out
    read-only descriptors on ``/dev/auditpipe``."""

    stream_id = "bsm_audit"

    def __init__(self, provisioner: AuditProvisioner, *,
                 device: str = AUDITPIPE_DEVICE,
                 opener: Callable[[], int] | None = None,
                 sweep_interval: float = 5.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if sweep_interval <= 0:
            raise ValueError("sweep_interval must be positive")
        self._provisioner = provisioner
        self._device = device
        self._opener = opener or self._open_device
        self._sweep_interval = sweep_interval
        self._clock = clock
        self._next_sweep = 0.0
        self._detail = "not started"
        self._degraded: str | None = None
        self.restore_failures: tuple[str, ...] = ()
        self.descriptors_opened = 0

    @property
    def provisioner(self) -> AuditProvisioner:
        return self._provisioner

    def _open_device(self) -> int:
        fd = os.open(self._device, os.O_RDONLY | os.O_CLOEXEC)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode):
                raise OSError(errno.ENOTTY, f"{self._device} is not a device")
        except BaseException:
            os.close(fd)
            raise
        return fd

    def start(self) -> bool:
        try:
            self._provisioner.provision()
        except ProvisioningFailed as exc:
            self.restore_failures = exc.restore_failures
            self._detail = f"provisioning failed: {exc}"
            if exc.restore_failures:
                self._detail += ("; NOT fully undone: "
                                 + "; ".join(exc.restore_failures))
            return False
        except ProvisioningRefused as exc:
            self._detail = f"provisioning refused: {exc}"
            return False
        self._detail = "kernel auditing provisioned"
        self._next_sweep = self._clock() + self._sweep_interval
        return True

    def stop(self) -> tuple[str, ...]:
        failures = self._provisioner.restore()
        self.restore_failures = failures
        self._detail = ("stopped; NOT fully undone: " + "; ".join(failures)
                        if failures else "stopped and restored")
        return failures

    def open_descriptor(self) -> tuple[int, dict]:
        if not self._provisioner.active:
            raise TelemetryUnavailable(self._detail)
        if self._degraded:
            raise TelemetryUnavailable(self._degraded)
        try:
            fd = self._opener()
        except OSError as exc:
            raise TelemetryUnavailable(
                f"the audit device could not be opened: "
                f"{_why(exc)}") from None
        try:
            # Preselection is applied here, before the descriptor leaves,
            # so the stream is correct even if the receiver configures
            # nothing. No flush: a record that arrived between the open
            # and the handover is a real observation.
            configuration = AuditPipe(fd, owns_fd=False).configure(
                self._provisioner.classes)
        except BaseException:
            os.close(fd)
            raise
        self.descriptors_opened += 1
        return fd, configuration

    def maintain(self) -> tuple[str, ...]:
        if not self._provisioner.active:
            return ()
        notes: list[str] = []
        note = self._provisioner.rotate_trail()
        if note:
            notes.append(note)
        if self._clock() >= self._next_sweep:
            self._next_sweep = self._clock() + self._sweep_interval
            report = self._provisioner.sweep()
            if report.seen == 0:
                notes.append("the process list could not be read; no "
                             "process was checked in this sweep")
            if report.newly_selected:
                notes.append(f"{report.newly_selected} processes were "
                             f"running unselected since the last sweep")
            # Something other than this broker can switch auditing off.
            # It is reported and descriptors stop being issued; it is not
            # switched back on, because the broker does not know why.
            problems = self._provisioner.verify()
            degraded = "; ".join(problems) if problems else None
            if degraded != self._degraded:
                notes.append(f"audit configuration: "
                             f"{degraded or 'as provisioned again'}")
            self._degraded = degraded
        return tuple(notes)

    def counters(self) -> dict:
        # The holder reads the pipe's own drop counters by ioctl on its
        # descriptor; there is nothing only the broker can see.
        return {}

    def status(self) -> dict:
        body = {"stream": self.stream_id,
                "available": self._provisioner.active and not self._degraded,
                "detail": (self._degraded or self._detail)[:256],
                "descriptors_opened": self.descriptors_opened}
        body.update(self._provisioner.status())
        return body
