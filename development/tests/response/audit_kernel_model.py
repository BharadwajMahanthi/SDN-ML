"""A model of the kernel's audit configuration, for tests only.

A test double. Its real counterpart is ``LibSystemAuditKernel`` on a
Darwin kernel, which needs root to change anything and is therefore
exercised by the device verifier, not by this suite. Nothing may be
claimed about the kernel on the strength of this file.

It encodes only behaviour that was measured on REF-MAC:

* ``A_SETCOND(AUC_AUDITING)`` succeeds and ``A_GETCOND`` goes on
  reporting ``AUC_NOAUDIT`` until a trail is attached (KF-113);
* ``auditctl`` refuses with ``ENOENT`` unless the file exists (KF-115);
* a process mask is per process and a child copies its parent's (run 5).

and it keeps a full log of every call, so a test can ask what was
written and in what order rather than only what was left behind.
"""

from __future__ import annotations

import errno
import os
import stat

from annulon.response import audit_provisioning as ap

GETTERS = {ap.A_GETCOND, ap.A_GETPOLICY, ap.A_GETKMASK, ap.A_GETCLASS,
           ap.A_GETPINFO}
SETTERS = {ap.A_SETCOND, ap.A_SETPOLICY, ap.A_SETKMASK, ap.A_SETCLASS,
           ap.A_SETPMASK}


class Killed(BaseException):
    """The process making the calls was killed. Not an ``Exception``:
    nothing in the product may catch it and carry on."""


class ModelAuditKernel:
    def __init__(self, *, policy: int = 0, kernel_mask=(0, 0),
                 classes: dict[int, int] | None = None,
                 processes: dict[int, tuple[int, int]] | None = None) -> None:
        self.suspended = True
        self.trail: str | None = None
        self.policy = policy
        self.kernel_mask = tuple(kernel_mask)
        self.classes = dict(classes or {})
        self.processes = {pid: tuple(mask) for pid, mask
                          in (processes or {os.getpid(): (0, 0)}).items()}
        self.protected: set[int] = set()
        self.calls: list[tuple] = []
        #: Call indexes (0-based, counting auditon and auditctl) to refuse.
        self.refuse_at: set[int] = set()
        self.refuse_from: int | None = None
        self.kill_at: int | None = None
        self.dead = False
        self.refuse_commands: set[int] = set()
        self.refuse_auditctl = False

    # -- test controls ---------------------------------------------------

    def spawn(self, pid: int, parent: int | None = None,
              mask: tuple[int, int] = (0, 0)) -> None:
        self.processes[pid] = (self.processes[parent] if parent is not None
                               else tuple(mask))

    def exit(self, pid: int) -> None:
        self.processes.pop(pid, None)

    def heal(self) -> None:
        self.refuse_at.clear()
        self.refuse_from = None
        self.kill_at = None
        self.dead = False
        self.refuse_commands.clear()
        self.refuse_auditctl = False

    @property
    def auditing(self) -> bool:
        return self.trail is not None and not self.suspended

    def state(self) -> dict:
        """Everything provisioning is obliged to put back."""
        return {"auditing": self.auditing, "policy": self.policy,
                "kernel_mask": self.kernel_mask,
                "classes": {e: m for e, m in sorted(self.classes.items()) if m},
                "processes": dict(sorted(self.processes.items()))}

    def writes(self) -> list[tuple]:
        return [c for c in self.calls
                if c[0] == "auditctl" or c[0] in SETTERS]

    # -- the interface ---------------------------------------------------

    def _gate(self) -> int:
        index = len(self.calls)
        if self.dead or self.kill_at == index:
            self.dead = True
            raise Killed()
        if index in self.refuse_at or (self.refuse_from is not None
                                       and index >= self.refuse_from):
            return errno.EPERM
        return 0

    def auditon(self, command: int, payload: bytes) -> tuple[int, bytes]:
        refused = self._gate()
        self.calls.append((command, bytes(payload)))
        if refused or command in self.refuse_commands:
            return errno.EPERM, bytes(payload)

        if command == ap.A_GETCOND:
            return 0, ap.COND.pack(ap.AUC_AUDITING if self.auditing
                                   else ap.AUC_NOAUDIT)
        if command == ap.A_SETCOND:
            (value,) = ap.COND.unpack(payload)
            if value == ap.AUC_AUDITING:
                self.suspended = False
            elif value == ap.AUC_NOAUDIT:
                self.suspended = True
            else:
                return errno.EINVAL, bytes(payload)
            return 0, bytes(payload)
        if command == ap.A_GETPOLICY:
            return 0, ap.POLICY.pack(self.policy)
        if command == ap.A_SETPOLICY:
            (self.policy,) = ap.POLICY.unpack(payload)
            return 0, bytes(payload)
        if command == ap.A_GETKMASK:
            return 0, ap.MASK.pack(*self.kernel_mask)
        if command == ap.A_SETKMASK:
            self.kernel_mask = ap.MASK.unpack(payload)
            return 0, bytes(payload)
        if command == ap.A_GETCLASS:
            event, _ = ap.EVCLASS.unpack(payload)
            return 0, ap.EVCLASS.pack(event, self.classes.get(event, 0))
        if command == ap.A_SETCLASS:
            event, mask = ap.EVCLASS.unpack(payload)
            self.classes[event] = mask
            return 0, bytes(payload)
        if command == ap.A_GETPINFO:
            pid = ap.PINFO.unpack(payload)[0]
            if pid not in self.processes:
                return errno.ESRCH, bytes(payload)
            success, failure = self.processes[pid]
            return 0, ap.PINFO.pack(pid, 501, success, failure, 0, 0, 100001)
        if command == ap.A_SETPMASK:
            pid, _, success, failure, *_ = ap.PINFO.unpack(payload)
            if pid not in self.processes:
                return errno.ESRCH, bytes(payload)
            if pid in self.protected:
                return errno.EPERM, bytes(payload)
            self.processes[pid] = (success, failure)
            return 0, bytes(payload)
        return errno.EINVAL, bytes(payload)

    def auditctl(self, path: str) -> int:
        refused = self._gate()
        self.calls.append(("auditctl", path))
        if refused or self.refuse_auditctl:
            return errno.EPERM
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode):
                return errno.EINVAL
        except OSError:
            return errno.ENOENT
        self.trail = path
        return 0

    def process_ids(self) -> tuple[int, ...]:
        if self.dead:
            raise Killed()
        return tuple(self.processes)
