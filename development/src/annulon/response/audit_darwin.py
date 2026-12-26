"""The three Darwin system calls audit provisioning needs, and nothing else.

**Platform: Darwin only.** Constructing :class:`LibSystemAuditKernel`
anywhere else raises; it never returns an object that quietly does
nothing.

This module is to audit provisioning what ``nftables.py`` is to
containment: the mechanism, with no decisions in it. Every decision --
what to set, in what order, when to refuse, how to restore -- is in
``audit_provisioning.py``, which reaches the kernel only through the
interface implemented here and therefore stays under the
privileged-action guards. This file is the one that imports ``ctypes``
and is listed in ``PRIVILEGED_EXEMPT`` for that reason (ADR-065).

Nothing here interprets a result. An errno is returned, never raised,
because to the caller a refusal is information: which step the kernel
declined is what decides how much has to be undone.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import sys

__all__ = ["LibSystemAuditKernel", "AuditKernelUnavailable"]

#: A buffer larger than any structure ``auditon`` takes here. The largest
#: is ``auditpinfo_t`` at 28 bytes; the cap stops a caller's mistake from
#: becoming a large kernel copy.
MAX_AUDITON_BYTES = 256
#: Headroom added to the pid count the kernel reports, because processes
#: start between asking how many there are and asking for them.
_PID_HEADROOM = 256
#: An upper bound on the pid list, so a wrong count cannot allocate
#: without limit.
MAX_PIDS = 1 << 20


class AuditKernelUnavailable(RuntimeError):
    """This host has no BSM audit system calls to offer."""


class LibSystemAuditKernel:
    """``auditon(2)``, ``auditctl(2)`` and ``proc_listallpids`` via libSystem."""

    def __init__(self) -> None:
        if sys.platform != "darwin":
            raise AuditKernelUnavailable(
                f"BSM audit system calls are a Darwin interface; this host "
                f"is {sys.platform}")
        path = ctypes.util.find_library("System")
        if not path:
            raise AuditKernelUnavailable("libSystem could not be located")
        lib = ctypes.CDLL(path, use_errno=True)
        try:
            lib.auditon.argtypes = [ctypes.c_int, ctypes.c_void_p,
                                    ctypes.c_int]
            lib.auditon.restype = ctypes.c_int
            lib.auditctl.argtypes = [ctypes.c_char_p]
            lib.auditctl.restype = ctypes.c_int
            lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.proc_listallpids.restype = ctypes.c_int
        except AttributeError as exc:
            raise AuditKernelUnavailable(
                f"libSystem does not export {exc}") from exc
        self._lib = lib

    def auditon(self, command: int, payload: bytes) -> tuple[int, bytes]:
        """One ``auditon`` call. Returns ``(errno, bytes the kernel left)``.

        ``payload`` is both the input and the size of the structure; the
        kernel writes its answer into the same buffer.
        """
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes")
        size = len(payload)
        if not 0 < size <= MAX_AUDITON_BYTES:
            raise ValueError(f"payload size {size} outside 1..{MAX_AUDITON_BYTES}")
        buffer = ctypes.create_string_buffer(bytes(payload), size)
        ctypes.set_errno(0)
        rc = self._lib.auditon(int(command),
                               ctypes.cast(buffer, ctypes.c_void_p), size)
        error = ctypes.get_errno() if rc != 0 else 0
        if rc != 0 and error == 0:
            error = -1          # failed without saying why; never report 0
        return error, buffer.raw[:size]

    def auditctl(self, path: str) -> int:
        """Attach the kernel audit trail to ``path``. Returns errno."""
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("auditctl needs a non-empty path")
        ctypes.set_errno(0)
        rc = self._lib.auditctl(path.encode("utf-8"))
        error = ctypes.get_errno() if rc != 0 else 0
        if rc != 0 and error == 0:
            error = -1
        return error

    def process_ids(self) -> tuple[int, ...]:
        """Every pid the kernel will list to this process. Empty on failure."""
        count = self._lib.proc_listallpids(None, 0)
        if count <= 0:
            return ()
        slots = min(count + _PID_HEADROOM, MAX_PIDS)
        buffer = (ctypes.c_int * slots)()
        got = self._lib.proc_listallpids(buffer, ctypes.sizeof(buffer))
        if got <= 0:
            return ()
        return tuple(pid for pid in buffer[:min(got, slots)] if pid > 0)
