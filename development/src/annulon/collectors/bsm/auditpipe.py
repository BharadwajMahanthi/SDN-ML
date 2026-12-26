"""The ``/dev/auditpipe`` device, as a bounded reader.

This module owns the only privileged thing the macOS flow tier does:
reading a file descriptor. It deliberately does **not** own the decision
to enable auditing, and it cannot make one -- see ADR-062, decision 4.
``auditon`` and ``setaudit_addr`` are not called from here and are not
reachable through a descriptor, so a compromised core holding this fd has
a read-only view of records it was already permitted to see.

Two properties are load-bearing.

**Unknown loss is never reported as zero loss.**
The kernel queues records per pipe and drops them when the queue is full.
The drop counter is behind an ioctl, whose request number is quoted from
``security/audit/audit_ioctl.h`` in the public SDK and checked against the
compiled constant in the tests. If an ioctl fails, the counter is
:data:`None` -- *unknown* -- and never 0. A sensor
that reported zero drops because it could not ask would be attesting
completeness it never measured, which is the specific failure KF-103 and
ADR-054 exist to prevent: degraded observation must not read as security
success.

**The reader cannot be steered by the stream.**
Record framing comes from :mod:`annulon.collectors.bsm.records`, which
refuses to resynchronise. If this reader ever loses alignment it reports
the loss rather than scanning forward for something header-shaped, so an
attacker who can influence an audited filename cannot inject a record.

The device is expected to be record-aligned: a read returns whole
records. That expectation is *not* trusted. A partial tail is carried
over to the next read and the fact that it happened is surfaced as a
health signal, because silently losing records because an assumption was
wrong is exactly the blind spot this tier was built to remove.
"""

from __future__ import annotations

import errno
import fcntl
import os
import select
import struct
from dataclasses import dataclass

from annulon.collectors.bsm.records import (
    MAX_RECORD_SIZE, AuditRecord, BsmParseError, BsmTruncated,
    BsmUnsupportedRecord, parse_record,
)

__all__ = ["AuditPipeStats", "AuditPipe", "AUDITPIPE_DEVICE",
           "PRESELECT_MODE_LOCAL", "CLASS_PROCESS", "CLASS_NETWORK"]

AUDITPIPE_DEVICE = "/dev/auditpipe"

#: Audit class masks from ``/etc/security/audit_class``. ``pc`` carries
#: fork, exec, posix_spawn, exit and the setuid family; ``nt`` carries
#: connect. Requesting both is what makes one pipe serve both the process
#: tier and the flow tier with kernel-guaranteed ordering (ADR-062).
CLASS_PROCESS = 0x00000080
CLASS_NETWORK = 0x00000100

#: ``AUDITPIPE_PRESELECT_MODE_LOCAL``: this pipe selects its own events
#: rather than inheriting the host's global audit configuration.
PRESELECT_MODE_LOCAL = 1

_IOCPARM_MASK = 0x1FFF
_IOC_VOID = 0x20000000
_IOC_OUT = 0x40000000
_IOC_IN = 0x80000000


def _ioc(inout: int, group: str, number: int, length: int) -> int:
    """Darwin's ``_IOC`` encoding, from ``sys/ioccom.h``.

    Reproduced rather than imported because Python exposes no binding for
    it. The arithmetic is simple and fully testable, which is the only
    reason it is acceptable to reconstruct it here; the *request numbers*
    built from it are a different matter and are treated as unverified
    until a live run confirms them.
    """
    return (inout | ((length & _IOCPARM_MASK) << 16)
            | (ord(group) << 8) | number)


def _ior(group: str, number: int, length: int) -> int:
    return _ioc(_IOC_OUT, group, number, length)


def _iow(group: str, number: int, length: int) -> int:
    return _ioc(_IOC_IN, group, number, length)


# Request numbers for the auditpipe control interface.
#
# These are quoted from Apple's own header, not reconstructed:
#
#   MacOSX.sdk/usr/include/security/audit/audit_ioctl.h
#
# Two earlier rounds got these wrong, and the reason both times was that
# the header was presumed absent. It is not: it ships in the public SDK
# under ``security/audit/``, and only ``bsm/audit_ioctl.h`` -- the path
# OpenBSM uses -- is missing. Concluding "not in the SDK" from one search
# path cost two live runs (KF-118).
#
# What the header says, and what reconstruction got wrong:
#
#   * GET_PRESELECT_MODE is command 14, SET is 15. Round 1 had these one
#     too high, refusing everything above (KF-114).
#   * the four statistics requests are commands **100-103**, in a
#     separate numbering block the header labels for statistics. Round 2
#     put them at 18-21 and they were refused with ENOTTY -- so the drop
#     counter, the one value that decides whether this tier may ever
#     attest completeness, was unreachable for exactly as long as the
#     numbers came from memory.
#
# Each value is checked against the compiled constant in the tests, so
# the encoder is not trusted to agree with the header by assertion. The
# encoder itself is separately checked against four real Darwin ioctl
# constants carried by the standard library.
#
# Every use is still wrapped so a wrong number degrades to "unknown"
# rather than to a fabricated value, and `ioctl_support` / `ioctl_errors`
# report exactly which requests answered and why the rest did not. That
# is what made both mistakes visible instead of merely making the sensor
# quiet.
_AUDITPIPE_GET_QLEN = _ior("A", 1, 4)                   # 0x40044101
_AUDITPIPE_GET_QLIMIT = _ior("A", 2, 4)                 # 0x40044102
_AUDITPIPE_SET_QLIMIT = _iow("A", 3, 4)                 # 0x80044103
_AUDITPIPE_GET_QLIMIT_MAX = _ior("A", 5, 4)             # 0x40044105
_AUDITPIPE_SET_PRESELECT_FLAGS = _iow("A", 7, 8)        # 0x80084107
_AUDITPIPE_SET_PRESELECT_NAFLAGS = _iow("A", 9, 8)      # 0x80084109
_AUDITPIPE_GET_PRESELECT_MODE = _ior("A", 14, 4)        # 0x4004410e
_AUDITPIPE_SET_PRESELECT_MODE = _iow("A", 15, 4)        # 0x8004410f
_AUDITPIPE_FLUSH = _ioc(_IOC_VOID, "A", 16, 0)          # 0x20004110
_AUDITPIPE_GET_MAXAUDITDATA = _ior("A", 17, 4)          # 0x40044111
_AUDITPIPE_GET_INSERTS = _ior("A", 100, 8)              # 0x40084164
_AUDITPIPE_GET_READS = _ior("A", 101, 8)                # 0x40084165
_AUDITPIPE_GET_DROPS = _ior("A", 102, 8)                # 0x40084166
_AUDITPIPE_GET_TRUNCATES = _ior("A", 103, 8)            # 0x40084167


@dataclass
class AuditPipeStats(object):
    """What the kernel says about this pipe.

    Every counter is ``int | None``. ``None`` means the kernel was asked
    and did not answer, which is a different and much worse state than
    zero: it means this pipe cannot attest completeness at all. Callers
    must branch on ``None`` explicitly; there is deliberately no
    ``or 0`` convenience anywhere in this module.
    """

    inserts: int | None = None
    reads: int | None = None
    drops: int | None = None
    truncates: int | None = None
    queue_length: int | None = None
    queue_limit: int | None = None

    @property
    def loss_is_measurable(self) -> bool:
        """Whether 'no loss' would mean anything coming from this pipe.

        Both loss counters, not one. This used to test ``drops`` alone
        while ``known_loss`` needed ``truncates`` as well, so a pipe that
        answered one and refused the other was declared measurable and
        then raised from inside ``health()`` -- the health report of a
        degraded sensor crashed instead of saying "degraded" (KF-123).
        """
        return self.drops is not None and self.truncates is not None

    @property
    def stream_is_live(self) -> bool:
        """Whether the kernel has ever submitted a record to this pipe.

        This is the second half of trustworthy absence and the half that
        REF-MAC run 3 was missing. That run had every counter readable
        and all of them zero, so ``loss_is_measurable`` was True, no loss
        was reported, and the sensor attested completeness -- while
        ``inserts`` was 0, meaning the kernel had never submitted a
        single record to the pipe (KF-119).

        Zero drops on a stream that has never carried anything is not
        evidence of completeness. It is evidence of nothing at all. Until
        ``inserts`` is positive the sensor has no demonstration that it
        would observe an event if one occurred, and silence from it must
        not be read as "nothing happened".

        A quiet host therefore does not attest completeness either, which
        is conservative on purpose: this property can only ever withhold
        an attestation, never grant one that was not earned.
        """
        return self.inserts is not None and self.inserts > 0

    @property
    def known_loss(self) -> int:
        """Loss the kernel reported. Raises rather than guessing when the
        counter is unavailable, so a caller cannot accidentally render
        unknown as zero."""
        if self.drops is None or self.truncates is None:
            raise ValueError(
                "drop and truncate counters are unavailable on this pipe; "
                "loss is unknown, not zero")
        return self.drops + self.truncates

    def as_dict(self) -> dict:
        return {"inserts": self.inserts, "reads": self.reads,
                "drops": self.drops, "truncates": self.truncates,
                "queue_length": self.queue_length,
                "queue_limit": self.queue_limit,
                "loss_is_measurable": self.loss_is_measurable,
                "stream_is_live": self.stream_is_live}


class AuditPipe(object):
    """A read-only cursor over an audit pipe descriptor.

    Constructed from a descriptor rather than a path wherever possible,
    so that the privileged ``open`` can happen in the broker and this
    object can live in an unprivileged process (ADR-062).
    """

    #: Read in whole multiples of the kernel's maximum record. The device
    #: is record-oriented, so a buffer at least this large should never
    #: receive a split record -- and ``partial_tails`` records whether
    #: that held.
    READ_CHUNK = MAX_RECORD_SIZE * 4

    #: Backpressure threshold. While at least this much is already
    #: buffered, ``drain`` parses what it holds instead of reading more
    #: from the device. The buffer is never discarded to enforce this:
    #: see ``drain`` for why discarding would have been a defect.
    MAX_CARRY = MAX_RECORD_SIZE * 2

    #: How many decode failures are kept for diagnosis. The count in
    #: ``decode_errors`` is unbounded; only the detail is capped.
    MAX_DECODE_FAILURES = 16

    def __init__(self, fd: int, *, owns_fd: bool = False) -> None:
        if isinstance(fd, bool) or not isinstance(fd, int):
            raise TypeError(f"fd must be an int, got {type(fd).__name__}")
        if fd < 0:
            raise ValueError(f"fd must be non-negative, got {fd}")
        self._fd = fd
        self._owns_fd = owns_fd
        self._carry = b""
        self._closed = False
        self.decode_errors = 0
        self.partial_tails = 0
        self.backpressure_events = 0
        self.bytes_read = 0
        self.records_parsed = 0
        self.ioctl_support: dict[str, bool] = {}
        #: Why a request was refused, by name. ENOTTY means the
        #: kernel has no such command -- our number is wrong or the
        #: command does not exist on this release. Anything else
        #: (EINVAL, EPERM) means the command exists and our *use*
        #: of it is wrong. Collapsing both into "unsupported" threw
        #: away the one bit that distinguishes a bad constant from
        #: a closed door (KF-117).
        self.ioctl_errors: dict[str, str] = {}
        #: Why recent records failed to decode: reason, record size and
        #: the 18-byte header only. Bounded, and deliberately excludes
        #: the body -- an undecodable record may be anybody's exec
        #: arguments, and a diagnostic must not become a second copy of
        #: the audit trail. Run 4 counted three failures out of four
        #: records and could say nothing about any of them.
        self.decode_failures: list[dict] = []

    # -- construction -------------------------------------------------

    @classmethod
    def open_device(cls, path: str = AUDITPIPE_DEVICE) -> "AuditPipe":
        """Open the device directly. Requires root.

        Used by the broker, and by the lab harness. The core is not
        expected to reach this path; it receives a descriptor instead.
        """
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        return cls(fd, owns_fd=True)

    @classmethod
    def from_fd(cls, fd: int) -> "AuditPipe":
        """Adopt a descriptor opened elsewhere, without owning it.

        The non-blocking flag is set here because a blocking read in the
        agent's turn loop would stall detection behind the audit stream.
        """
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        return cls(fd, owns_fd=False)

    @property
    def fileno(self) -> int:
        return self._fd

    @property
    def closed(self) -> bool:
        return self._closed

    # -- kernel interrogation ----------------------------------------

    def _note_refusal(self, name: str, exc: OSError) -> None:
        self.ioctl_support[name] = False
        self.ioctl_errors[name] = errno.errorcode.get(
            exc.errno, str(exc.errno))

    def _ioctl_u32(self, request: int, name: str) -> int | None:
        try:
            raw = fcntl.ioctl(self._fd, request, struct.pack("I", 0), True)
        except OSError as exc:
            self._note_refusal(name, exc)
            return None
        self.ioctl_support[name] = True
        self.ioctl_errors.pop(name, None)
        return struct.unpack("I", raw)[0]

    def _ioctl_u64(self, request: int, name: str) -> int | None:
        try:
            raw = fcntl.ioctl(self._fd, request, struct.pack("Q", 0), True)
        except OSError as exc:
            self._note_refusal(name, exc)
            return None
        self.ioctl_support[name] = True
        self.ioctl_errors.pop(name, None)
        return struct.unpack("Q", raw)[0]

    def kernel_stats(self) -> AuditPipeStats:
        """Ask the kernel what it knows. Unanswered questions stay
        ``None``."""
        return AuditPipeStats(
            inserts=self._ioctl_u64(_AUDITPIPE_GET_INSERTS, "inserts"),
            reads=self._ioctl_u64(_AUDITPIPE_GET_READS, "reads"),
            drops=self._ioctl_u64(_AUDITPIPE_GET_DROPS, "drops"),
            truncates=self._ioctl_u64(_AUDITPIPE_GET_TRUNCATES, "truncates"),
            queue_length=self._ioctl_u32(_AUDITPIPE_GET_QLEN, "qlen"),
            queue_limit=self._ioctl_u32(_AUDITPIPE_GET_QLIMIT, "qlimit"),
        )

    def configure(self, classes: int = CLASS_PROCESS | CLASS_NETWORK,
                  *, raise_queue_limit: bool = True) -> dict:
        """Request per-pipe preselection for the given audit classes.

        Returns a report of what was actually accepted. Nothing here is
        required for the pipe to function: without local preselection the
        pipe inherits the host's global audit configuration, which is the
        documented degradation in ADR-062 rather than a guess at an
        ioctl. The report is what the sensor publishes, so a pipe running
        on global flags is visibly doing so.
        """
        report: dict = {"requested_classes": classes, "local_preselect": False,
                        "preselect_flags": False, "queue_limit": None}

        mode = struct.pack("i", PRESELECT_MODE_LOCAL)
        try:
            fcntl.ioctl(self._fd, _AUDITPIPE_SET_PRESELECT_MODE, mode)
            report["local_preselect"] = True
            self.ioctl_support["set_preselect_mode"] = True
        except OSError as exc:
            self._note_refusal("set_preselect_mode", exc)
            report["local_preselect_error"] = self.ioctl_errors[
                "set_preselect_mode"]

        # au_mask_t is two u32: success mask then failure mask. Both are
        # requested. A connect that was *refused* is still an observation
        # and dropping the failure mask would discard a finding class to
        # reduce volume -- the §53 family.
        mask = struct.pack("II", classes, classes)
        for request, key in ((_AUDITPIPE_SET_PRESELECT_FLAGS,
                              "preselect_flags"),
                             (_AUDITPIPE_SET_PRESELECT_NAFLAGS,
                              "preselect_naflags")):
            try:
                fcntl.ioctl(self._fd, request, mask)
                report[key] = True
                self.ioctl_support[key] = True
            except OSError as exc:
                report[key] = False
                self._note_refusal(key, exc)
                report[f"{key}_error"] = self.ioctl_errors[key]

        if raise_queue_limit:
            limit = self._ioctl_u32(_AUDITPIPE_GET_QLIMIT_MAX, "qlimit_max")
            if limit is not None:
                try:
                    fcntl.ioctl(self._fd, _AUDITPIPE_SET_QLIMIT,
                                struct.pack("I", limit))
                    report["queue_limit"] = limit
                except OSError:
                    report["queue_limit"] = None
        return report

    def flush(self) -> bool:
        """Discard anything already queued, so a measurement starts from
        a known empty state rather than from whatever accumulated while
        the pipe sat open."""
        try:
            fcntl.ioctl(self._fd, _AUDITPIPE_FLUSH)
            self._carry = b""
            return True
        except OSError:
            return False

    # -- reading ------------------------------------------------------

    def wait(self, timeout: float) -> bool:
        """Whether the pipe has data. Never blocks longer than
        ``timeout``, because the caller is a turn loop."""
        if self._closed:
            return False
        try:
            ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout))
        except (OSError, ValueError):
            return False
        return bool(ready)

    def drain(self, timeout: float = 0.0,
              limit: int = 20000) -> list[AuditRecord]:
        """Read and parse whatever is queued, up to ``limit`` records.

        A bounded drain is deliberate: an unbounded one hands the audit
        stream control over how long a detection turn takes, which under
        a flood is a denial of service against the thing meant to notice
        the flood.
        """
        if self._closed:
            return []

        # Backpressure before I/O. If a previous bounded drain left valid
        # records unparsed, work through those before taking more from
        # the kernel. Reading first would grow the buffer without bound
        # whenever the producer outpaces `limit`.
        buf = self._carry
        self._carry = b""
        if len(buf) >= self.MAX_CARRY:
            self.backpressure_events += 1
            records, remainder, _ = self._parse(buf, limit)
            self.records_parsed += len(records)
            self._carry = remainder
            return records

        if timeout and not self.wait(timeout):
            self._carry = buf
            return []

        while True:
            try:
                chunk = self._read_once(self.READ_CHUNK)
            except BlockingIOError:
                break
            except OSError as exc:
                # EAGAIN and EWOULDBLOCK are deliberately absent here:
                # Python raises BlockingIOError for both, and that is
                # caught above. An explicit errno check for them would be
                # unreachable (the KF-108 family) -- mutation testing
                # confirmed it by deleting the branch with no test
                # failing.
                if exc.errno == errno.EINTR:
                    continue
                # Anything else -- EIO, EBADF -- is not a condition to
                # continue quietly through. Returning no records would
                # read as "the host was quiet".
                raise
            if not chunk:
                break
            self.bytes_read += len(chunk)
            buf += chunk
            if len(buf) >= self.READ_CHUNK or not self.wait(0.0):
                break

        records, remainder, reason = self._parse(buf, limit)
        self.records_parsed += len(records)
        self._carry = remainder

        # Why the buffer has a tail matters, and conflating the two
        # reasons was a defect (KF-110). After a *truncation* the tail is
        # a prefix of one incomplete record, so it is structurally
        # smaller than MAX_RECORD_SIZE and counting it as a split record
        # is right. After hitting ``limit`` the tail is whole, valid,
        # unparsed records -- up to a full read chunk of them -- and
        # treating that as a desynchronised stream would discard good
        # telemetry under exactly the load where it matters most, while
        # reporting the loss as corruption.
        if reason == "truncated":
            self.partial_tails += 1
        return records

    def _read_once(self, size: int) -> bytes:
        """One read from the descriptor.

        Separated so that fault injection has somewhere to stand. The
        kernel error paths below -- ``EAGAIN``, ``EINTR``, a zero-length
        read -- cannot be provoked through an ordinary pipe, and an
        untested error path in a sensor is a silent-stall waiting to
        happen: ``EINTR`` handled as a fatal error would end telemetry on
        a signal, and handled as end-of-stream would drop the buffer.

        This is a seam, not a double. The real read is what runs in every
        non-test caller, and the injecting subclass lives in the tests.
        """
        return os.read(self._fd, size)

    def _parse(self, buf: bytes,
               limit: int) -> tuple[list[AuditRecord], bytes, str]:
        """Split ``buf`` into records, returning the tail and *why* it is
        there.

        The reason is part of the result rather than inferred from the
        tail's length, because the two causes need opposite handling and
        length cannot distinguish them (KF-110):

        ``complete``   nothing left over.
        ``truncated``  the tail is a prefix of one incomplete record.
        ``limit``      the tail is whole records the caller did not ask
                       for yet. Valid data; must be preserved.
        ``error``      a malformed record whose extent cannot be
                       confirmed. The next record's offset is unknowable
                       without the resynchronisation the parser refuses,
                       so the rest of the buffer is a real loss and is
                       counted as one. A record that is merely
                       *unsupported* -- unknown token, trailer confirming
                       the header's size -- is counted and stepped over,
                       and does not end the buffer.
        """
        out: list[AuditRecord] = []
        offset = 0
        while offset < len(buf):
            if len(out) >= limit:
                return out, buf[offset:], "limit"
            try:
                record, offset = parse_record(buf, offset)
            except BsmTruncated:
                return out, buf[offset:], "truncated"
            except BsmParseError as exc:
                self.decode_errors += 1
                if len(self.decode_failures) < self.MAX_DECODE_FAILURES:
                    self.decode_failures.append({
                        "reason": str(exc),
                        "bytes_available": len(buf) - offset,
                        "header_hex": buf[offset:offset + 18].hex(),
                    })
                if isinstance(exc, BsmUnsupportedRecord):
                    # Counted above like any refusal -- an event arrived
                    # and was not reported, so the attestation goes --
                    # but its extent is confirmed by its own trailer, so
                    # the records behind it are not thrown away with it
                    # (ADR-064).
                    offset = exc.next_offset
                    continue
                return out, b"", "error"
            out.append(record)
        return out, b"", "complete"

    # -- lifecycle ----------------------------------------------------

    def close(self) -> None:
        """Close only a descriptor this object opened.

        A descriptor passed in from the broker belongs to the caller.
        Closing it here would reach outside this object's ownership and,
        in the agent, would silently terminate telemetry that something
        else still believes is running.
        """
        self._closed = True
        self._carry = b""
        if self._owns_fd:
            try:
                os.close(self._fd)
            except OSError:
                pass

    def __enter__(self) -> "AuditPipe":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()
