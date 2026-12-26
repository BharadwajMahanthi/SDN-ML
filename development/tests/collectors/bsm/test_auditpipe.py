"""The audit pipe reader, with the device stood in for by a real pipe.

``os.pipe()`` is used as the descriptor under test. That is a test double
for *the device*, not for the parser or the framing logic: the reads are
real reads on a real kernel fd with real non-blocking semantics, and the
bytes fed through it are records Apple's libbsm produced. What it cannot
reproduce is the device's own behaviour -- record alignment, the kernel
queue, and the ioctls -- and no claim about those is made here. They are
the subject of the live run, and AGENTS.md's rule applies: the real
adapter must pass this same suite.

The property these tests attack hardest is the one the sensor's honesty
rests on:

    **Loss the reader cannot measure must never be reported as zero.**

A pipe that answers no ioctls (which ``os.pipe()`` does not) is exactly
the degraded case, so the double is well suited to proving that the
degradation is visible rather than silently benign.
"""

from __future__ import annotations

import errno
import json
import os
import struct
from pathlib import Path

import pytest

from annulon.collectors.bsm.auditpipe import (
    _IOC_VOID, AuditPipe, AuditPipeStats, _ioc, _ior, _iow,
)
from annulon.collectors.bsm.records import MAX_RECORD_SIZE

GOLDEN = (Path(__file__).resolve().parents[2]
          / "fixtures" / "bsm" / "golden.json")
CASES = {c["name"]: c for c in json.loads(GOLDEN.read_text())["cases"]}
CONNECT = bytes.fromhex(CASES["record_connect_ipv4"]["hex"])
EXECVE = bytes.fromhex(CASES["record_execve"]["hex"])


@pytest.fixture
def pipe():
    """A readable fd plus a writer, cleaned up either way."""
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    reader = AuditPipe(read_fd, owns_fd=True)
    try:
        yield reader, write_fd
    finally:
        reader.close()
        try:
            os.close(write_fd)
        except OSError:
            pass


class TestTheIoctlEncodingIsVerified(object):
    """``sys/ioccom.h`` reproduced in Python, checked against constants
    the standard library already carries for this platform.

    This separates two very different confidence levels. The *encoding*
    is verified here against real Darwin values. The audit-specific
    *request numbers* built with it are checked against Apple's own
    header by :class:`TestTheRequestNumbersMatchApplesHeader` below.
    """

    @pytest.mark.parametrize("name,group,number,size", [
        ("TIOCGWINSZ", "t", 104, 8),
        ("FIONREAD", "f", 127, 4),
    ])
    def test_ior_matches_the_platform(self, name, group, number, size):
        import termios

        assert _ior(group, number, size) == getattr(termios, name)

    def test_iow_matches_the_platform(self):
        import termios

        assert _iow("t", 103, 8) == termios.TIOCSWINSZ

    def test_io_void_matches_the_platform(self):
        import termios

        assert _ioc(_IOC_VOID, "t", 13, 0) == termios.TIOCEXCL

    def test_the_size_field_is_masked(self):
        """``IOCPARM_MASK`` is 13 bits. An oversized length must wrap the
        way the C macro wraps rather than corrupting the group byte."""
        assert _ior("A", 1, 0x2000) == _ior("A", 1, 0)


# Dumped by compiling security/audit/audit_ioctl.h on Darwin 27.2.0,
# arm64, with the Xcode 'cc' default SDK. Golden values, not assertions
# about what the encoder happens to produce: the point is to catch a
# constant drifting away from the header, so these are literals.
APPLES_REQUEST_NUMBERS = {
    "_AUDITPIPE_GET_QLEN": 0x40044101,
    "_AUDITPIPE_GET_QLIMIT": 0x40044102,
    "_AUDITPIPE_SET_QLIMIT": 0x80044103,
    "_AUDITPIPE_GET_QLIMIT_MAX": 0x40044105,
    "_AUDITPIPE_SET_PRESELECT_FLAGS": 0x80084107,
    "_AUDITPIPE_SET_PRESELECT_NAFLAGS": 0x80084109,
    "_AUDITPIPE_GET_PRESELECT_MODE": 0x4004410E,
    "_AUDITPIPE_SET_PRESELECT_MODE": 0x8004410F,
    "_AUDITPIPE_FLUSH": 0x20004110,
    "_AUDITPIPE_GET_MAXAUDITDATA": 0x40044111,
    "_AUDITPIPE_GET_INSERTS": 0x40084164,
    "_AUDITPIPE_GET_READS": 0x40084165,
    "_AUDITPIPE_GET_DROPS": 0x40084166,
    "_AUDITPIPE_GET_TRUNCATES": 0x40084167,
}

_IOCTL_HEADER = (
    "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform"
    "/Developer/SDKs/MacOSX.sdk/usr/include/security/audit/audit_ioctl.h")


class TestTheRequestNumbersMatchApplesHeader(object):
    """The numbers are quoted, not remembered.

    Two live runs were spent on wrong request numbers, both because the
    header was presumed absent from the SDK. It ships under
    ``security/audit/``; only the ``bsm/`` path OpenBSM uses is missing
    (KF-118). The statistics requests in particular are commands 100-103
    in a separate block, not 18-21 (KF-117) -- which is why the drop
    counter, the single value that governs whether this tier may attest
    completeness, was unreachable for two rounds.

    Three layers, deliberately:

    1. the module's constants equal the golden literals, always;
    2. the golden literals equal what the compiler produces from the
       header, when a compiler and the header are present;
    3. the running kernel answers them, which only the live probe can
       show and which no test here claims.
    """

    @pytest.mark.parametrize("name,expected",
                             sorted(APPLES_REQUEST_NUMBERS.items()))
    def test_constant_matches_the_header_value(self, name, expected):
        import annulon.collectors.bsm.auditpipe as mod

        assert getattr(mod, name) == expected, (
            f"{name} drifted from audit_ioctl.h: "
            f"{getattr(mod, name):#010x} != {expected:#010x}")

    def test_every_statistics_request_is_in_the_hundreds_block(self):
        """The specific mistake, named so it cannot come back quietly."""
        for name in ("_AUDITPIPE_GET_INSERTS", "_AUDITPIPE_GET_READS",
                     "_AUDITPIPE_GET_DROPS", "_AUDITPIPE_GET_TRUNCATES"):
            command = APPLES_REQUEST_NUMBERS[name] & 0xFF
            assert 100 <= command <= 103, (
                f"{name} is command {command}; Apple's header puts the "
                f"statistics requests at 100-103, and reconstructing them "
                f"as 18-21 made the drop counter unreadable")

    def test_the_golden_table_is_what_the_compiler_produces(self):
        """Regenerate from the header. Skipped where it cannot run, and
        the skip is a gap rather than a pass."""
        import shutil
        import subprocess
        import tempfile

        if not os.path.exists(_IOCTL_HEADER):
            pytest.skip(f"NOT_RUN: {_IOCTL_HEADER} absent on this host")
        if shutil.which("cc") is None:
            pytest.skip("NOT_RUN: no C compiler, so the header cannot be "
                        "compiled to confirm the golden table")

        names = [n.replace("_AUDITPIPE_", "AUDITPIPE_")
                 for n in sorted(APPLES_REQUEST_NUMBERS)]
        body = "\n".join(
            f'  printf("%s %u\\n", "{n}", (unsigned){n});' for n in names)
        src = ("#include <stdio.h>\n"
               "#include <sys/ioccom.h>\n"
               "#include <bsm/audit.h>\n"
               "#include <security/audit/audit_ioctl.h>\n"
               "int main(void){\n" + body + "\n return 0;}\n")
        with tempfile.TemporaryDirectory() as tmp:
            c = os.path.join(tmp, "dump.c")
            exe = os.path.join(tmp, "dump")
            with open(c, "w") as fh:
                fh.write(src)
            build = subprocess.run(["cc", "-o", exe, c],
                                   capture_output=True, text=True)
            if build.returncode != 0:
                pytest.skip("NOT_RUN: the header would not compile here: "
                            + build.stderr.strip()[:200])
            run = subprocess.run([exe], capture_output=True, text=True,
                                 check=True)

        compiled = {}
        for line in run.stdout.strip().splitlines():
            name, value = line.split()
            compiled["_" + name] = int(value)
        assert compiled == APPLES_REQUEST_NUMBERS, (
            "the golden table and the header disagree; the header wins")


class TestUnknownLossIsNeverZero(object):
    """The honesty property. ADR-054 and KF-103: degraded observation
    must not read as security success."""

    def test_a_pipe_that_answers_no_ioctls_reports_unknown(self, pipe):
        reader, _ = pipe
        stats = reader.kernel_stats()
        assert stats.drops is None, (
            "a plain pipe cannot answer the drop ioctl; reporting 0 would "
            "attest completeness that was never measured")
        assert stats.truncates is None
        assert stats.loss_is_measurable is False

    def test_known_loss_refuses_to_guess(self, pipe):
        reader, _ = pipe
        stats = reader.kernel_stats()
        with pytest.raises(ValueError, match="unknown, not zero"):
            stats.known_loss

    def test_known_loss_works_when_the_kernel_answered(self):
        stats = AuditPipeStats(drops=3, truncates=1)
        assert stats.loss_is_measurable is True
        assert stats.known_loss == 4

    def test_zero_drops_is_distinguishable_from_unknown_drops(self):
        measured = AuditPipeStats(drops=0, truncates=0)
        unknown = AuditPipeStats()
        assert measured.loss_is_measurable is True
        assert measured.known_loss == 0
        assert unknown.loss_is_measurable is False
        assert measured.as_dict() != unknown.as_dict()

    def test_a_partially_answering_pipe_is_still_unmeasurable(self):
        """Drops known but truncates unknown is not "mostly fine": a
        truncated record is a lost record."""
        stats = AuditPipeStats(drops=0, truncates=None)
        with pytest.raises(ValueError):
            stats.known_loss

    def test_ioctl_support_is_reported_per_request(self, pipe):
        reader, _ = pipe
        reader.kernel_stats()
        assert reader.ioctl_support["drops"] is False
        assert set(reader.ioctl_support) >= {
            "inserts", "reads", "drops", "truncates", "qlen", "qlimit"}


class TestReadingAndFraming(object):

    def test_a_single_record_is_read_and_parsed(self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT)
        records = reader.drain()
        assert len(records) == 1
        assert records[0].subject is not None
        assert records[0].subject.pid == 4242
        assert records[0].socket_endpoint.address == "192.0.2.77"

    def test_many_records_in_one_read(self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 5 + EXECVE * 3)
        records = reader.drain()
        assert len(records) == 8
        assert [r.event_name for r in records] == (
            ["CONNECT"] * 5 + ["EXECVE"] * 3)

    def test_a_record_split_across_reads_is_reassembled(self, pipe):
        """The device is expected to be record-aligned, but that
        expectation is not trusted. If it is ever wrong, records must be
        reassembled rather than lost."""
        reader, write_fd = pipe
        os.write(write_fd, CONNECT[:30])
        assert reader.drain() == []
        assert reader.partial_tails == 1

        os.write(write_fd, CONNECT[30:])
        records = reader.drain()
        assert len(records) == 1
        assert records[0].subject.pid == 4242

    def test_a_record_split_one_byte_at_a_time(self, pipe):
        reader, write_fd = pipe
        for index in range(len(CONNECT) - 1):
            os.write(write_fd, CONNECT[index:index + 1])
            assert reader.drain() == [], f"yielded early at byte {index}"
        os.write(write_fd, CONNECT[-1:])
        records = reader.drain()
        assert len(records) == 1
        assert records[0].subject.pid == 4242

    def test_a_trailing_partial_record_does_not_lose_the_complete_ones(
            self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT + CONNECT[:20])
        records = reader.drain()
        assert len(records) == 1
        assert reader.partial_tails == 1
        os.write(write_fd, CONNECT[20:])
        assert len(reader.drain()) == 1

    def test_an_empty_pipe_yields_nothing_and_does_not_block(self, pipe):
        reader, _ = pipe
        assert reader.drain() == []
        assert reader.drain(timeout=0.01) == []

    def test_drain_is_bounded(self, pipe):
        """An unbounded drain lets the audit stream dictate how long a
        detection turn takes, which under a flood is a denial of service
        against the component meant to notice the flood."""
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 40)
        records = reader.drain(limit=10)
        assert len(records) == 10
        assert len(reader.drain(limit=10)) == 10

    def test_the_limit_does_not_discard_the_unread_remainder(self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 6)
        first = reader.drain(limit=2)
        rest = reader.drain(limit=100)
        assert len(first) == 2
        assert len(rest) == 4, "records beyond the limit were dropped"


class TestFailureHandling(object):

    def test_a_malformed_record_is_counted_not_silently_skipped(self, pipe):
        reader, write_fd = pipe
        corrupt = bytearray(CONNECT)
        corrupt[18] = 0x99
        os.write(write_fd, bytes(corrupt))
        assert reader.drain() == []
        assert reader.decode_errors == 1

    def test_an_unconfirmed_frame_ends_the_buffer(self, pipe):
        """Replaces the test that forbade continuing after any refusal.
        ADR-064 permits stepping over a record only when its own trailer
        confirms its header; this is the case where it does not, and the
        old behaviour must hold exactly. The confirmed case and the
        steering attempts live in test_inkernel_contract.py."""
        reader, write_fd = pipe
        corrupt = bytearray(CONNECT)
        corrupt[18] = 0x99
        corrupt[-6] ^= 0xFF          # break the trailer's magic
        os.write(write_fd, bytes(corrupt) + CONNECT)
        assert reader.drain() == [], (
            "the reader continued past a record whose extent nothing "
            "confirmed")
        assert reader.decode_errors == 1

    def test_a_truncated_tail_is_structurally_smaller_than_one_record(
            self, pipe):
        """Why a desynchronisation guard here would be dead code.

        A tail left by truncation is a prefix of a single incomplete
        record, and a record cannot exceed ``MAX_RECORD_SIZE``. So the
        tail is bounded by the format, not by a check -- demonstrated
        rather than asserted in a branch that cannot be reached (the
        KF-108 lesson).
        """
        reader, write_fd = pipe
        header = (bytes([0x14]) + struct.pack(">I", MAX_RECORD_SIZE)
                  + bytes([11]) + struct.pack(">HH", 32, 0)
                  + struct.pack(">II", 0, 0))
        os.write(write_fd, header + b"\x00" * 4000)
        assert reader.drain() == []
        assert reader.partial_tails == 1
        assert len(reader._carry) < MAX_RECORD_SIZE

    def test_the_carry_buffer_cannot_grow_without_bound(self, pipe):
        reader, write_fd = pipe
        for _ in range(8):
            os.write(write_fd, CONNECT[:40])
            reader.drain()
            assert len(reader._carry) < MAX_RECORD_SIZE

    def test_reading_a_closed_pipe_is_not_an_error(self, pipe):
        reader, _ = pipe
        reader.close()
        assert reader.drain() == []
        assert reader.closed is True
        assert reader.wait(0.0) is False


class TestDescriptorOwnership(object):
    """ADR-062 decision 4: the broker opens the device and the core reads
    it. Getting ownership wrong would have the core close telemetry the
    broker still believes is running."""

    def test_a_borrowed_descriptor_is_not_closed(self):
        read_fd, write_fd = os.pipe()
        try:
            reader = AuditPipe.from_fd(read_fd)
            reader.close()
            # Still usable: close() must not have touched it.
            os.write(write_fd, CONNECT)
            assert os.read(read_fd, 4096) == CONNECT
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_an_owned_descriptor_is_closed(self):
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        reader = AuditPipe(read_fd, owns_fd=True)
        reader.close()
        with pytest.raises(OSError):
            os.read(read_fd, 1)

    def test_from_fd_sets_non_blocking(self):
        """A blocking read in the agent's turn loop would stall detection
        behind the audit stream."""
        read_fd, write_fd = os.pipe()
        try:
            os.set_blocking(read_fd, True)
            AuditPipe.from_fd(read_fd)
            assert os.get_blocking(read_fd) is False
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_the_context_manager_closes(self):
        read_fd, write_fd = os.pipe()
        try:
            with AuditPipe(read_fd, owns_fd=False) as reader:
                assert reader.closed is False
            assert reader.closed is True
        finally:
            os.close(read_fd)
            os.close(write_fd)

    @pytest.mark.parametrize("bad", [None, "3", 3.0, True, False, [3]])
    def test_a_non_integer_descriptor_is_refused(self, bad):
        """``True`` is an ``int`` in Python and would be adopted as fd 1,
        standard output (KF-90, KF-106)."""
        with pytest.raises(TypeError):
            AuditPipe(bad)

    def test_a_negative_descriptor_is_refused(self):
        with pytest.raises(ValueError):
            AuditPipe(-1)


class TestConfigurationReportsWhatWasAccepted(object):
    """ADR-062 cost 2: the preselection ioctls are unverified, so the
    adapter must degrade to the host's global audit configuration rather
    than guess -- and must say which happened."""

    def test_configure_reports_failure_rather_than_raising(self, pipe):
        reader, _ = pipe
        report = reader.configure()
        assert report["local_preselect"] is False
        assert report["preselect_flags"] is False
        assert "local_preselect_error" in report

    def test_configure_records_the_requested_classes(self, pipe):
        reader, _ = pipe
        report = reader.configure()
        assert report["requested_classes"] == 0x80 | 0x100, (
            "process and network classes together are what let one pipe "
            "serve both tiers with kernel-guaranteed ordering")

    def test_flush_reports_failure_rather_than_raising(self, pipe):
        reader, _ = pipe
        assert reader.flush() is False

    def test_a_failed_configure_does_not_prevent_reading(self, pipe):
        """Falling back to global preselection is a documented
        degradation, not a failure to start."""
        reader, write_fd = pipe
        reader.configure()
        os.write(write_fd, CONNECT)
        assert len(reader.drain()) == 1


class TestTheBoundedDrainDoesNotDiscardRecords(object):
    """KF-110: the record limit and a truncated read need opposite
    handling, and the tail's length cannot tell them apart.

    After truncation the tail is a fragment and counting it as a split
    record is correct. After hitting ``limit`` the tail is whole, valid,
    unparsed records -- potentially a full read chunk of them. An earlier
    version compared the tail's size against a threshold and discarded it
    as a desynchronised stream, which would have thrown away good
    telemetry under precisely the load where the tier matters, and
    reported that loss as corruption.
    """

    def test_a_tiny_limit_against_a_large_batch_keeps_everything(self, pipe):
        reader, write_fd = pipe
        total = 300
        os.write(write_fd, CONNECT * total)
        seen = []
        for _ in range(total + 5):
            batch = reader.drain(limit=1)
            if not batch:
                break
            seen.extend(batch)
        assert len(seen) == total, (
            f"a bounded drain lost {total - len(seen)} valid records")
        assert all(r.subject.pid == 4242 for r in seen)

    def test_hitting_the_limit_is_not_counted_as_a_split_record(self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 10)
        reader.drain(limit=3)
        assert reader.partial_tails == 0, (
            "reaching the record limit is backpressure, not a record "
            "split across two reads")

    def test_hitting_the_limit_is_not_counted_as_a_decode_error(self, pipe):
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 10)
        reader.drain(limit=3)
        assert reader.decode_errors == 0

    def test_backpressure_stops_reading_more_from_the_device(self, pipe):
        """Once enough is buffered, the next drain must work through the
        buffer rather than taking more from the kernel -- otherwise a
        producer faster than ``limit`` grows the buffer without bound."""
        reader, write_fd = pipe
        reader._carry = CONNECT * (reader.MAX_CARRY // len(CONNECT) + 1)
        buffered = len(reader._carry)
        assert buffered >= reader.MAX_CARRY
        before = reader.bytes_read
        reader.drain(limit=5)
        assert reader.bytes_read == before, (
            "the device was read while the buffer was already full")
        assert reader.backpressure_events == 1

    def test_backpressure_still_returns_records(self, pipe):
        reader, _ = pipe
        reader._carry = CONNECT * (reader.MAX_CARRY // len(CONNECT) + 1)
        records = reader.drain(limit=5)
        assert len(records) == 5
        assert records[0].subject.pid == 4242

    def test_the_buffer_drains_to_empty_under_repeated_calls(self, pipe):
        reader, _ = pipe
        count = reader.MAX_CARRY // len(CONNECT) + 1
        reader._carry = CONNECT * count
        seen = 0
        for _ in range(count + 10):
            batch = reader.drain(limit=7)
            if not batch:
                break
            seen += len(batch)
        assert seen == count
        assert reader._carry == b""

    def test_a_timeout_that_expires_does_not_discard_the_buffer(self, pipe):
        """An early return on an idle pipe must preserve a partial record
        already held, or a record split across reads is lost whenever the
        next read is slow."""
        reader, write_fd = pipe
        os.write(write_fd, CONNECT[:30])
        reader.drain()
        assert len(reader._carry) == 30

        assert reader.drain(timeout=0.01) == []
        assert len(reader._carry) == 30, (
            "the partial record was dropped when the pipe went idle")

        os.write(write_fd, CONNECT[30:])
        records = reader.drain()
        assert len(records) == 1
        assert records[0].subject.pid == 4242


class _InjectingPipe(AuditPipe):
    """An ``AuditPipe`` whose reads come from a scripted sequence.

    Fault injection, not a device double: every other method is the real
    one, and the sequence entries are either real record bytes or real
    ``OSError`` instances. It exists because ``EAGAIN``, ``EINTR`` and a
    zero-length read cannot be provoked through an ordinary pipe, and
    those branches decide whether the sensor stalls, drops its buffer, or
    keeps going.
    """

    def __init__(self, script):
        read_fd, self._write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        super().__init__(read_fd, owns_fd=True)
        self.script = list(script)
        self.read_calls = 0

    def _read_once(self, size: int) -> bytes:
        self.read_calls += 1
        if not self.script:
            raise BlockingIOError(errno.EAGAIN, "nothing scripted")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def wait(self, timeout: float) -> bool:
        return bool(self.script)

    def close(self) -> None:
        super().close()
        try:
            os.close(self._write_fd)
        except OSError:
            pass


class TestKernelErrorPaths(object):
    """Fault injection on the read path.

    An unexercised error branch in a sensor is how telemetry stops
    without anyone noticing. Each of these was a surviving mutation
    before it was written.
    """

    def test_eintr_is_retried_not_treated_as_end_of_stream(self):
        """A signal must not cost a record. Treating ``EINTR`` as the end
        of the stream would drop whatever was buffered and return early
        every time the process took a signal."""
        reader = _InjectingPipe([
            OSError(errno.EINTR, "interrupted"),
            CONNECT,
        ])
        try:
            records = reader.drain()
            assert len(records) == 1
            assert records[0].subject.pid == 4242
            assert reader.read_calls == 2, "the read was not retried"
        finally:
            reader.close()

    def test_eagain_ends_the_read_without_losing_what_was_read(self):
        reader = _InjectingPipe([
            CONNECT,
            OSError(errno.EAGAIN, "would block"),
        ])
        try:
            records = reader.drain()
            assert len(records) == 1
        finally:
            reader.close()

    def test_ewouldblock_is_handled_like_eagain(self):
        reader = _InjectingPipe([
            CONNECT, OSError(errno.EWOULDBLOCK, "would block")])
        try:
            assert len(reader.drain()) == 1
        finally:
            reader.close()

    def test_blockingioerror_ends_the_read(self):
        reader = _InjectingPipe([CONNECT, BlockingIOError(errno.EAGAIN, "x")])
        try:
            assert len(reader.drain()) == 1
        finally:
            reader.close()

    def test_a_zero_length_read_ends_the_read(self):
        """End of file on the device. Must stop, not spin."""
        reader = _InjectingPipe([CONNECT, b"", CONNECT])
        try:
            records = reader.drain()
            assert len(records) == 1
            assert reader.read_calls == 2, "read did not stop at EOF"
        finally:
            reader.close()

    def test_an_unexpected_oserror_is_not_swallowed(self):
        """``EIO`` on the audit device is not a condition to continue
        quietly through. Silently returning no records would read as 'the
        host was quiet'."""
        reader = _InjectingPipe([OSError(errno.EIO, "device failure")])
        try:
            with pytest.raises(OSError) as caught:
                reader.drain()
            assert caught.value.errno == errno.EIO
        finally:
            reader.close()

    def test_ebadf_is_not_swallowed(self):
        reader = _InjectingPipe([OSError(errno.EBADF, "bad descriptor")])
        try:
            with pytest.raises(OSError):
                reader.drain()
        finally:
            reader.close()

    def test_a_record_split_across_injected_reads_is_reassembled(self):
        reader = _InjectingPipe([CONNECT[:10], CONNECT[10:40], CONNECT[40:]])
        try:
            records = reader.drain()
            assert len(records) == 1
            assert records[0].subject.pid == 4242
        finally:
            reader.close()


class TestRemainingBoundaries(object):
    """Boundaries that surfaced as mutation survivors."""

    def test_descriptor_zero_is_valid(self):
        """fd 0 is a real descriptor, so the bound must be `< 0` and not
        `<= 0`. A broker passing a descriptor over SCM_RIGHTS into a
        freshly executed process can legitimately land on 0, and
        refusing it would turn a working handover into a sensor that
        will not start.

        Constructed with the literal 0 rather than a dup: a dup returns a
        non-zero descriptor and would not exercise the boundary at all.
        No read is attempted, so stdin is untouched.
        """
        reader = AuditPipe(0, owns_fd=False)
        assert reader.fileno == 0
        assert reader.closed is False
        reader.close()

    def test_backpressure_triggers_at_exactly_the_threshold(self, pipe):
        """The threshold is inclusive: at exactly ``MAX_CARRY`` the
        device must not be read again."""
        reader, write_fd = pipe
        filler = CONNECT * (reader.MAX_CARRY // len(CONNECT))
        pad = reader.MAX_CARRY - len(filler)
        reader._carry = filler + CONNECT[:pad] if pad else filler
        assert len(reader._carry) == reader.MAX_CARRY
        before = reader.bytes_read
        reader.drain(limit=2)
        assert reader.bytes_read == before
        assert reader.backpressure_events == 1

    def test_one_byte_below_the_threshold_still_reads(self, pipe):
        reader, write_fd = pipe
        reader._carry = b"\x00" * (reader.MAX_CARRY - 1)
        os.write(write_fd, CONNECT)
        reader.drain()
        assert reader.bytes_read > 0, (
            "the device was not read although the buffer was below the "
            "backpressure threshold")

    def test_a_positive_timeout_still_returns_ready_data(self, pipe):
        """`if timeout and not self.wait(timeout)` -- inverting the
        condition would make a timed drain return nothing precisely when
        data was ready."""
        reader, write_fd = pipe
        os.write(write_fd, CONNECT)
        records = reader.drain(timeout=0.5)
        assert len(records) == 1, (
            "a timed drain discarded data that was ready")

    def test_a_fully_consumed_buffer_is_not_counted_as_a_split_record(
            self, pipe):
        """The parse loop must stop at the end of the buffer rather than
        attempting one more record, which would register a phantom
        truncation on every clean read."""
        reader, write_fd = pipe
        os.write(write_fd, CONNECT * 4)
        records = reader.drain()
        assert len(records) == 4
        assert reader.partial_tails == 0
        assert reader._carry == b""


class TestEquivalentOrUnreachableWithThisDouble(object):
    """Named survivors. AGENTS.md forbids averaging them away."""

    def test_wait_on_a_closed_pipe_is_false_either_way(self, pipe):
        """``wait``'s ``if self._closed`` guard is equivalent: without
        it, ``select`` on the closed descriptor raises ``OSError``, which
        the method already catches and reports as not-ready. The guard
        avoids the exception rather than changing the answer."""
        reader, _ = pipe
        reader.close()
        assert reader.wait(0.0) is False
        assert reader.wait(0.01) is False

    def test_the_queue_limit_path_needs_the_real_device(self, pipe):
        """``configure``'s queue-limit branch only runs when the kernel
        answers ``GET_QLIMIT_MAX``. A pipe answers no ioctls, so the
        branch is unreachable here and its mutations cannot be killed by
        this suite.

        This is recorded rather than worked around: it is a genuine gap
        that only the live run on the real device closes, and it is
        listed as such in the capability's limitations rather than
        counted as covered.
        """
        reader, _ = pipe
        report = reader.configure()
        assert report["queue_limit"] is None
        assert reader.ioctl_support.get("qlimit_max") is False


class TestTheReadChunkBoundary(object):
    """One read must stop at a full chunk rather than looping again.

    The bound is inclusive: at exactly ``READ_CHUNK`` bytes the drain
    returns what it has. A `>` bound would read a second chunk whenever
    the first came back exactly full, doubling the work done inside a
    single detection turn precisely under load.
    """

    def test_a_full_chunk_ends_the_read(self):
        per = len(CONNECT)
        whole = AuditPipe.READ_CHUNK // per
        pad = AuditPipe.READ_CHUNK - (whole * per)
        chunk = CONNECT * whole + CONNECT[:pad]
        assert len(chunk) == AuditPipe.READ_CHUNK

        reader = _InjectingPipe([chunk, CONNECT])
        try:
            records = reader.drain(limit=100000)
            assert reader.read_calls == 1, (
                "a second chunk was read although the first was already "
                "full")
            assert len(records) == whole
            assert len(reader._carry) == pad
        finally:
            reader.close()

    def test_one_byte_short_of_a_full_chunk_reads_again(self):
        reader = _InjectingPipe([CONNECT, CONNECT])
        try:
            records = reader.drain(limit=100000)
            assert reader.read_calls >= 2
            assert len(records) == 2
        finally:
            reader.close()
