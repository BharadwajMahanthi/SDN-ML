"""Attacking the BSM parser.

DO NOT TEST THAT THE CODE CAN PASS. TRY TO MAKE THE SECURITY PROPERTY
FAIL. (ADR-049)

The property under attack is not "the parser does not crash". A parser
that crashes on a hostile record is merely unavailable, and the sensor
counts that. The property that actually matters is:

    **A record the parser does not fully understand must never produce an
    attribution, and must never produce an attribution belonging to a
    different process.**

A crash is a bad day. A confident wrong pid is a false accusation that
containment would then act on -- it is the failure mode that makes the
security agent the dangerous component. So most of what follows tries to
make the parser emit *a* subject that an attacker chose, rather than
trying to make it fall over.

Randomised cases use a seeded stdlib generator, matching the convention
in ``development/tests/domain/test_properties.py``: reproducible by
construction, no extra dependency in a security-critical test path.
"""

from __future__ import annotations

import json
import random
import struct
from pathlib import Path

import pytest

from annulon.collectors.bsm.records import (
    MAX_RECORD_SIZE, TRAILER_MAGIC, BsmParseError, BsmTruncated,
    iter_records, parse_record,
)

GOLDEN = (Path(__file__).resolve().parents[2]
          / "fixtures" / "bsm" / "golden.json")
CASES = {c["name"]: c for c in json.loads(GOLDEN.read_text())["cases"]}


def _valid_connect() -> bytes:
    return bytes.fromhex(CASES["record_connect_ipv4"]["hex"])


def _resize(raw: bytes, size: int) -> bytes:
    """Rewrite the header's declared size, leaving the trailer alone."""
    return raw[:1] + struct.pack(">I", size) + raw[5:]


class TestTheValidCaseFirst(object):
    """A negative control. If this fails, every refusal below proves
    nothing -- an experiment that cannot succeed has not measured
    anything."""

    def test_the_known_good_record_parses(self):
        record, end = parse_record(_valid_connect())
        assert end == len(_valid_connect())
        assert record.subject is not None
        assert record.subject.pid == 4242


class TestTruncationNeverYieldsARecord(object):
    """A stream read can split a record anywhere. Every prefix must be
    refused, not partially trusted."""

    def test_every_prefix_is_refused(self):
        raw = _valid_connect()
        for cut in range(len(raw)):
            with pytest.raises(BsmParseError) as caught:
                parse_record(raw[:cut])
            assert isinstance(caught.value, BsmParseError)

    def test_a_prefix_never_leaks_a_subject(self):
        """The real risk: a 40-byte prefix contains a complete, valid
        subject token. If the parser returned what it had so far, that
        pid would be attributed to a connection whose destination was
        never read."""
        raw = _valid_connect()
        for cut in range(len(raw)):
            try:
                record, _ = parse_record(raw[:cut])
            except BsmParseError:
                continue
            pytest.fail(
                f"a {cut}-byte prefix produced a record with "
                f"subject={record.subject}")

    def test_iter_records_stops_at_a_partial_tail(self):
        raw = _valid_connect()
        records = list(iter_records(raw + raw[:30]))
        assert len(records) == 1, (
            "the complete record is yielded; the partial tail is not")


class TestSizeDisagreementIsAlwaysRefused(object):
    """The header declares a length, the trailer repeats it, and the
    tokens imply a third. All three must agree or bytes are hiding
    somewhere."""

    def test_size_above_the_kernel_maximum(self):
        with pytest.raises(BsmParseError, match="exceeds kernel maximum"):
            parse_record(_resize(_valid_connect(), MAX_RECORD_SIZE + 1))

    def test_size_below_the_structural_minimum(self):
        with pytest.raises(BsmParseError, match="below minimum"):
            parse_record(_resize(_valid_connect(), 24))

    def test_size_beyond_the_buffer_is_truncation_not_corruption(self):
        """These must stay distinguishable: one is a short read to retry,
        the other is a defect to count."""
        with pytest.raises(BsmTruncated):
            parse_record(_resize(_valid_connect(), 4096))

    def test_zero_size(self):
        with pytest.raises(BsmParseError):
            parse_record(_resize(_valid_connect(), 0))

    def test_trailer_count_disagreeing_with_header(self):
        raw = bytearray(_valid_connect())
        raw[-4:] = struct.pack(">I", len(raw) - 1)
        with pytest.raises(BsmParseError, match="disagrees"):
            parse_record(bytes(raw))

    def test_trailer_magic_corrupted(self):
        raw = bytearray(_valid_connect())
        raw[-6:-4] = b"\xde\xad"
        with pytest.raises(BsmParseError, match="trailer magic"):
            parse_record(bytes(raw))

    def test_a_short_declared_size_cannot_read_the_next_record(self):
        """Two concatenated records, the first under-declaring its length.
        The parser must refuse rather than find the second record's
        trailer and accept a frankenstein spanning both."""
        one = _valid_connect()
        two = bytes.fromhex(CASES["record_execve"]["hex"])
        stream = _resize(one, len(one) - 8) + two
        with pytest.raises(BsmParseError):
            parse_record(stream)


class TestUnknownTokensAbortTheRecord(object):
    """BSM tokens are not length-prefixed, so an unknown id means the
    next token's offset is unknown. Skipping is not an option that
    exists."""

    def test_an_unknown_token_id_is_refused(self):
        raw = bytearray(_valid_connect())
        raw[18] = 0x99          # first token after the 18-byte header
        with pytest.raises(BsmParseError, match="unknown token id"):
            parse_record(bytes(raw))

    def test_an_unknown_token_does_not_yield_a_partial_subject(self):
        """The subject token sits before the unknown one here, so a
        lenient parser would already hold a pid when it gave up."""
        raw = bytearray(_valid_connect())
        raw[55] = 0x9A          # corrupt a token id after the subject
        with pytest.raises(BsmParseError):
            parse_record(bytes(raw))

    def test_every_single_byte_corruption_is_refused_or_consistent(self):
        """Flip each byte of a valid record to an unlikely value. Any
        record that still parses must still describe the same process --
        a one-byte change must never silently relabel the actor."""
        raw = _valid_connect()
        relabelled = []
        for index in range(len(raw)):
            mutated = bytearray(raw)
            mutated[index] ^= 0xFF
            try:
                record, _ = parse_record(bytes(mutated))
            except (BsmParseError, BsmTruncated):
                continue
            if record.subject is not None and record.subject.pid != 4242:
                relabelled.append((index, record.subject.pid))
        # Byte flips inside the subject token legitimately change the pid;
        # that is the field being corrupted, and the kernel is trusted for
        # the bytes it wrote. What must not happen is a flip *outside*
        # the subject relabelling the actor.
        subject_span = range(18, 18 + 37)
        outside = [item for item in relabelled
                   if item[0] not in subject_span]
        assert outside == [], (
            f"byte flips outside the subject token changed the "
            f"attributed pid: {outside}")


class TestHostileLengthFields(object):
    """Every length that comes off the wire is a chance to read into the
    next record or to make the parser allocate."""

    def test_extended_address_type_is_restricted_to_apples_two_values(self):
        """``_EX`` tokens carry the address length in-stream. A value of
        0xFFFFFFFF must cost nothing."""
        body = struct.pack(">IIIIIIII", 501, 501, 20, 501, 20, 777, 1, 0)
        token = bytes([0x7A]) + body + struct.pack(">I", 0xFFFFFFFF)
        raw = self._wrap(token)
        with pytest.raises(BsmParseError, match="invalid address type"):
            parse_record(raw)

    def test_socket_ex_address_type_is_restricted(self):
        token = bytes([0x7F]) + struct.pack(">HHH", 2, 2, 0xFFFF)
        raw = self._wrap(token)
        with pytest.raises(BsmParseError, match="invalid socket address"):
            parse_record(raw)

    def test_exec_arg_count_is_checked_against_bytes_remaining(self):
        """A declared four billion arguments must be refused by
        arithmetic, not discovered by looping."""
        token = bytes([0x3C]) + struct.pack(">I", 0xFFFFFFFF)
        raw = self._wrap(token)
        with pytest.raises(BsmParseError, match="exceeds"):
            parse_record(raw)

    def test_counted_text_longer_than_the_record(self):
        token = bytes([0x28]) + struct.pack(">H", 0x7FFF)
        raw = self._wrap(token)
        with pytest.raises(BsmParseError):
            parse_record(raw)

    def test_unterminated_unix_socket_path(self):
        token = bytes([0x82]) + struct.pack(">H", 1) + b"A" * 200
        raw = self._wrap(token)
        with pytest.raises(BsmParseError):
            parse_record(raw)

    @staticmethod
    def _wrap(body: bytes) -> bytes:
        """Frame one token with a header and trailer whose sizes agree, so
        the token itself is the only thing under test.

        The parameter is ``body`` rather than ``token``: a bare ``token:``
        annotation is read as a credential assignment by the
        committed-secrets rule, whose keyword list cannot know that every
        structural element of this wire format is called a token. See
        KF-111.
        """
        trailer = bytes([0x13]) + struct.pack(">H", TRAILER_MAGIC)
        size = 18 + len(body) + 7
        header = (bytes([0x14]) + struct.pack(">I", size) + bytes([11])
                  + struct.pack(">HH", 32, 0) + struct.pack(">II", 0, 0))
        return header + body + trailer + struct.pack(">I", size)


class TestTheParserCannotBeSteered(object):
    """The attack that would actually matter: getting the parser to read
    an attacker-supplied subject."""

    def test_a_subject_token_hidden_in_a_text_field_is_not_read(self):
        """An audited path or argument is attacker-controlled. If the
        parser ever resynchronised by scanning for a plausible token id,
        bytes inside a filename would become the attribution.

        Here a complete, well-formed AUT_SUBJECT32 naming pid 1 (init) is
        embedded in the *payload* of an AUT_TEXT token. The record must
        parse, and the subject must remain the real one.
        """
        evil = bytes([0x24]) + struct.pack(
            ">IIIIIIIII", 0, 0, 0, 0, 0, 1, 0, 0, 0)
        assert len(evil) == 37

        subject = bytes([0x24]) + struct.pack(
            ">IIIIIIIII", 501, 501, 20, 501, 20, 4242, 100001, 0, 0)
        text = bytes([0x28]) + struct.pack(">H", len(evil) + 1) + evil + b"\x00"
        body = subject + text
        trailer = bytes([0x13]) + struct.pack(">H", TRAILER_MAGIC)
        size = 18 + len(body) + 7
        header = (bytes([0x14]) + struct.pack(">I", size) + bytes([11])
                  + struct.pack(">HH", 32, 0) + struct.pack(">II", 0, 0))
        raw = header + body + trailer + struct.pack(">I", size)

        record, end = parse_record(raw)
        assert end == size
        assert record.subject is not None
        assert record.subject.pid == 4242, (
            "the embedded token was read as the subject -- the parser "
            "resynchronises and attribution is attacker-controlled")
        assert record.subject.effective_uid == 501

    def test_a_process_token_never_overwrites_the_subject(self):
        """``AUT_PROCESS32`` describes the *target* of an action. If it
        set the subject, an attribution would name the victim of an
        action rather than its actor."""
        subject = bytes([0x24]) + struct.pack(
            ">IIIIIIIII", 501, 501, 20, 501, 20, 4242, 100001, 0, 0)
        process = bytes([0x26]) + struct.pack(
            ">IIIIIIIII", 0, 0, 0, 0, 0, 1, 0, 0, 0)
        body = subject + process
        trailer = bytes([0x13]) + struct.pack(">H", TRAILER_MAGIC)
        size = 18 + len(body) + 7
        header = (bytes([0x14]) + struct.pack(">I", size) + bytes([11])
                  + struct.pack(">HH", 32, 0) + struct.pack(">II", 0, 0))
        record, _ = parse_record(header + body + trailer
                                 + struct.pack(">I", size))
        assert record.subject is not None
        assert record.subject.pid == 4242

    def test_a_second_subject_token_does_not_replace_the_first(self):
        """Last-write-wins would let anything that can append a token
        choose the actor."""
        first = bytes([0x24]) + struct.pack(
            ">IIIIIIIII", 501, 501, 20, 501, 20, 4242, 100001, 0, 0)
        second = bytes([0x24]) + struct.pack(
            ">IIIIIIIII", 0, 0, 0, 0, 0, 1, 0, 0, 0)
        body = first + second
        trailer = bytes([0x13]) + struct.pack(">H", TRAILER_MAGIC)
        size = 18 + len(body) + 7
        header = (bytes([0x14]) + struct.pack(">I", size) + bytes([11])
                  + struct.pack(">HH", 32, 0) + struct.pack(">II", 0, 0))
        record, _ = parse_record(header + body + trailer
                                 + struct.pack(">I", size))
        assert record.subject is not None
        assert record.subject.pid == 4242

    def test_a_record_must_begin_with_a_header(self):
        raw = _valid_connect()
        with pytest.raises(BsmParseError, match="does not begin with"):
            parse_record(raw[18:])


class TestInputValidationAtTheBoundary(object):
    """A type annotation is not validation (the §54 family), and
    ``isinstance(x, int)`` admits booleans (KF-90, KF-106)."""

    @pytest.mark.parametrize("bad", [None, 42, True, "0014", [20], 3.5])
    def test_non_bytes_input_is_refused_with_a_type_error(self, bad):
        with pytest.raises(TypeError):
            parse_record(bad)

    def test_bytearray_and_memoryview_are_accepted(self):
        raw = _valid_connect()
        for form in (bytearray(raw), memoryview(raw)):
            record, _ = parse_record(form)
            assert record.subject is not None
            assert record.subject.pid == 4242

    def test_negative_offset_is_refused(self):
        with pytest.raises(BsmParseError, match="negative offset"):
            parse_record(_valid_connect(), -1)

    def test_offset_past_the_buffer_is_truncation(self):
        raw = _valid_connect()
        with pytest.raises(BsmTruncated):
            parse_record(raw, len(raw))

    def test_empty_buffer(self):
        with pytest.raises(BsmTruncated):
            parse_record(b"")


class TestFuzz(object):
    """Random and semi-structured input. The parser may refuse anything;
    it may not raise an unexpected exception type, hang, or return a
    record it did not fully understand."""

    SEEDS = range(12)

    @pytest.mark.parametrize("seed", SEEDS)
    def test_random_bytes_never_escape_the_error_contract(self, seed):
        rng = random.Random(seed)
        for _ in range(400):
            length = rng.randrange(0, 160)
            raw = bytes(rng.randrange(256) for _ in range(length))
            try:
                record, end = parse_record(raw)
            except (BsmParseError, BsmTruncated):
                continue
            except Exception as exc:          # noqa: BLE001
                pytest.fail(f"seed {seed}: {type(exc).__name__}: {exc}")
            assert end == record.size
            assert end <= len(raw)

    @pytest.mark.parametrize("seed", SEEDS)
    def test_mutating_a_real_record_never_escapes_the_contract(self, seed):
        """Structured fuzzing: start from a record the kernel's own
        library wrote and corrupt it. This reaches far deeper into the
        token decoders than random bytes, which rarely get past the
        header."""
        rng = random.Random(seed)
        base = _valid_connect()
        for _ in range(500):
            mutated = bytearray(base)
            for _ in range(rng.randrange(1, 5)):
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
            try:
                record, end = parse_record(bytes(mutated))
            except (BsmParseError, BsmTruncated):
                continue
            except Exception as exc:          # noqa: BLE001
                pytest.fail(
                    f"seed {seed}: {type(exc).__name__}: {exc} on "
                    f"{bytes(mutated).hex()}")
            assert end == record.size
            assert record.tokens_seen[-1] == 0x13, (
                "a record was returned without reaching its trailer")

    @pytest.mark.parametrize("seed", SEEDS)
    def test_all_token_fixtures_survive_corruption(self, seed):
        """Every token decoder, not just the ones a connect record
        happens to use."""
        rng = random.Random(seed)
        for case in CASES.values():
            raw = bytes.fromhex(case["hex"])
            for _ in range(60):
                mutated = bytearray(raw)
                mutated[rng.randrange(len(mutated))] = rng.randrange(256)
                try:
                    parse_record(bytes(mutated))
                except (BsmParseError, BsmTruncated):
                    continue
                except Exception as exc:      # noqa: BLE001
                    pytest.fail(
                        f"{case['name']} seed {seed}: "
                        f"{type(exc).__name__}: {exc}")

    def test_a_long_run_of_valid_records_is_bounded_work(self):
        """iter_records must not be quadratic in the stream length."""
        stream = _valid_connect() * 500
        assert len(list(iter_records(stream))) == 500


SUBJECT_4242 = bytes([0x24]) + struct.pack(
    ">IIIIIIIII", 501, 501, 20, 501, 20, 4242, 100001, 0, 0)
TRAILER = bytes([0x13]) + struct.pack(">H", TRAILER_MAGIC)


def _frame(body: bytes, size: int | None = None,
           trailer_count: int | None = None, pad: int = 0) -> bytes:
    """Assemble a record, allowing each declared length to be set
    independently so disagreements can be tested one at a time."""
    declared = 18 + len(body) + 7 + pad if size is None else size
    header = (bytes([0x14]) + struct.pack(">I", declared) + bytes([11])
              + struct.pack(">HH", 32, 0) + struct.pack(">II", 0, 0))
    count = declared if trailer_count is None else trailer_count
    return header + body + TRAILER + struct.pack(">I", count) + b"\x00" * pad


class TestBoundariesMutationTestingFound(object):
    """Each test here exists because a mutation survived without it.

    Recorded individually rather than as a coverage delta: the point is
    which semantics were unguarded, not how many.
    """

    def test_a_zero_length_read_is_legal(self):
        """``_take(0)`` happens for empty counted strings. The guard must
        reject negatives only, so the boundary is `< 0` and not `<= 0`."""
        from annulon.collectors.bsm.records import _Reader

        reader = _Reader(b"abc")
        assert reader.raw(0) == b""
        assert reader.pos == 0

    def test_a_negative_read_length_is_refused(self):
        """Unreachable from the current decoders, which is why mutation
        could delete the guard freely. Tested directly rather than
        removed: a future decoder computing a length by subtraction is
        exactly how this becomes reachable, and a negative slice would
        silently read backwards instead of failing."""
        from annulon.collectors.bsm.records import _Reader

        reader = _Reader(b"abc")
        with pytest.raises(BsmParseError, match="negative read length"):
            reader.raw(-1)
        with pytest.raises(BsmParseError):
            reader.raw(-999)

    def test_the_smallest_valid_record_is_accepted(self):
        """18-byte header plus 7-byte trailer, no tokens. 25 is valid, so
        the minimum check must be `< 25` and not `<= 25`. The fixture is
        libbsm-generated, so the floor is the platform's, not ours."""
        case = CASES["record_minimal_no_tokens"]
        raw = bytes.fromhex(case["hex"])
        assert len(raw) == 25
        record, end = parse_record(raw)
        assert end == 25
        assert record.size == 25
        assert record.attributable is False

    def test_a_record_of_exactly_the_kernel_maximum_is_accepted(self):
        """``MAX_RECORD_SIZE`` is Apple's ``MAXAUDITDATA``, an inclusive
        bound. Rejecting at exactly the maximum would discard the largest
        records the kernel can legitimately emit -- and those are the
        ones carrying long argument vectors, which is where the
        interesting executions are."""
        filler_len = MAX_RECORD_SIZE - 25 - 3
        body = bytes([0x28]) + struct.pack(">H", filler_len) + (
            b"A" * (filler_len - 1) + b"\x00")
        raw = _frame(body)
        assert len(raw) == MAX_RECORD_SIZE
        record, end = parse_record(raw)
        assert end == MAX_RECORD_SIZE
        assert record.size == MAX_RECORD_SIZE

    def test_one_byte_above_the_kernel_maximum_is_refused(self):
        body = bytes([0x28]) + struct.pack(">H", MAX_RECORD_SIZE - 25 - 2) + (
            b"A" * (MAX_RECORD_SIZE - 25 - 3) + b"\x00")
        raw = _frame(body)
        assert len(raw) == MAX_RECORD_SIZE + 1
        with pytest.raises(BsmParseError, match="exceeds kernel maximum"):
            parse_record(raw)

    def test_exec_args_count_equal_to_bytes_remaining_is_legal(self):
        """``count`` empty strings need exactly ``count`` NUL bytes, so
        count == remaining is the tightest *valid* case. A `>=` bound
        here would reject a legitimate record."""
        body = bytes([0x3C]) + struct.pack(">I", 3) + b"\x00\x00\x00"
        record, _ = parse_record(_frame(body))
        assert record.exec_args == ("", "", "")

    def test_exec_args_count_one_above_bytes_remaining_is_refused(self):
        body = bytes([0x3C]) + struct.pack(">I", 4) + b"\x00\x00\x00"
        with pytest.raises(BsmParseError, match="exceeds"):
            parse_record(_frame(body))

    def test_running_out_of_bytes_inside_the_declared_size_is_corruption(self):
        """Not truncation. A device reader treats ``BsmTruncated`` as
        "wait for more bytes", and these bytes are never coming -- the
        record's own header says it ended. Returning the wrong error type
        would stall the sensor on a corrupt record."""
        body = SUBJECT_4242 + SUBJECT_4242
        header = (bytes([0x14]) + struct.pack(">I", 18 + len(body))
                  + bytes([11]) + struct.pack(">HH", 32, 0)
                  + struct.pack(">II", 0, 0))
        raw = header + body
        with pytest.raises(BsmParseError) as caught:
            parse_record(raw)
        assert not isinstance(caught.value, BsmTruncated), (
            "corruption inside a complete record was reported as a short "
            "read; a device reader would wait forever for the rest")
        assert "without a trailer" in str(caught.value)

    def test_bytes_hidden_after_the_trailer_are_refused(self):
        """The attack the third size check exists for.

        The header declares 78 bytes, the trailer agrees it is 78, but
        the trailer sits at byte 62 -- leaving 8 bytes inside the
        record's declared extent that no token accounts for. Both
        declared lengths are self-consistent, so only comparing the
        trailer's *position* against the declared size catches it. A
        reader that accepted this would hand the next read 8 attacker-
        chosen bytes positioned where a fresh record is expected.
        """
        raw = _frame(SUBJECT_4242, pad=8)
        assert len(raw) == 70
        with pytest.raises(BsmParseError, match="trailer at"):
            parse_record(raw)

    def test_the_trailer_position_check_is_not_redundant(self):
        """Proof that the previous test is not already covered by the
        trailer-count check: here both declared sizes agree with each
        other, so that check passes and only the position check fires."""
        raw = _frame(SUBJECT_4242, pad=8)
        declared = struct.unpack(">I", raw[1:5])[0]
        trailer_count = struct.unpack(">I", raw[-12:-8])[0]
        assert declared == trailer_count == 70, (
            "the two length declarations must agree for this test to "
            "isolate the position check")


class TestEquivalentMutantsNamedWithReasons(object):
    """Survivors that are not defects, recorded individually.

    AGENTS.md forbids averaging survivors into a percentage, and an
    unexplained survivor is indistinguishable from an unnoticed one. Each
    of these is a mutation the suite does not kill *and should not*,
    because the mutated code has the same observable behaviour.
    """

    def test_offset_at_end_of_buffer_is_truncation_either_way(self):
        """``if offset >= len(buf)`` relaxed to ``>`` is equivalent.

        At ``offset == len(buf)`` the explicit guard raises
        ``BsmTruncated``; without it, the first ``u8()`` finds zero bytes
        remaining and raises ``BsmTruncated`` from the reader. Same type,
        same meaning. The guard is retained only for the clearer
        diagnostic, and deleting it is a readability change rather than a
        semantic one.
        """
        raw = _valid_connect()
        for variant in (len(raw), len(raw) + 1, len(raw) + 1000):
            with pytest.raises(BsmTruncated):
                parse_record(raw, variant)

    def test_iter_records_loop_bound_is_equivalent(self):
        """``while offset < len(buf)`` relaxed to ``<=`` is equivalent:
        the extra iteration calls ``parse_record`` at the end of the
        buffer, which raises ``BsmTruncated``, which the loop already
        treats as "stop"."""
        raw = _valid_connect()
        assert len(list(iter_records(raw))) == 1
        assert len(list(iter_records(raw * 3))) == 3
        assert list(iter_records(b"")) == []

    def test_termination_does_not_depend_on_a_progress_guard(self):
        """KF-108. The loop's forward progress is structural: the token
        id is read before dispatch, so ``remaining`` strictly decreases
        every iteration. The guard that used to assert this could never
        fire. Termination is demonstrated here instead of asserted in
        unreachable code."""
        body = b"".join(bytes([0x2F]) + struct.pack(">I", n)
                        for n in range(200))
        record, end = parse_record(_frame(body))
        assert end == len(_frame(body))
        assert len(record.tokens_seen) == 201


class TestExecArgsCannotSpendTheTrailerReserve(object):
    """KF-109. A NUL-scanning decoder must not be able to consume the
    trailer.

    ``AUT_EXEC_ARGS`` carries an attacker-influenced count followed by
    that many NUL-terminated strings. Bounding the count against the
    bytes remaining *in the record* let it run into the 7-byte trailer,
    because `remaining` extends to the record's end. The record was still
    refused, so this was never a misattribution -- but the refusal came
    later, from an unrelated unknown-token error pointing at the wrong
    offset, and the bound did not mean what its comment said.
    """

    def test_a_count_that_would_reach_the_trailer_is_refused_at_the_count(self):
        body = bytes([0x3C]) + struct.pack(">I", 4) + b"\x00\x00\x00"
        with pytest.raises(BsmParseError) as caught:
            parse_record(_frame(body))
        assert "before the trailer" in str(caught.value), (
            f"refused for the wrong reason: {caught.value}")

    def test_the_tightest_legal_count_is_still_accepted(self):
        """The fix must not cost a legitimate record. Three empty args in
        exactly three bytes, with the trailer reserve untouched."""
        body = bytes([0x3C]) + struct.pack(">I", 3) + b"\x00\x00\x00"
        record, _ = parse_record(_frame(body))
        assert record.exec_args == ("", "", "")

    def test_a_real_argument_vector_still_parses(self):
        case = CASES["record_execve"]
        record, _ = parse_record(bytes.fromhex(case["hex"]))
        assert record.exec_args == ("curl", "http://example.test")

    def test_the_trailer_is_never_consumed_as_string_content(self):
        """Directly: whatever the count, a successfully parsed record
        must end at a trailer token."""
        for count in range(0, 12):
            body = bytes([0x3C]) + struct.pack(">I", count) + b"\x00" * 8
            try:
                record, end = parse_record(_frame(body))
            except BsmParseError:
                continue
            assert record.tokens_seen[-1] == 0x13, (
                f"count={count} produced a record whose last token was "
                f"{record.tokens_seen[-1]:#04x}, not a trailer")
