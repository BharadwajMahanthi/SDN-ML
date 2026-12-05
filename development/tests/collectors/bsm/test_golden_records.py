"""The BSM parser against fixtures Apple's libbsm produced.

These are the tests that can catch a misread token layout. Our own
hand-built fixture would encode the same misunderstanding as the parser
and pass; bytes from the platform's serialiser cannot.

A fixture that fails here is a real defect in the parser, not a fixture
to adjust. The hex is Apple's output and is not hand-editable
(``generate_fixtures.py`` regenerates it on macOS).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from annulon.collectors.bsm.records import (
    AuditRecord, BsmParseError, Subject, _consume_token, _Reader,
    parse_record,
)

GOLDEN = (Path(__file__).resolve().parents[2]
          / "fixtures" / "bsm" / "golden.json")


def _load() -> dict:
    return json.loads(GOLDEN.read_text())


MANIFEST = _load()
TOKEN_CASES = [c for c in MANIFEST["cases"] if c["kind"] == "token"]
RECORD_CASES = [c for c in MANIFEST["cases"] if c["kind"] == "record"]


def _ids(cases):
    return [c["name"] for c in cases]


class TestFixtureProvenance(object):
    """The fixtures must come from the platform, or they prove nothing."""

    def test_fixtures_exist(self):
        assert GOLDEN.exists(), (
            "golden fixtures missing; run generate_fixtures.py on macOS")

    def test_every_case_declares_provenance(self):
        for case in MANIFEST["cases"]:
            assert case["provenance"] in ("libbsm", "hand-built"), case["name"]

    def test_the_bulk_are_platform_generated(self):
        """A suite that quietly drifted to hand-built fixtures would lose
        its only independent check on the format."""
        libbsm = [c for c in MANIFEST["cases"]
                  if c["provenance"] == "libbsm"]
        assert len(libbsm) == len(MANIFEST["cases"]), (
            "every committed fixture should be libbsm-generated; "
            "hand-built ones belong in the dedicated lower-assurance test")
        assert len(libbsm) >= 25


class TestTokensDecodeAsAppleEncodedThem(object):
    """Each token in isolation, through the same dispatch the record
    parser uses."""

    @pytest.mark.parametrize("case", TOKEN_CASES, ids=_ids(TOKEN_CASES))
    def test_token_round_trips(self, case):
        raw = bytes.fromhex(case["hex"])
        expect = case["expect"]
        reader = _Reader(raw)
        token_id = reader.u8()
        assert token_id == expect["token"], (
            f"{case['name']}: libbsm emitted token {token_id:#04x}, "
            f"fixture expects {expect['token']:#04x}")

        record = AuditRecord(event=0, version=11, modifier=0, seconds=0,
                             nanoseconds=0, size=0)
        done = _consume_token(reader, token_id, record)
        assert done is False, "only the trailer terminates a record"
        assert reader.remaining == 0, (
            f"{case['name']}: parser consumed {reader.pos} of {len(raw)} "
            "bytes -- a token layout is wrong")
        self._check(case, record, expect)

    @staticmethod
    def _check(case, record: AuditRecord, expect: dict) -> None:
        name = case["name"]
        subject = record.subject
        endpoint = record.socket_endpoint

        if expect.get("sets_subject") is False:
            assert subject is None, (
                f"{name}: a PROCESS token became the attribution; it "
                "describes the target of an action, not the actor")

        for field in ("pid", "audit_uid", "effective_uid", "effective_gid",
                      "real_uid", "real_gid", "session_id",
                      "terminal_address"):
            if field in expect:
                assert subject is not None, f"{name}: no subject decoded"
                assert getattr(subject, field) == expect[field], (
                    f"{name}.{field}")

        if expect.get("unset_audit_uid"):
            assert subject is not None and subject.unset_audit_uid

        for field in ("address", "port", "path", "local_address",
                      "local_port", "socket_type"):
            if field == "path" and "record_path" in expect:
                continue
            if field in expect:
                assert endpoint is not None, f"{name}: no endpoint decoded"
                assert getattr(endpoint, field) == expect[field], (
                    f"{name}.{field}")

        if expect.get("is_unix_domain"):
            assert endpoint is not None and endpoint.is_unix_domain

        if "return_status" in expect:
            assert record.return_status == expect["return_status"], name
        if "succeeded" in expect:
            assert record.succeeded is expect["succeeded"], name
        if "exit_status" in expect:
            assert record.exit_status == expect["exit_status"], name
        if "record_path" in expect:
            assert record.path == expect["record_path"], name

        disputed = expect.get("port_disputed")
        if disputed is not None:
            assert endpoint is not None, name
            assert endpoint.port == disputed["big_endian"], (
                f"{name}: the parser reads every port big-endian, which is "
                "what the format specifies; this fixture exists to record "
                "that libbsm's writer disagrees for this one token")
            assert endpoint.port != disputed["intended"], (
                "if these now agree, libbsm was fixed or the fixture was "
                "regenerated differently -- re-read KF-107 before "
                "changing the parser")
        if "texts" in expect:
            assert list(record.texts) == expect["texts"], name
        if "exec_args" in expect:
            assert list(record.exec_args) == expect["exec_args"], name
        if "arguments" in expect:
            assert [list(a) for a in record.arguments] == \
                expect["arguments"], name
        if "signing_id" in expect:
            assert record.signing_id == expect["signing_id"], name
        if "team_id" in expect:
            assert record.team_id == expect["team_id"], name


class TestWholeRecordsDecodeAsAppleFramedThem(object):

    @pytest.mark.parametrize("case", RECORD_CASES, ids=_ids(RECORD_CASES))
    def test_record_round_trips(self, case):
        raw = bytes.fromhex(case["hex"])
        expect = case["expect"]
        record, end = parse_record(raw)

        assert end == len(raw), (
            f"{case['name']}: consumed {end} of {len(raw)} bytes")
        assert record.size == len(raw), (
            "header size, trailer size and token extent must all agree")
        assert record.event == expect["event"]
        if "event_name" in expect:
            assert record.event_name == expect["event_name"]

        if expect.get("attributable") is False:
            assert record.subject is None
            assert record.attributable is False
        elif "attributable" in expect:
            assert record.attributable is True

        if "pid" in expect:
            assert record.subject is not None
            assert record.subject.pid == expect["pid"]
        for field in ("audit_uid", "effective_uid"):
            if field in expect:
                assert getattr(record.subject, field) == expect[field]
        for field in ("address", "port"):
            if field in expect:
                assert record.socket_endpoint is not None
                assert getattr(record.socket_endpoint, field) == expect[field]
        if "path" in expect:
            assert record.path == expect["path"]
        if "exec_args" in expect:
            assert list(record.exec_args) == expect["exec_args"]
        if "succeeded" in expect:
            assert record.succeeded is expect["succeeded"]

    def test_the_connect_record_carries_the_whole_attribution_tuple(self):
        """The one claim this tier exists to support.

        pid, the uid in force, and the destination -- from the kernel, in
        one record, with no /proc read. That is what the Linux tier loses
        to the enrichment race.
        """
        case = next(c for c in RECORD_CASES
                    if c["name"] == "record_connect_ipv4")
        record, _ = parse_record(bytes.fromhex(case["hex"]))
        assert record.event_name == "CONNECT"
        assert record.subject is not None
        assert record.subject.pid == 4242
        assert record.subject.effective_uid == 501
        assert record.socket_endpoint is not None
        assert record.socket_endpoint.address == "192.0.2.77"
        assert record.socket_endpoint.port == 8080

    def test_setuid_preserves_the_escalation(self):
        case = next(c for c in RECORD_CASES
                    if c["name"] == "record_setuid")
        record, _ = parse_record(bytes.fromhex(case["hex"]))
        assert record.subject is not None
        assert record.subject.audit_uid == 501, (
            "the audit identity survives setuid and is who is responsible")
        assert record.subject.effective_uid == 0, (
            "the effective uid is the privilege in force")
        assert record.subject.audit_uid != record.subject.effective_uid, (
            "collapsing these two fields would erase the escalation this "
            "record is evidence of")

    def test_a_refused_connect_is_still_an_observation(self):
        case = next(c for c in RECORD_CASES
                    if c["name"] == "record_connect_ipv6_refused")
        record, _ = parse_record(bytes.fromhex(case["hex"]))
        assert record.succeeded is False
        assert record.attributable is True, (
            "a failed attempt is evidence; dropping it would be the §53 "
            "family -- filtering a finding class to control noise")


class TestTheDisputedPortByteOrder(object):
    """KF-107: libbsm and the format specification disagree, and only the
    kernel can arbitrate.

    ``au_to_sock_inet32`` and ``au_to_socket_ex`` emit ports that read
    correctly big-endian. ``au_to_sock_inet128`` does not -- it copies
    ``sin6_port`` with no conversion. BSM is a network-byte-order format,
    so big-endian is the specified reading and that is what the parser
    does.

    This matters because libbsm is a *userland* writer and the kernel
    writes records from its own implementation. Matching libbsm here
    would mean shipping a parser tuned to a library we do not read from,
    and calling IPv6 destination ports verified on that basis. The
    address is unambiguous either way; the port is not, and it stays
    marked unresolved until a real kernel IPv6 connect record is
    captured.
    """

    def test_ipv4_and_ipv6_ports_are_read_the_same_way(self):
        """The parser must not special-case one token to paper over the
        disagreement. A conditional byte-swap keyed on token type would
        make the suite green and the semantics unknowable."""
        import inspect

        from annulon.collectors.bsm import records as mod

        source = inspect.getsource(mod._consume_token)
        assert "byteswap" not in source.lower()
        assert "[::-1]" not in source, (
            "a reversed slice in the port path would be an undocumented "
            "byte-order special case")

    def test_the_dispute_is_recorded_not_resolved(self):
        case = next(c for c in TOKEN_CASES if c["name"] == "sockinet128")
        disputed = case["expect"]["port_disputed"]
        assert disputed["big_endian"] != disputed["intended"], (
            "the fixture should still demonstrate the disagreement")
        assert "port" not in case["expect"], (
            "asserting a port here would encode a guess as a measurement")

    def test_the_ipv6_address_is_unambiguous(self):
        """Whatever the port, the address decodes identically -- so an
        IPv6 destination is still attributable, and the limitation is
        narrow rather than tier-wide."""
        case = next(c for c in TOKEN_CASES if c["name"] == "sockinet128")
        raw = bytes.fromhex(case["hex"])
        reader = _Reader(raw)
        token_id = reader.u8()
        record = AuditRecord(event=0, version=11, modifier=0, seconds=0,
                             nanoseconds=0, size=0)
        _consume_token(reader, token_id, record)
        assert record.socket_endpoint is not None
        assert record.socket_endpoint.address == "2001:db8::dead:beef"
        assert reader.remaining == 0
