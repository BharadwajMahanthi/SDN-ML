"""What the BSM sensor hands to the rest of the system.

Normalisation is where a sensor can quietly lose or invent meaning, and
everything downstream -- the process table, the egress detector, the
evidence record -- consumes this output rather than the records. These
tests were written because mutation testing showed 26 surviving mutants
in this file: every attribute-population branch could be deleted without
a test noticing, which means the attributes were not actually part of
any claim.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import socket
import struct
from datetime import timezone
from pathlib import Path

import pytest

from annulon.collectors.bsm.records import (
    BSM_SOCK_DGRAM, BSM_SOCK_STREAM, SocketEndpoint, Subject, parse_record,
)
from annulon.collectors.bsm.sensor import (
    DESTINATION_SEMANTIC, BsmAuditSensor,
)
from annulon.events import QualityFlag
from annulon.network.contract import (
    AddressFamily, AttributionConfidence, ConnectionOutcome, Direction,
    NetworkOperation, SocketSemantic, Transport,
)

GOLDEN = (Path(__file__).resolve().parents[2]
          / "fixtures" / "bsm" / "golden.json")
CASES = {c["name"]: c for c in json.loads(GOLDEN.read_text())["cases"]}


def _record(name: str):
    record, _ = parse_record(bytes.fromhex(CASES[name]["hex"]))
    return record


@pytest.fixture
def sensor():
    s = BsmAuditSensor(host_id="norm-host")
    yield s
    s.stop()


class TestConnectOutcomeMapping(object):
    """A connect's result is security-relevant in both directions: a
    refusal is what scanning looks like, and a success is what
    exfiltration looks like."""

    @pytest.mark.parametrize("status,expected", [
        (0, ConnectionOutcome.ESTABLISHED),
        (35, ConnectionOutcome.PENDING),            # EAGAIN
        (36, ConnectionOutcome.PENDING),            # EINPROGRESS
        (60, ConnectionOutcome.TIMED_OUT),          # ETIMEDOUT
        (61, ConnectionOutcome.REFUSED),            # ECONNREFUSED
        (65, ConnectionOutcome.UNREACHABLE),        # EHOSTUNREACH
        (51, ConnectionOutcome.UNREACHABLE),        # ENETUNREACH
        (1, ConnectionOutcome.PERMISSION_DENIED),   # EPERM
        (13, ConnectionOutcome.PERMISSION_DENIED),  # EACCES
    ])
    def test_each_errno_maps_to_its_outcome(self, sensor, status, expected):
        record = _record("record_connect_ipv4")
        record.return_status = status
        observation = sensor._observation(record)
        assert observation is not None
        assert observation.outcome is expected

    def test_an_unmapped_errno_is_other_error_not_established(self, sensor):
        """The dangerous default. An unknown failure must not read as a
        successful connection."""
        record = _record("record_connect_ipv4")
        record.return_status = 9999
        observation = sensor._observation(record)
        assert observation is not None
        assert observation.outcome is ConnectionOutcome.OTHER_ERROR
        assert observation.outcome is not ConnectionOutcome.ESTABLISHED

    def test_a_missing_return_status_is_not_established(self, sensor):
        record = _record("record_connect_ipv4")
        record.return_status = None
        observation = sensor._observation(record)
        assert observation is not None
        assert observation.outcome is not ConnectionOutcome.ESTABLISHED

    def test_errno_is_carried_for_a_failure_and_absent_for_success(
            self, sensor):
        record = _record("record_connect_ipv4")
        record.return_status = 61
        assert sensor._observation(record).errno == 61

        record.return_status = 0
        assert sensor._observation(record).errno is None


class TestTransportIsNeverInvented(object):
    """An egress rule written for TCP and silently applied to a UDP flow
    is a wrong decision, not a cautious one."""

    def test_a_stream_socket_is_tcp(self, sensor):
        assert sensor._transport(BSM_SOCK_STREAM) is Transport.TCP

    def test_a_datagram_socket_is_udp(self, sensor):
        assert sensor._transport(BSM_SOCK_DGRAM) is Transport.UDP

    def test_an_absent_socket_type_is_not_tcp(self, sensor):
        assert sensor._transport(None) is Transport.OTHER

    def test_an_unrecognised_socket_type_is_not_tcp(self, sensor):
        for value in (0, 3, 99, -1):
            assert sensor._transport(value) is Transport.OTHER

    def test_the_common_connect_record_reports_unknown_transport(
            self, sensor):
        """Most AUE_CONNECT records carry AUT_SOCKINET32, which has no
        type field. If this ever becomes TCP, the tier has started
        labelling the majority of flows on no evidence."""
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.transport is Transport.OTHER

    def test_a_socket_ex_record_does_report_transport(self, sensor):
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=2, port=443, address="192.0.2.1", address_version=4,
            socket_type=BSM_SOCK_STREAM)
        assert sensor._observation(record).transport is Transport.TCP


class TestAddressFamilyComesFromTheAddress(object):
    """KF-107's reasoning: the record's numeric family field is written
    differently by libbsm and the kernel, but an address length cannot
    disagree with itself."""

    def test_an_ipv4_address_yields_ipv4(self, sensor):
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.remote.family is AddressFamily.IPV4

    def test_an_ipv6_address_yields_ipv6(self, sensor):
        observation = sensor._observation(
            _record("record_connect_ipv6_refused"))
        assert observation.remote.family is AddressFamily.IPV6

    def test_an_unclassifiable_address_is_not_labelled(self, sensor):
        """Counted as unmapped rather than guessed. Labelling an address
        we cannot classify would put a wrong family into evidence."""
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=2, port=80, address="garbage", address_version=0)
        assert sensor._observation(record) is None

    def test_the_numeric_family_field_is_not_used_for_the_decision(
            self, sensor):
        """A record whose numeric family is nonsense but whose address is
        a well-formed v4 address must still classify as v4."""
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=9999, port=80, address="192.0.2.1", address_version=4)
        observation = sensor._observation(record)
        assert observation is not None
        assert observation.remote.family is AddressFamily.IPV4


class TestWhatIsDeliberatelyNotAnObservation(object):

    def test_a_unix_domain_connect_is_not_egress(self, sensor):
        """Real, but not a network destination. Feeding it to an egress
        policy would produce findings about a socket path."""
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=1, path="/var/run/some.sock")
        assert sensor._observation(record) is None

    def test_a_connect_with_no_destination_is_not_invented(self, sensor):
        record = _record("record_connect_ipv4")
        record.socket_endpoint = None
        assert sensor._observation(record) is None

    def test_a_connect_with_no_subject_yields_nothing(self, sensor):
        record = _record("record_connect_ipv4")
        record.subject = None
        assert sensor._observation(record) is None

    def test_an_unknown_audit_event_is_not_mapped(self, sensor):
        record = _record("record_execve")
        record.event = 31337
        assert sensor._event(record) is None

    def test_a_known_but_unmapped_audit_event_is_not_mapped(self, sensor):
        """AUE_SOCKET is a known event with no process or flow meaning
        for this tier. It must not become a process event."""
        record = _record("record_execve")
        record.event = 183          # AUE_SOCKET
        assert sensor._event(record) is None

    def test_a_process_event_with_no_subject_yields_nothing(self, sensor):
        record = _record("record_execve")
        record.subject = None
        assert sensor._event(record) is None


class TestObservationShape(object):

    def test_the_fixed_claims_are_what_the_mechanism_supports(self, sensor):
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.direction is Direction.OUTBOUND
        assert observation.operation is NetworkOperation.CONNECT_RESULT
        assert observation.socket_semantic is (
            SocketSemantic.CONNECT_INITIATOR)
        assert observation.destination_semantic == DESTINATION_SEMANTIC
        assert observation.sensor_id == "bsm_audit"

    def test_attribution_is_correlated_not_overstated(self, sensor):
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.process.confidence is (
            AttributionConfidence.CORRELATED)

    def test_the_process_entity_is_host_qualified(self, sensor):
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.process.entity is not None
        assert "norm-host" in observation.process.entity.namespace
        assert observation.process.entity.identifier == "4242"

    def test_a_local_endpoint_is_reported_when_the_record_has_one(
            self, sensor):
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=2, port=9000, address="198.51.100.3", address_version=4,
            local_port=51000, local_address="10.0.0.5",
            socket_type=BSM_SOCK_STREAM)
        observation = sensor._observation(record)
        assert observation.local is not None
        assert observation.local.address == "10.0.0.5"
        assert observation.local.port == 51000

    def test_no_local_endpoint_is_invented_when_absent(self, sensor):
        observation = sensor._observation(_record("record_connect_ipv4"))
        assert observation.local is None

    def test_the_timestamp_is_the_kernels(self, sensor):
        record = _record("record_connect_ipv4")
        observation = sensor._observation(record)
        assert observation.observed_at.tzinfo is timezone.utc
        assert int(observation.observed_at.timestamp()) == record.seconds

    def test_an_unusable_timestamp_falls_back_rather_than_raising(
            self, sensor):
        record = _record("record_connect_ipv4")
        record.seconds = 1 << 70
        observation = sensor._observation(record)
        assert observation is not None


class TestProcessEventAttributes(object):
    """Each of these branches could be deleted without a test failing
    before this class existed, which means the attribute was not part of
    any claim the system made."""

    def test_both_identities_are_carried(self, sensor):
        event = sensor._event(_record("record_setuid"))
        assert event.attributes["audit_uid"] == 501
        assert event.attributes["uid"] == 0
        assert event.attributes["real_uid"] == 0

    def test_the_executable_is_carried_when_present(self, sensor):
        event = sensor._event(_record("record_execve"))
        assert event.attributes["executable"] == "/usr/bin/curl"

    def test_no_executable_key_when_the_record_has_no_path(self, sensor):
        event = sensor._event(_record("record_exit"))
        assert "executable" not in event.attributes

    def test_argv_is_carried_when_present(self, sensor):
        event = sensor._event(_record("record_execve"))
        assert event.attributes["argv"] == ["curl", "http://example.test"]

    def test_no_argv_key_when_the_record_has_none(self, sensor):
        event = sensor._event(_record("record_exit"))
        assert "argv" not in event.attributes

    def test_a_signing_id_is_recorded_as_a_claim(self, sensor):
        """Named ``signing_id_claimed`` deliberately. The record asserts
        it; this parser verified nothing."""
        record = _record("record_execve")
        record.signing_id = "com.apple.curl"
        event = sensor._event(record)
        assert event.attributes["signing_id_claimed"] == "com.apple.curl"
        assert "signing_id" not in event.attributes

    def test_no_signing_key_when_the_record_has_none(self, sensor):
        event = sensor._event(_record("record_execve"))
        assert "signing_id_claimed" not in event.attributes

    def test_the_exit_status_is_carried(self, sensor):
        event = sensor._event(_record("record_exit"))
        assert event.attributes["exit_status"] == 0

    def test_no_exit_status_key_for_a_non_exit_event(self, sensor):
        event = sensor._event(_record("record_execve"))
        assert "exit_status" not in event.attributes

    def test_a_failed_syscall_is_flagged_with_its_errno(self, sensor):
        """A failed exec is an attempt and is evidence. It must be
        distinguishable from a successful one."""
        record = _record("record_execve")
        record.return_status = 13
        event = sensor._event(record)
        assert event.attributes["syscall_failed"] is True
        assert event.attributes["errno"] == 13

    def test_a_successful_syscall_is_not_flagged_as_failed(self, sensor):
        event = sensor._event(_record("record_execve"))
        assert "syscall_failed" not in event.attributes

    def test_an_unset_audit_uid_is_flagged_rather_than_read_as_root(
            self, sensor):
        """BSM's unset audit id is -1 as unsigned. Normalising it to 0
        would silently claim root."""
        event = sensor._event(_record("record_execve"))
        assert event.attributes["audit_uid_unset"] is False

        record = _record("record_execve")
        record.subject = Subject(
            audit_uid=0xFFFFFFFF, effective_uid=501, effective_gid=20,
            real_uid=501, real_gid=20, pid=99, session_id=1)
        flagged = sensor._event(record)
        assert flagged.attributes["audit_uid_unset"] is True
        assert flagged.attributes["audit_uid"] != 0

    def test_the_audit_event_name_is_recorded(self, sensor):
        event = sensor._event(_record("record_posix_spawn"))
        assert event.attributes["audit_event"] == "POSIX_SPAWN"

    def test_posix_spawn_is_a_process_start(self, sensor):
        event = sensor._event(_record("record_posix_spawn"))
        assert event.event_type == "host.process.fork"


class TestQualityFlagsTravelWithEveryEvent(object):
    """A consumer reading only events must still see that the stream is
    not attested."""

    def test_an_unmeasurable_stream_is_not_healthy(self, sensor):
        sensor._kernel_unmeasurable = True
        event = sensor._event(_record("record_execve"))
        assert event.quality.healthy is False
        assert QualityFlag.PARTIAL_FIELDS in event.quality.flags

    def test_a_measurable_stream_with_no_loss_is_healthy(self, sensor):
        sensor._kernel_unmeasurable = False
        event = sensor._event(_record("record_execve"))
        assert event.quality.healthy is True
        assert event.quality.flags == (QualityFlag.OK,)

    def test_measured_drops_are_flagged(self, sensor):
        sensor._kernel_unmeasurable = False
        sensor._stats.dropped = 4
        event = sensor._event(_record("record_execve"))
        assert QualityFlag.EVENTS_DROPPED in event.quality.flags
        assert event.quality.dropped_events == 4
        assert event.quality.healthy is False

    def test_both_conditions_are_reported_together(self, sensor):
        sensor._kernel_unmeasurable = True
        sensor._stats.dropped = 2
        flags = sensor._event(_record("record_execve")).quality.flags
        assert QualityFlag.EVENTS_DROPPED in flags
        assert QualityFlag.PARTIAL_FIELDS in flags
        assert QualityFlag.OK not in flags


class TestLifecycle(object):

    def test_draining_before_start_yields_nothing(self, sensor):
        batch = sensor.drain_all()
        assert batch.records == 0
        assert batch.events == []
        assert batch.observations == []

    def test_events_before_start_yields_nothing(self, sensor):
        assert list(sensor.events(timeout=0.0)) == []

    def test_stop_is_idempotent(self, sensor):
        sensor.stop()
        sensor.stop()
        assert sensor.health().running is False

    def test_kernel_stats_and_configuration_are_reportable(self, sensor):
        assert isinstance(sensor.kernel_stats(), dict)
        assert isinstance(sensor.configuration(), dict)

    def test_the_batch_repr_names_its_contents(self, sensor):
        from annulon.collectors.bsm.sensor import BsmBatch

        text = repr(BsmBatch())
        for key in ("records", "events", "observations", "unmapped"):
            assert key in text


class TestPreflightAnswersForTheHostActuallyRunning(object):
    """KF-99: ``requires_root`` is a declared upper bound and
    ``preflight`` is what answers for this host. Each branch is reached
    with a real path rather than asserted from one machine's state."""

    def test_an_absent_device_is_reported_as_absent(self):
        sensor = BsmAuditSensor(device="/dev/annulon-no-such-auditpipe")
        ok, detail = sensor.preflight()
        assert ok is False
        assert "absent" in detail
        assert "audit subsystem is not present" in detail

    def test_an_unreadable_device_is_distinguished_from_an_absent_one(self):
        """Two different operator actions: install/enable auditing, versus
        arrange for the broker to pass a descriptor. Collapsing them into
        one message sends the operator to the wrong fix."""
        sensor = BsmAuditSensor()
        ok, detail = sensor.preflight()
        assert ok is False
        assert "absent" not in detail
        assert "not readable" in detail
        assert "broker" in detail

    def test_a_readable_path_passes_preflight(self, tmp_path):
        readable = tmp_path / "fake-auditpipe"
        readable.write_bytes(b"")
        sensor = BsmAuditSensor(device=str(readable))
        ok, detail = sensor.preflight()
        assert ok is True
        assert str(readable) in detail

    def test_a_supplied_descriptor_bypasses_the_device_checks(self):
        read_fd, write_fd = os.pipe()
        try:
            sensor = BsmAuditSensor(fd=read_fd,
                                    device="/dev/annulon-no-such-thing")
            ok, detail = sensor.preflight()
            assert ok is True
            assert str(read_fd) in detail
        finally:
            os.close(read_fd)
            os.close(write_fd)


class TestStartEstablishesWhatIsKnownAtStart(object):

    def test_an_unmeasurable_pipe_is_recorded_at_start_not_only_at_health(
            self):
        """The flag must be set by ``start``, because a consumer that
        reads events without ever calling ``health()`` would otherwise
        see an unattested stream reporting healthy quality."""
        read_fd, write_fd = os.pipe()
        try:
            sensor = BsmAuditSensor(fd=read_fd, configure_pipe=False)
            sensor.start()
            os.write(write_fd, bytes.fromhex(
                CASES["record_execve"]["hex"]))
            batch = sensor.drain_all()
            assert len(batch.events) == 1
            assert batch.events[0].quality.healthy is False, (
                "the stream's inability to measure loss was not recorded "
                "until health() was called")
            assert QualityFlag.PARTIAL_FIELDS in (
                batch.events[0].quality.flags)
            sensor.stop()
        finally:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_the_detail_names_the_source_it_is_reading(self):
        """An operator reading the health detail needs to know whether
        this sensor opened the device or was handed a descriptor; they
        are different trust and different failure modes."""
        read_fd, write_fd = os.pipe()
        try:
            sensor = BsmAuditSensor(fd=read_fd, configure_pipe=False)
            sensor.start()
            detail = sensor.health().detail
            assert "descriptor" in detail
            assert "/dev/auditpipe" not in detail
            assert "absence proves nothing" in detail
            sensor.stop()
        finally:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_a_failed_preflight_prevents_start(self):
        from annulon.collectors.base import SensorUnavailable

        sensor = BsmAuditSensor(device="/dev/annulon-no-such-auditpipe")
        with pytest.raises(SensorUnavailable):
            sensor.start()
        assert sensor.health().running is False

    def test_a_device_that_vanishes_after_preflight_refuses_at_start(
            self, tmp_path):
        """The gap between checking and opening is real.

        ``preflight`` answers about the host at the moment it is asked,
        and ``start`` happens afterwards. If the device disappears in
        between -- unloaded, revoked, or never really there -- the sensor
        must refuse through its declared failure type rather than let an
        ``OSError`` escape into the agent's turn loop, where it would
        stop the loop rather than degrade one sensor.
        """
        from annulon.collectors.base import SensorUnavailable

        device = tmp_path / "vanishing-auditpipe"
        device.write_bytes(b"")
        sensor = BsmAuditSensor(device=str(device))
        assert sensor.preflight()[0] is True

        device.unlink()
        with pytest.raises(SensorUnavailable) as caught:
            sensor.start()
        # `start` re-runs preflight, so the device is found absent again
        # and refused there rather than at the open. That is the right
        # behaviour -- it narrows the window to the few instructions
        # between that check and the open -- and it is asserted as what
        # happens rather than as what was first assumed.
        assert "absent" in str(caught.value)
        assert sensor.health().running is False
        assert sensor.health().attests_completeness is False

    def test_an_open_that_fails_inside_the_window_refuses_at_start(
            self, tmp_path, monkeypatch):
        """The residual race, reached by injection.

        Because `start` re-checks, the only way to a failing `os.open` is
        for the device to become unopenable between that check and the
        open. The window is small and cannot be hit reliably by timing,
        so the failure is injected -- an untested error path here would
        let an `OSError` escape into the agent's turn loop and stop the
        loop rather than degrade one sensor.
        """
        import annulon.collectors.bsm.auditpipe as pipe_module
        from annulon.collectors.base import SensorUnavailable

        device = tmp_path / "revoked-auditpipe"
        device.write_bytes(b"")

        def refuse(*args, **kwargs):
            raise OSError(13, "Permission denied")

        monkeypatch.setattr(pipe_module.os, "open", refuse)
        sensor = BsmAuditSensor(device=str(device))
        with pytest.raises(SensorUnavailable, match="cannot open"):
            sensor.start()
        assert sensor.health().running is False


class TestStopReleasesWhatItOwns(object):

    def test_stopping_closes_a_descriptor_the_pipe_owns(self):
        """The injected pipe owns its descriptor, so a missing close is
        a descriptor leak -- and in a long-running agent a leak on every
        sensor restart."""
        from annulon.collectors.bsm.auditpipe import AuditPipe

        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        sensor = BsmAuditSensor()
        sensor._pipe = AuditPipe(read_fd, owns_fd=True)
        sensor.stop()

        # `os.fstat`, not `os.read`. The descriptor is non-blocking, so a
        # read raises BlockingIOError -- itself an OSError -- whether or
        # not the descriptor was ever closed, and `pytest.raises(OSError)`
        # was satisfied either way. The assertion has to name EBADF to
        # distinguish "closed" from "open but empty".
        with pytest.raises(OSError) as caught:
            os.fstat(read_fd)
        assert caught.value.errno == errno.EBADF, (
            f"descriptor still open after stop(): errno "
            f"{caught.value.errno}")
        os.close(write_fd)

    def test_stopping_clears_the_pending_batch(self):
        read_fd, write_fd = os.pipe()
        try:
            sensor = BsmAuditSensor(fd=read_fd, configure_pipe=False)
            sensor.start()
            os.write(write_fd, bytes.fromhex(
                CASES["record_connect_ipv4"]["hex"]))
            list(sensor.events(timeout=0.0))
            sensor.stop()
            assert sensor.observations() == [], (
                "observations survived a stop and would be emitted by the "
                "next sensor instance")
        finally:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass


class TestUnixDomainIsRefusedByItsOwnCheck(object):
    """Two independent checks reject a unix-domain endpoint: the explicit
    ``is_unix_domain`` guard, and the address-family derivation, which
    cannot classify a path.

    The redundancy is deliberate, but it means deleting the explicit
    guard leaves the suite green unless the second check is bypassed. So
    the guard is exercised against an endpoint carrying both a path and a
    plausible address version -- a state only the explicit guard
    catches.
    """

    def test_a_path_bearing_endpoint_is_refused_even_with_an_ip_version(
            self, sensor):
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=1, path="/var/run/some.sock", address="192.0.2.1",
            port=80, address_version=4)
        assert sensor._observation(record) is None, (
            "a unix-domain endpoint reached the egress path because the "
            "explicit guard was not what refused it")

    def test_the_same_endpoint_without_a_path_is_accepted(self, sensor):
        """Negative control: proves the refusal above is caused by the
        path and not by something else in the fixture."""
        record = _record("record_connect_ipv4")
        record.socket_endpoint = SocketEndpoint(
            family=2, address="192.0.2.1", port=80, address_version=4)
        assert sensor._observation(record) is not None
