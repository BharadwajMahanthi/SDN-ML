"""The shared conformance suite for the in-kernel flow tier (ADR-062).

Every platform adapter runs these tests. That is the mechanism that
keeps the tier meaning one thing: an adapter is not finished when its own
tests pass, but when it satisfies the same contract as every other
adapter. Without this, the second platform redefines the capability to
whatever it happens to be able to do, and the capability name stops
carrying information.

Two rules from AGENTS.md shape how this file is written.

**A test double is not a deliverable.** The harnesses below inject known
record bytes into the *real* adapter -- the real parser, the real framing
logic, the real normalisation -- through a seam at the single point where
bytes come off a descriptor. What is stood in for is the device, and no
claim about the device is made here. The live run on real hardware is
what promotes an adapter past ``NOT_RUN``, and
``test_the_registry_does_not_overclaim`` enforces that this suite passing
is not mistaken for that.

**``NOT_RUN`` is never rendered as ``PASS``.** Unimplemented platforms
are not skipped quietly; :class:`TestRegistryHonesty` asserts they are
present in the registry and reported as gaps.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from annulon.collectors.base import (
    HostSensor, SensorCapability, SensorUnavailable,
)
from annulon.collectors.inkernel import (
    ADAPTERS, REQUIREMENT, Assurance, adapter_for, unimplemented_platforms,
)
from annulon.network.contract import (
    AttributionConfidence, ConnectionOutcome, Direction, NetworkOperation,
    Transport,
)

GOLDEN = (Path(__file__).resolve().parents[1]
          / "fixtures" / "bsm" / "golden.json")
CASES = {c["name"]: c for c in json.loads(GOLDEN.read_text())["cases"]}


# --------------------------------------------------------------------
# Adapter harnesses. One per implemented platform.
# --------------------------------------------------------------------

class DarwinBsmHarness(object):
    """Drives the real ``BsmAuditSensor`` with injected record bytes.

    The seam is ``AuditPipe._read_once``, the single place bytes come off
    the descriptor. Everything above it -- parsing, framing, token
    dispatch, normalisation, health accounting -- is the shipped code.
    """

    platform = "darwin"
    name = "bsm_audit"

    @staticmethod
    def available() -> tuple[bool, str]:
        if sys.platform != "darwin":
            return False, f"adapter is Darwin-only; running on {sys.platform}"
        return True, "libbsm fixtures are committed; no privilege required"

    @staticmethod
    def sensor_class():
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        return BsmAuditSensor

    @staticmethod
    def make_sensor(chunks, *, measurable_loss: bool = False,
                    drops: int = 0, inserts: int | None = 1):
        """A started sensor whose stream is ``chunks``.

        ``measurable_loss`` controls whether the pipe can answer the
        kernel's drop ioctl, because that is the input to the honesty
        property and must be settable from a test.

        ``inserts`` is the kernel's count of records it has submitted to
        this pipe. It used to be hardcoded to 1, which meant this double
        could only ever model a live stream -- and the first state the
        real kernel produced was the one it could not: every counter
        readable and all of them zero (KF-119). A double that cannot
        reach a state the real thing reaches on its first run was hiding
        the defect, not testing for it.
        """
        from annulon.collectors.bsm.auditpipe import AuditPipe, AuditPipeStats
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        class _Injected(AuditPipe):
            def __init__(self) -> None:
                read_fd, self._write_fd = os.pipe()
                os.set_blocking(read_fd, False)
                super().__init__(read_fd, owns_fd=True)
                self.script = list(chunks)

            def _read_once(self, size: int) -> bytes:
                if not self.script:
                    raise BlockingIOError(11, "nothing scripted")
                return self.script.pop(0)

            def wait(self, timeout: float) -> bool:
                return bool(self.script)

            def kernel_stats(self) -> AuditPipeStats:
                if measurable_loss:
                    return AuditPipeStats(inserts=inserts, reads=inserts,
                                          drops=drops,
                                          truncates=0, queue_length=0,
                                          queue_limit=1024)
                return AuditPipeStats()

            def configure(self, *args, **kwargs) -> dict:
                return {"requested_classes": 0x180, "local_preselect": True,
                        "preselect_flags": True, "queue_limit": 1024}

            def flush(self) -> bool:
                return True

            def close(self) -> None:
                super().close()
                try:
                    os.close(self._write_fd)
                except OSError:
                    pass

        sensor = BsmAuditSensor(host_id="conformance-host")
        sensor._pipe = _Injected()
        sensor._config_report = sensor._pipe.configure()
        stats = sensor._pipe.kernel_stats()
        sensor._kernel_unmeasurable = not stats.loss_is_measurable
        sensor._detail = "injected stream"
        return sensor

    # Record bytes the contract is expressed in terms of.
    CONNECT_OK = bytes.fromhex(CASES["record_connect_ipv4"]["hex"])
    CONNECT_REFUSED = bytes.fromhex(
        CASES["record_connect_ipv6_refused"]["hex"])
    CONNECT_NO_SUBJECT = bytes.fromhex(CASES["record_no_subject"]["hex"])
    EXECVE = bytes.fromhex(CASES["record_execve"]["hex"])
    POSIX_SPAWN = bytes.fromhex(CASES["record_posix_spawn"]["hex"])
    EXIT = bytes.fromhex(CASES["record_exit"]["hex"])
    SETUID = bytes.fromhex(CASES["record_setuid"]["hex"])
    EXPECTED_PID = 4242
    EXPECTED_UID = 501
    EXPECTED_ADDRESS = "192.0.2.77"
    EXPECTED_PORT = 8080


HARNESSES = [DarwinBsmHarness]
RUNNABLE = [h for h in HARNESSES if h.available()[0]]


def _ids(harnesses):
    return [h.platform for h in harnesses]


@pytest.fixture(params=RUNNABLE, ids=_ids(RUNNABLE))
def harness(request):
    return request.param


# --------------------------------------------------------------------
# Registry honesty. These run everywhere, including where no adapter
# exists, because that is the case most likely to be misread.
# --------------------------------------------------------------------

class TestRegistryHonesty(object):

    def test_the_requirement_is_stated_without_naming_a_mechanism(self):
        """If the requirement mentions eBPF, the tier has been defined as
        an implementation again and a second platform cannot satisfy it
        by construction."""
        lowered = REQUIREMENT.lower()
        for mechanism in ("ebpf", "bpf", "auditpipe", "bsm", "etw",
                          "dtrace", "kprobe"):
            assert mechanism not in lowered, (
                f"the capability statement names {mechanism!r}")

    def test_every_platform_we_intend_to_support_has_a_row(self):
        """A missing row reads as "no gap here"."""
        assert set(ADAPTERS) >= {"darwin", "linux", "win32"}

    def test_unimplemented_platforms_are_reported_not_omitted(self):
        gaps = unimplemented_platforms()
        assert "linux" in gaps, (
            "Linux has no in-kernel adapter and the tracefs tier's "
            "attribution race is unclosed; that must stay visible")
        assert "win32" in gaps

    def test_an_unimplemented_adapter_cannot_be_cited_as_evidence(self):
        for name in unimplemented_platforms():
            assert ADAPTERS[name].claims_evidence is False

    def test_a_not_run_adapter_cannot_be_cited_as_evidence(self):
        """The whole point of the NOT_RUN state. This suite passing is
        static and injected; it is not a measurement on a real kernel."""
        darwin = adapter_for("darwin")
        assert darwin is not None
        assert darwin.assurance is Assurance.NOT_RUN
        assert darwin.claims_evidence is False, (
            "the Darwin adapter must not be citable until a live run on "
            "real hardware promotes it")

    def test_the_registry_does_not_overclaim(self):
        """No adapter may sit at VERIFIED without a live run having
        happened. Changing an assurance to VERIFIED should require
        changing this test too, deliberately."""
        for name, status in ADAPTERS.items():
            assert status.assurance is not Assurance.VERIFIED, (
                f"{name} claims VERIFIED; a live-run evidence artifact "
                f"must be cited and this guard updated knowingly")

    def test_every_adapter_declares_its_limitations(self):
        for name, status in ADAPTERS.items():
            assert status.limitations, f"{name} declares no limitations"
            assert status.rationale, f"{name} declares no rationale"

    def test_an_unknown_platform_yields_no_adapter(self):
        """Refusing is the required behaviour: falling back to something
        weaker while keeping the tier's name is how a capability claim
        becomes false."""
        assert adapter_for("plan9") is None
        assert adapter_for("") is None

    def test_no_adapter_claims_instance_bound_in_its_rationale(self):
        for name, status in ADAPTERS.items():
            blob = (status.rationale + " ".join(status.limitations))
            if "INSTANCE_BOUND" in blob:
                assert "never INSTANCE_BOUND" in blob or "not " in blob, (
                    f"{name} appears to claim instance-bound attribution")


@pytest.mark.skipif(bool(RUNNABLE), reason="an adapter is runnable here")
def test_no_runnable_adapter_is_reported_as_a_gap():
    """On a platform with no adapter this suite must not look green-and-
    done. It records the gap explicitly."""
    assert adapter_for(sys.platform) is None or not adapter_for(
        sys.platform).implemented


# --------------------------------------------------------------------
# The contract every adapter must satisfy.
# --------------------------------------------------------------------

class TestAdapterShape(object):

    def test_the_adapter_satisfies_the_host_sensor_protocol(self, harness):
        assert isinstance(harness.sensor_class()(), HostSensor)

    def test_the_adapter_claims_network_connect(self, harness):
        caps = harness.sensor_class()().capabilities()
        assert SensorCapability.NETWORK_CONNECT in caps

    def test_the_adapter_also_covers_process_lifecycle(self, harness):
        """The tier's advantage over two independent sensors is that
        process and connection events share one ordered stream. An
        adapter that supplied only connects would not deliver that."""
        caps = harness.sensor_class()().capabilities()
        assert {SensorCapability.PROCESS_FORK,
                SensorCapability.PROCESS_EXEC,
                SensorCapability.PROCESS_EXIT,
                SensorCapability.CREDENTIAL_CHANGE} <= caps

    def test_the_adapter_does_not_claim_ancestry_it_cannot_supply(
            self, harness):
        caps = harness.sensor_class()().capabilities()
        if SensorCapability.PROCESS_ANCESTRY in caps:
            pytest.fail(
                "ancestry claimed; the adapter must be able to supply a "
                "parent pid from the kernel record rather than "
                "reconstructing it from userland state")

    def test_requires_root_is_a_declared_upper_bound(self, harness):
        assert isinstance(harness.sensor_class()().requires_root(), bool)

    def test_preflight_refuses_on_a_foreign_platform(self, harness):
        """Platform-specific code states its platform and fails loudly
        where it cannot work -- it never degrades silently to a weaker
        guarantee (AGENTS.md, platform parity)."""
        sensor = harness.sensor_class()()
        import annulon.collectors.bsm.sensor as module

        original = module.sys.platform
        try:
            module.sys.platform = "linux"
            ok, detail = sensor.preflight()
            assert ok is False
            assert "linux" in detail
            with pytest.raises(SensorUnavailable):
                sensor.start()
        finally:
            module.sys.platform = original


class TestTheCapabilityItself(object):
    """The requirement, tested directly: identity bound to destination,
    from one kernel record, with no userland read afterwards."""

    def test_a_connect_yields_one_attributed_observation(self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            batch = sensor.drain_all()
            assert len(batch.observations) == 1
            observation = batch.observations[0]
            assert observation.process.pid == harness.EXPECTED_PID
            assert observation.remote is not None
            assert observation.remote.address == harness.EXPECTED_ADDRESS
            assert observation.remote.port == harness.EXPECTED_PORT
            assert observation.direction is Direction.OUTBOUND
        finally:
            sensor.stop()

    def test_the_identity_arrives_without_a_userland_lookup(self, harness):
        """The property that closes the attribution window. If the
        adapter needed to read ``/proc`` or its equivalent, a process
        that exited immediately would be unattributable -- which is the
        exact gap V2-REL-01 measured at 37 of 54 starts."""
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            batch = sensor.drain_all()
            observation = batch.observations[0]
            assert observation.process.pid > 0
            assert observation.process.confidence is not (
                AttributionConfidence.NONE)
            assert observation.process.entity is not None
        finally:
            sensor.stop()

    def test_the_observation_declares_where_it_was_measured(self, harness):
        """A syscall-level view is pre-NAT and must never be silently
        merged with a wire-level one."""
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            observation = sensor.drain_all().observations[0]
            assert observation.destination_semantic
            assert "pre_nat" in observation.destination_semantic
        finally:
            sensor.stop()

    def test_attribution_confidence_is_not_overstated(self, harness):
        """``INSTANCE_BOUND`` requires distinguishing a reused pid. An
        adapter claiming it must be able to prove process identity, not
        merely report a pid the kernel supplied."""
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            observation = sensor.drain_all().observations[0]
            if observation.process.confidence is (
                    AttributionConfidence.INSTANCE_BOUND):
                assert (observation.process.start_ticks is not None
                        or observation.process.start_boottime_ns is not None), (
                    "INSTANCE_BOUND claimed with no start time or "
                    "generation to distinguish a reused pid")
        finally:
            sensor.stop()

    def test_a_refused_connect_is_still_reported(self, harness):
        """An attempt is evidence. Filtering failures would discard a
        finding class to control volume -- the §53 family -- and failed
        connects are what scanning looks like."""
        sensor = harness.make_sensor([harness.CONNECT_REFUSED])
        try:
            batch = sensor.drain_all()
            assert len(batch.observations) == 1
            assert batch.observations[0].outcome is not (
                ConnectionOutcome.ESTABLISHED)
        finally:
            sensor.stop()

    def test_transport_is_never_guessed(self, harness):
        """A record that does not carry a socket type must not be
        labelled TCP. An egress rule written for TCP and applied to a UDP
        flow is a wrong decision, not a conservative one."""
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            observation = sensor.drain_all().observations[0]
            assert observation.transport in (
                Transport.TCP, Transport.UDP, Transport.OTHER)
            assert observation.transport is Transport.OTHER, (
                "this record carries no socket type, so TCP would be an "
                "unevidenced label")
        finally:
            sensor.stop()

    def test_a_connect_without_an_identity_is_not_invented(self, harness):
        """No subject token means no attribution. The adapter must count
        the gap, not fill it."""
        sensor = harness.make_sensor([harness.CONNECT_NO_SUBJECT])
        try:
            batch = sensor.drain_all()
            assert batch.observations == []
            assert batch.unmapped == 1, (
                "the unattributable record was dropped without being "
                "counted; the gap is now invisible")
        finally:
            sensor.stop()

    def test_the_operation_is_a_result_not_merely_an_attempt(self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK])
        try:
            observation = sensor.drain_all().observations[0]
            assert observation.operation in (
                NetworkOperation.CONNECT_ATTEMPT,
                NetworkOperation.CONNECT_RESULT)
        finally:
            sensor.stop()


class TestProcessAndConnectionShareOneOrderedStream(object):
    """ADR-062, decision 3: the reason to prefer one kernel interface."""

    def test_process_events_use_the_table_vocabulary(self, harness):
        sensor = harness.make_sensor([
            harness.EXECVE + harness.EXIT + harness.SETUID])
        try:
            batch = sensor.drain_all()
            kinds = {event.event_type for event in batch.events}
            assert kinds <= {"host.process.fork", "host.process.exec",
                             "host.process.exit",
                             "host.process.credential_change"}
            assert "host.process.exec" in kinds
            assert "host.process.exit" in kinds
            assert "host.process.credential_change" in kinds
        finally:
            sensor.stop()

    def test_the_dominant_creation_path_is_handled(self, harness):
        """On macOS that is ``posix_spawn``. An adapter handling only
        fork and exec would miss most process creation while reporting
        itself healthy (KF-102's family)."""
        sensor = harness.make_sensor([harness.POSIX_SPAWN])
        try:
            batch = sensor.drain_all()
            assert len(batch.events) == 1
            assert batch.events[0].event_type in (
                "host.process.fork", "host.process.exec")
            assert batch.unmapped == 0
        finally:
            sensor.stop()

    def test_a_start_and_its_connection_arrive_in_kernel_order(self, harness):
        """One stream, so the ordering is the kernel's. This is what
        makes the tier better than two sensors with independent queues
        rather than merely faster."""
        sensor = harness.make_sensor([harness.EXECVE + harness.CONNECT_OK])
        try:
            batch = sensor.drain_all()
            assert batch.records == 2
            assert len(batch.events) == 1
            assert len(batch.observations) == 1
            assert batch.events[0].sequence < int(
                batch.observations[0].observation_id.rsplit("-", 1)[1])
        finally:
            sensor.stop()

    def test_a_credential_change_preserves_both_identities(self, harness):
        """The audit identity survives ``setuid`` and the effective uid
        does not. Collapsing them would erase the escalation the record
        is evidence of."""
        sensor = harness.make_sensor([harness.SETUID])
        try:
            event = sensor.drain_all().events[0]
            assert event.attributes["audit_uid"] == 501
            assert event.attributes["uid"] == 0
        finally:
            sensor.stop()

    def test_both_outputs_survive_one_pass_over_the_stream(self, harness):
        """Draining twice would reorder the second output against the
        first. The protocol's ``events()`` must not discard observations."""
        sensor = harness.make_sensor([harness.EXECVE + harness.CONNECT_OK])
        try:
            events = list(sensor.events(timeout=0.0))
            observations = sensor.observations()
            assert len(events) == 1
            assert len(observations) == 1, (
                "network observations were lost by draining through the "
                "HostSensor protocol")
        finally:
            sensor.stop()


class TestHonestyAboutLoss(object):
    """The property the tier's usefulness depends on: silence must only
    be meaningful when the adapter can prove it saw everything."""

    def test_absence_is_untrustworthy_when_loss_is_unmeasurable(
            self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK],
                                     measurable_loss=False)
        try:
            sensor.drain_all()
            health = sensor.health()
            assert health.running is True
            assert health.attests_completeness is False, (
                "an adapter that cannot read its kernel drop counter "
                "attested completeness it never measured")
            assert health.trustworthy_absence is False
            assert health.blind_spot, "the blind spot was not described"
        finally:
            sensor.stop()

    def test_absence_is_trustworthy_only_with_measured_zero_loss(
            self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK],
                                     measurable_loss=True, drops=0)
        try:
            sensor.drain_all()
            health = sensor.health()
            assert health.attests_completeness is True
            assert health.trustworthy_absence is True
        finally:
            sensor.stop()

    def test_a_dead_stream_never_attests_completeness(self, harness):
        """REF-MAC run 3, reproduced. Auditing on, every ioctl answering,
        drops 0, truncates 0 -- and inserts 0, because the kernel never
        submitted a record. The sensor reported itself complete.

        Zero loss on a stream that has carried nothing is evidence of
        nothing. This is the state that matters most, because it is what
        a misconfigured, mis-preselected or silently disabled sensor
        looks like from the inside: healthy."""
        sensor = harness.make_sensor([], measurable_loss=True, drops=0,
                                     inserts=0)
        try:
            sensor.drain_all()
            health = sensor.health()
            assert health.running is True
            assert health.attests_completeness is False, (
                "a sensor the kernel has never sent a record to attested "
                "that it had seen everything")
            assert health.trustworthy_absence is False
            assert "never submitted" in health.blind_spot
        finally:
            sensor.stop()

    def test_an_unreadable_insert_counter_is_not_liveness(self, harness):
        """Drops readable, inserts not. Unknown is not positive."""
        sensor = harness.make_sensor([], measurable_loss=True, drops=0,
                                     inserts=None)
        try:
            health = sensor.health()
            assert health.attests_completeness is False
            assert health.trustworthy_absence is False
        finally:
            sensor.stop()

    def test_one_inserted_record_is_what_earns_the_attestation(
            self, harness):
        """The boundary, from both sides, so 'live' cannot drift to mean
        'at least zero'."""
        dead = harness.make_sensor([], measurable_loss=True, inserts=0)
        live = harness.make_sensor([], measurable_loss=True, inserts=1)
        try:
            assert dead.health().attests_completeness is False
            assert live.health().attests_completeness is True
        finally:
            dead.stop()
            live.stop()

    def test_loss_is_reported_ahead_of_a_dead_stream(self, harness):
        """When both are true the operator is told about the loss: it is
        the more specific fact and the one with a number attached."""
        sensor = harness.make_sensor([], measurable_loss=True, drops=3,
                                     inserts=0)
        try:
            health = sensor.health()
            assert health.attests_completeness is False
            assert "3" in health.blind_spot
        finally:
            sensor.stop()

    def test_measured_loss_withdraws_the_attestation(self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK],
                                     measurable_loss=True, drops=7)
        try:
            sensor.drain_all()
            health = sensor.health()
            assert health.attests_completeness is False
            assert "7" in health.blind_spot
            assert health.lossy is True
        finally:
            sensor.stop()

    def test_a_stopped_adapter_never_attests_completeness(self, harness):
        sensor = harness.make_sensor([harness.CONNECT_OK])
        sensor.stop()
        health = sensor.health()
        assert health.running is False
        assert health.attests_completeness is False
        assert health.trustworthy_absence is False

    def test_unmeasurable_loss_travels_on_the_events_themselves(
            self, harness):
        """Health is queried separately from events, so a consumer that
        only reads events must still be able to see that the stream is
        not attested."""
        sensor = harness.make_sensor([harness.EXECVE],
                                     measurable_loss=False)
        try:
            event = sensor.drain_all().events[0]
            assert event.quality.healthy is False, (
                "an event from an unattested stream reported healthy "
                "collection quality")
        finally:
            sensor.stop()

    def test_an_undecodable_record_withdraws_the_attestation(self, harness):
        """REF-MAC run 4: one record decoded, three refused, kernel
        counters clean -- and the sensor attested completeness with an
        empty blind spot. The kernel dropping nothing says nothing about
        what the parser dropped (KF-122)."""
        corrupt = bytearray(harness.CONNECT_OK)
        corrupt[18] = 0x99
        sensor = harness.make_sensor([harness.CONNECT_OK, bytes(corrupt)],
                                     measurable_loss=True, drops=0)
        try:
            sensor.drain_all()
            sensor.drain_all()
            health = sensor.health()
            assert health.stats.decode_errors == 1
            assert health.attests_completeness is False, (
                "a sensor that refused a record it received attested "
                "that it had reported everything")
            assert health.trustworthy_absence is False
            assert "could not be decoded" in health.blind_spot
        finally:
            sensor.stop()

    def test_a_clean_stream_still_attests(self, harness):
        """The negative control for the test above."""
        sensor = harness.make_sensor([harness.CONNECT_OK],
                                     measurable_loss=True, drops=0)
        try:
            sensor.drain_all()
            assert sensor.health().attests_completeness is True
        finally:
            sensor.stop()

    def test_decode_failure_detail_excludes_the_record_body(self, harness):
        """The diagnostic keeps the header and the reason, never the
        payload: an undecodable record may be anyone's exec arguments."""
        corrupt = bytearray(harness.CONNECT_OK)
        corrupt[18] = 0x99
        sensor = harness.make_sensor([bytes(corrupt)])
        try:
            sensor.drain_all()
            failures = sensor._pipe.decode_failures
            assert len(failures) == 1
            assert "0x99" in failures[0]["reason"]
            assert len(bytes.fromhex(failures[0]["header_hex"])) == 18
            assert set(failures[0]) == {"reason", "bytes_available",
                                        "header_hex"}
        finally:
            sensor.stop()

    def test_decode_failure_detail_is_bounded(self, harness):
        corrupt = bytearray(harness.CONNECT_OK)
        corrupt[18] = 0x99
        sensor = harness.make_sensor([])
        try:
            pipe = sensor._pipe
            # One buffer per call: a malformed record ends its buffer, so
            # forty failures need forty buffers.
            for _ in range(40):
                pipe._parse(bytes(corrupt), 100)
            assert pipe.decode_errors == 40, "the count must not be capped"
            assert len(pipe.decode_failures) == pipe.MAX_DECODE_FAILURES
        finally:
            sensor.stop()

    def test_a_malformed_record_is_counted_as_a_decode_error(self, harness):
        corrupt = bytearray(harness.CONNECT_OK)
        corrupt[18] = 0x99
        sensor = harness.make_sensor([bytes(corrupt)])
        try:
            batch = sensor.drain_all()
            assert batch.observations == []
            assert sensor.health().stats.decode_errors == 1
        finally:
            sensor.stop()


class TestTheAdapterDoesNotEscalateItsOwnPrivilege(object):
    """ADR-062, decision 4. The core may request, never authorise."""

    def test_the_adapter_accepts_a_descriptor_it_did_not_open(self, harness):
        """The intended deployment: the broker opens the device and the
        core reads it, so a compromised core holds a read-only view and
        cannot reconfigure auditing."""
        read_fd, write_fd = os.pipe()
        try:
            sensor = harness.sensor_class()(fd=read_fd,
                                            configure_pipe=False)
            ok, detail = sensor.preflight()
            assert ok is True
            assert str(read_fd) in detail
            sensor.start()
            os.write(write_fd, harness.CONNECT_OK)
            batch = sensor.drain_all()
            assert len(batch.observations) == 1
            sensor.stop()
        finally:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_stopping_does_not_close_a_borrowed_descriptor(self, harness):
        read_fd, write_fd = os.pipe()
        try:
            sensor = harness.sensor_class()(fd=read_fd,
                                            configure_pipe=False)
            sensor.start()
            sensor.stop()
            os.write(write_fd, b"x")
            assert os.read(read_fd, 1) == b"x", (
                "the adapter closed a descriptor it does not own; in the "
                "agent that silently ends telemetry the broker believes "
                "is running")
        finally:
            for fd in (read_fd, write_fd):
                try:
                    os.close(fd)
                except OSError:
                    pass

    @pytest.mark.parametrize("bad", [True, False, "3", 3.5, [3]])
    def test_a_non_integer_descriptor_is_refused(self, harness, bad):
        with pytest.raises(TypeError):
            harness.sensor_class()(fd=bad)
