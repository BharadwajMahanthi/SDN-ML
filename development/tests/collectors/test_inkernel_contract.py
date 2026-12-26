"""The in-kernel flow tier's contract, second generation.

This file replaces ``test_inkernel_conformance.py`` under the owner's
verification rule (ADR-063): a suite is not trusted because it passed
before, so it is rewritten rather than extended, and the old one is
deleted only once this one is measured to be stronger.

What the first generation got wrong, and what is different here.

**Its kernel was a flag.** The old double overrode ``kernel_stats`` and
returned whatever the test asked for, with ``inserts`` hardcoded to 1. So
it could not reach the first state the real kernel produced -- every
counter readable and all of them zero -- and the sensor attested
completeness on a dead stream until a live run showed it (KF-119).

Here the kernel is a *model*. Records are submitted to it; it writes them
to a real descriptor and counts what it did. Its counters are a
consequence of what happened, and the sensor reads them through its real
``kernel_stats`` path -- only the four ioctls, which no descriptor but
the real device can answer, are answered by the model.

**It tested states one at a time.** Each attestation test picked one
combination. Here the whole space is enumerated and compared against an
oracle written separately from the sensor.

**Its streams were hand-picked.** Here they are generated from a seed,
chunked at arbitrary byte boundaries, and checked against the stream's
own composition.

**It reached into the sensor to build it.** Here the sensor is built the
way the agent will build it: a descriptor it did not open, through the
public constructor.

What this suite cannot show, stated so it is not inferred from a pass:
nothing here reads ``/dev/auditpipe``. That is the device verifier's job
(``infra/lab/refmac_broker_verify.py``, run as root on REF-MAC); the
adapter's status rests on that run's artifact and not on this suite.
"""

from __future__ import annotations

import ast
import errno
import itertools
import json
import os
import random
import sys
from pathlib import Path

import pytest

from annulon.collectors.base import HostSensor, SensorCapability
from annulon.collectors.inkernel import (
    ADAPTERS, REQUIREMENT, Assurance, adapter_for, unimplemented_platforms,
)
from annulon.network.contract import (
    AttributionConfidence, ConnectionOutcome, Direction, Transport,
)

REPO = Path(__file__).resolve().parents[3]
SRC = REPO / "development" / "src" / "annulon" / "collectors"
GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "bsm" / "golden.json"
_RAW_CASES = [c for c in json.loads(GOLDEN.read_text())["cases"]
              if c["name"].startswith("record_")]
_CASES = {c["name"]: bytes.fromhex(c["hex"]) for c in _RAW_CASES}
#: The pid libbsm was told to write into each record, from the fixture's
#: own metadata. The first draft of this suite assumed one pid for every
#: fixture and was wrong; the generator is the authority, not the test.
_PIDS = {c["name"]: c["expect"]["pid"] for c in _RAW_CASES
         if "pid" in c.get("expect", {})}

on_darwin = pytest.mark.skipif(
    sys.platform != "darwin",
    reason="NOT_RUN: the only implemented adapter is Darwin's; on this "
           "platform the tier has no adapter to hold to the contract")

# What each libbsm-generated record is, stated from what the record
# contains and not from what the sensor makes of it. "observation" and
# "event" are the two outputs; "nothing" is a record with no subject,
# which may never be turned into an attribution.
STREAM_KINDS = {
    "record_connect_ipv4": "observation",
    "record_connect_ipv6_refused": "observation",
    "record_execve": "event",
    "record_execve_with_data": "event",
    "record_posix_spawn": "event",
    "record_setuid": "event",
    "record_exit": "event",
    "record_no_subject": "nothing",
    "record_minimal_no_tokens": "nothing",
}


class KernelModel(object):
    """Stands in for the kernel side of one audit pipe.

    ``submit`` is the only way a record enters, and it is what moves the
    counters. ``unreadable`` names counters whose ioctl this kernel
    refuses, because a counter the sensor cannot read is a state the real
    system reaches and the sensor must survive.
    """

    def __init__(self, *, queue_limit: int = 1024,
                 unreadable: frozenset[str] = frozenset()) -> None:
        self.read_fd, self.write_fd = os.pipe()
        self.inserts = 0
        self.drops = 0
        self.truncates = 0
        self.queued = 0
        self.queue_limit = queue_limit
        self.unreadable = unreadable
        self.override: dict[str, int | None] = {}

    def submit(self, record: bytes) -> bool:
        if self.queued >= self.queue_limit:
            self.drops += 1
            return False
        os.write(self.write_fd, record)
        self.inserts += 1
        self.queued += 1
        return True

    def write_raw(self, data: bytes) -> None:
        """Bytes that are not a counted record: split writes, corruption."""
        os.write(self.write_fd, data)

    def answer(self, name: str) -> int | None:
        if name in self.unreadable:
            return None
        if name in self.override:
            return self.override[name]
        return {"inserts": self.inserts, "reads": self.inserts,
                "drops": self.drops, "truncates": self.truncates,
                "qlen": 0, "qlimit": self.queue_limit}[name]

    def attach(self):
        """A sensor started the way the agent starts one."""
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        sensor = BsmAuditSensor(fd=self.read_fd, configure_pipe=False,
                                host_id="contract-host")
        sensor.start()
        self._wire(sensor)
        return sensor

    def _wire(self, sensor) -> None:
        pipe = sensor._pipe
        pipe._ioctl_u64 = lambda request, name: self.answer(name)
        pipe._ioctl_u32 = lambda request, name: self.answer(name)

    def close(self) -> None:
        for fd in (self.read_fd, self.write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.fixture
def kernel():
    model = KernelModel()
    yield model
    model.close()


def _sequence_of(item) -> int:
    if hasattr(item, "observation_id"):
        return int(item.observation_id.rsplit("-", 1)[1])
    return item.sequence


# ---------------------------------------------------------------------
# The registry. Runs on every platform.
# ---------------------------------------------------------------------

class TestRegistry(object):

    def test_the_requirement_names_no_mechanism(self):
        lowered = REQUIREMENT.lower()
        for mechanism in ("ebpf", "bsm", "etw", "auditpipe", "kprobe",
                          "endpointsecurity", "dtrace"):
            assert mechanism not in lowered

    @pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
    def test_each_intended_platform_has_a_row(self, platform):
        status = adapter_for(platform)
        assert status is not None and status.platform == platform

    @pytest.mark.parametrize("platform", ["", "Darwin", "freebsd", "linux2",
                                          "darwin ", None])
    def test_anything_else_has_no_adapter(self, platform):
        """No default, no normalisation, no nearest match."""
        assert adapter_for(platform) is None

    def test_gaps_are_listed_not_omitted(self):
        gaps = unimplemented_platforms()
        assert set(gaps) == {name for name, s in ADAPTERS.items()
                             if s.assurance is Assurance.NOT_IMPLEMENTED}
        assert gaps, "every platform claims an adapter; at least two do not"

    @pytest.mark.parametrize("assurance", list(Assurance))
    def test_only_measured_assurance_counts_as_evidence(self, assurance):
        from annulon.collectors.inkernel import AdapterStatus

        status = AdapterStatus(platform="x", mechanism="m",
                               assurance=assurance)
        assert status.claims_evidence is (
            assurance in (Assurance.VERIFIED, Assurance.SUPPORTED))
        assert status.implemented is (
            assurance is not Assurance.NOT_IMPLEMENTED)

    def test_an_implemented_adapter_names_importable_code(self):
        import importlib

        for status in ADAPTERS.values():
            if not status.implemented:
                assert status.module == "", (
                    f"{status.platform} is not implemented and names code")
                continue
            module, _, attribute = status.module.partition(":")
            assert hasattr(importlib.import_module(module), attribute)

    def test_every_row_states_limitations(self):
        for status in ADAPTERS.values():
            assert status.limitations and all(status.limitations)

    def test_the_registry_and_the_capability_register_agree(self):
        """Two places record each adapter's status. A claim stored apart
        from its source drifts (§55), so they are compared: the register
        entry for each platform must open with the registry's assurance.
        """
        register = json.loads(
            (REPO / "docs" / "capabilities.json").read_text())
        entry = next(c for c in register["capabilities"]
                     if c["id"] == "NETWORK_TELEMETRY_INKERNEL")
        assert set(entry["adapters"]) == set(ADAPTERS)
        for platform, text in entry["adapters"].items():
            assert text.split(" ", 1)[0] == ADAPTERS[platform].assurance.name
        strongest = {s.assurance for s in ADAPTERS.values()}
        if not strongest & {Assurance.VERIFIED, Assurance.SUPPORTED}:
            assert entry["status"] in ("NOT_RUN", "NOT_IMPLEMENTED"), (
                "the capability claims more than any of its adapters")


# ---------------------------------------------------------------------
# Privilege. The core may read; it may not configure.
# ---------------------------------------------------------------------

class TestTheAdapterCannotReconfigureAuditing(object):
    """ADR-062 decision 4, checked on the code and on the descriptor."""

    FORBIDDEN_NAMES = {"auditon", "auditctl", "setaudit", "setaudit_addr",
                       "setauid", "ctypes", "subprocess", "system", "popen"}

    def test_the_shipped_adapter_references_no_configuration_call(self):
        """Parsed, not grepped: prose that says these calls are *not*
        made must not trip it, and code that makes them must."""
        offenders = []
        for path in sorted((SRC / "bsm").glob("*.py")):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Name):
                    names.append(node.id)
                elif isinstance(node, ast.Attribute):
                    names.append(node.attr)
                elif isinstance(node, ast.Import):
                    names.extend(a.name.split(".")[0] for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    names.append((node.module or "").split(".")[0])
                for name in names:
                    if name in self.FORBIDDEN_NAMES:
                        offenders.append(f"{path.name}:{node.lineno} {name}")
        assert offenders == []

    def test_the_scan_would_catch_a_real_call(self):
        tree = ast.parse("import ctypes\nlibc.auditon(38, buf, 4)\n")
        found = {getattr(n, "attr", None) for n in ast.walk(tree)} | {
            a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
            for a in n.names}
        assert {"auditon", "ctypes"} <= found

    def test_the_device_is_opened_read_only(self, monkeypatch):
        from annulon.collectors.bsm import auditpipe

        seen = {}

        def fake_open(path, flags, *rest):
            seen["flags"] = flags
            raise OSError(errno.ENOENT, "not here")

        monkeypatch.setattr(auditpipe.os, "open", fake_open)
        with pytest.raises(OSError):
            auditpipe.AuditPipe.open_device("/nonexistent")
        access = seen["flags"] & os.O_ACCMODE
        assert access == os.O_RDONLY, "the device was opened writable"

    @on_darwin
    def test_a_borrowed_descriptor_outlives_the_sensor(self, kernel):
        sensor = kernel.attach()
        sensor.stop()
        os.fstat(kernel.read_fd)        # raises EBADF if it was closed
        sensor_again = kernel.attach()  # and is still usable
        kernel.submit(_CASES["record_connect_ipv4"])
        assert len(sensor_again.drain_all().observations) == 1
        sensor_again.stop()

    @pytest.mark.parametrize("bad", [True, False, "3", 3.0, [3], (3,),
                                     b"3", object()])
    def test_only_an_integer_is_a_descriptor(self, bad):
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        with pytest.raises(TypeError):
            BsmAuditSensor(fd=bad)

    @on_darwin
    def test_the_adapter_is_a_host_sensor(self, kernel):
        sensor = kernel.attach()
        try:
            assert isinstance(sensor, HostSensor)
            claimed = sensor.capabilities()
            assert SensorCapability.NETWORK_CONNECT in claimed
            assert SensorCapability.PROCESS_ANCESTRY not in claimed
            assert SensorCapability.FILE_ACCESS not in claimed
        finally:
            sensor.stop()


# ---------------------------------------------------------------------
# Attestation: the whole state space against an independent oracle.
# ---------------------------------------------------------------------

COUNTER_VALUES = (None, 0, 1, 5)


def _oracle_attests(running, inserts, drops, truncates, decode_errors):
    """When silence from this sensor may be read as "nothing happened".

    Written from the requirement, not from the sensor: it must be
    running; it must know it lost nothing, which needs both loss counters
    readable and zero; it must have been shown at least one record, or it
    has demonstrated nothing; and it must have reported everything it
    received.
    """
    if not running:
        return False
    if drops is None or truncates is None or inserts is None:
        return False
    return (drops == 0 and truncates == 0 and inserts > 0
            and decode_errors == 0)


_STATES = list(itertools.product(
    (True, False), COUNTER_VALUES, COUNTER_VALUES, COUNTER_VALUES, (0, 1)))


@on_darwin
class TestAttestationOverTheWholeStateSpace(object):

    @pytest.mark.parametrize(
        "running,inserts,drops,truncates,decode_errors", _STATES)
    def test_attestation_matches_the_oracle(
            self, kernel, running, inserts, drops, truncates,
            decode_errors):
        sensor = kernel.attach()
        try:
            if decode_errors:
                broken = bytearray(_CASES["record_connect_ipv4"])
                broken[18] = 0x99
                kernel.write_raw(bytes(broken))
                assert sensor.drain_all().observations == []
            kernel.override = {"inserts": inserts, "reads": inserts,
                               "drops": drops, "truncates": truncates}
            kernel.unreadable = frozenset(
                name for name, value in kernel.override.items()
                if value is None)
            if not running:
                sensor.stop()

            health = sensor.health()   # must not raise in any state

            expected = _oracle_attests(running, inserts, drops, truncates,
                                       decode_errors)
            state = (f"running={running} inserts={inserts} drops={drops} "
                     f"truncates={truncates} decode_errors={decode_errors}")
            assert health.attests_completeness is expected, state
            assert health.trustworthy_absence is expected, state
            assert bool(health.blind_spot) is (not expected), (
                f"{state}: blind_spot={health.blind_spot!r}")
            assert health.running is running
        finally:
            sensor.stop()

    def test_the_state_space_contains_both_answers(self):
        """A table that only ever expects False tests nothing."""
        answers = {_oracle_attests(*state) for state in _STATES}
        assert answers == {True, False}
        assert sum(_oracle_attests(*s) for s in _STATES) == 2

    def test_counters_follow_events_not_flags(self, kernel):
        """Start dead, become live, then lose a record: the attestation
        tracks what happened to the stream."""
        kernel.queue_limit = 2
        sensor = kernel.attach()
        try:
            assert sensor.health().attests_completeness is False
            kernel.submit(_CASES["record_execve"])
            sensor.drain_all()
            assert sensor.health().attests_completeness is True
            kernel.submit(_CASES["record_exit"])
            assert kernel.submit(_CASES["record_exit"]) is False
            sensor.drain_all()
            health = sensor.health()
            assert health.attests_completeness is False
            assert "1" in health.blind_spot
        finally:
            sensor.stop()

    @pytest.mark.parametrize("unreadable", [
        frozenset({"drops"}), frozenset({"truncates"}),
        frozenset({"inserts"}), frozenset({"drops", "truncates"})])
    def test_events_from_an_unattested_stream_say_so(self, kernel,
                                                    unreadable):
        """A consumer that reads only events never sees health()."""
        kernel.unreadable = unreadable
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES["record_execve"])
            sensor.health()
            event = sensor.drain_all().events[0]
            if "drops" in unreadable:
                assert event.quality.healthy is False
        finally:
            sensor.stop()


# ---------------------------------------------------------------------
# Generated streams.
# ---------------------------------------------------------------------

def _stream(seed: int) -> list[str]:
    rng = random.Random(seed)
    return [rng.choice(sorted(STREAM_KINDS)) for _ in range(rng.randint(1, 60))]


@on_darwin
class TestGeneratedStreams(object):
    """Whatever the mix and however the bytes are cut, the outputs are
    exactly what the stream contained, in the stream's order."""

    @pytest.mark.parametrize("seed", range(40))
    def test_outputs_equal_the_stream_composition(self, kernel, seed):
        rng = random.Random(seed ^ 0x5EED)
        names = _stream(seed)
        sensor = kernel.attach()
        try:
            payload = b"".join(_CASES[n] for n in names)
            emitted = []
            cursor = 0
            while cursor < len(payload):
                step = rng.randint(1, 200)
                kernel.write_raw(payload[cursor:cursor + step])
                cursor += step
                if rng.random() < 0.5:
                    batch = sensor.drain_all()
                    emitted.extend(batch.events)
                    emitted.extend(batch.observations)
            batch = sensor.drain_all()
            emitted.extend(batch.events)
            emitted.extend(batch.observations)

            expected = [(position, STREAM_KINDS[name])
                        for position, name in enumerate(names, start=1)
                        if STREAM_KINDS[name] != "nothing"]
            got = sorted(
                (_sequence_of(item),
                 "observation" if hasattr(item, "observation_id") else "event")
                for item in emitted)
            assert got == expected
            assert sensor._pipe.decode_errors == 0
        finally:
            sensor.stop()

    @pytest.mark.parametrize("seed", range(40, 60))
    def test_every_attribution_names_the_process_in_the_record(
            self, kernel, seed):
        names = _stream(seed)
        sensor = kernel.attach()
        try:
            for name in names:
                kernel.submit(_CASES[name])
            batch = sensor.drain_all()
            by_position = {position: name
                           for position, name in enumerate(names, start=1)}
            for observation in batch.observations:
                source = by_position[_sequence_of(observation)]
                assert observation.process.pid == _PIDS[source], (
                    f"an observation from {source} names another process")
                assert observation.direction is Direction.OUTBOUND
                assert observation.process.confidence is (
                    AttributionConfidence.CORRELATED)
                assert "pre_nat" in observation.destination_semantic
            for event in batch.events:
                source = by_position[event.sequence]
                assert event.attributes["pid"] == _PIDS[source]
            assert kernel.inserts == len(names)
        finally:
            sensor.stop()

    @pytest.mark.parametrize("seed", range(60, 90))
    def test_corruption_anywhere_is_never_silent(self, kernel, seed):
        """One byte of one record is changed. Whatever follows, the
        sensor must not report a clean, complete stream that is short:
        either every record is accounted for, or the attestation is
        withdrawn, or the reader is visibly holding an unfinished tail.
        """
        rng = random.Random(seed)
        names = _stream(seed)
        records = [bytearray(_CASES[n]) for n in names]
        victim = rng.randrange(len(records))
        index = rng.randrange(len(records[victim]))
        records[victim][index] ^= rng.randint(1, 255)

        sensor = kernel.attach()
        try:
            for record in records:
                kernel.submit(bytes(record))
            batch = sensor.drain_all()
            health = sensor.health()
            accounted = batch.records == len(names)
            holding = sensor._pipe.partial_tails > 0
            assert accounted or holding or not health.attests_completeness, (
                f"seed {seed}: {batch.records} of {len(names)} records, "
                f"no decode error, no pending tail, and the sensor "
                f"attests completeness")
        finally:
            sensor.stop()


# ---------------------------------------------------------------------
# Single records: what an observation must and must not say.
# ---------------------------------------------------------------------

@on_darwin
class TestWhatOneRecordBecomes(object):

    def _one(self, kernel, name):
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES[name])
            return sensor.drain_all()
        finally:
            sensor.stop()

    def test_an_established_connect(self, kernel):
        batch = self._one(kernel, "record_connect_ipv4")
        (observation,) = batch.observations
        assert (observation.remote.address, observation.remote.port) == (
            "192.0.2.77", 8080)
        assert observation.outcome is ConnectionOutcome.ESTABLISHED
        assert batch.events == []

    def test_a_failed_connect_is_evidence_too(self, kernel):
        """The fixture's return token carries status 13. Its name says
        "refused"; the number in it is EACCES, and the number is what
        the record says.

        Not tested here, because no fixture can settle it: whether the
        kernel writes *BSM* error numbers into this field. libbsm maps
        ECONNREFUSED to 146 and ETIMEDOUT to 145, and the sensor's table
        is keyed on Darwin's 61 and 60. 1 and 13 are the same in both
        numberings, which is why this fixture cannot tell them apart
        (KF-124, HYPOTHESIS, measured by the live probe)."""
        (observation,) = self._one(
            kernel, "record_connect_ipv6_refused").observations
        assert observation.outcome is ConnectionOutcome.PERMISSION_DENIED
        assert observation.errno == 13
        assert observation.remote.address == "2001:db8::dead:beef"

    def test_transport_is_not_invented(self, kernel):
        """A sockinet token carries no socket type."""
        (observation,) = self._one(
            kernel, "record_connect_ipv4").observations
        assert observation.transport is Transport.OTHER

    @pytest.mark.parametrize("name", ["record_no_subject",
                                      "record_minimal_no_tokens"])
    def test_no_subject_means_no_attribution(self, kernel, name):
        batch = self._one(kernel, name)
        assert batch.records == 1
        assert batch.observations == [] and batch.events == []
        assert batch.unmapped == 1, "the record vanished without a count"

    def test_a_credential_change_keeps_both_identities(self, kernel):
        (event,) = self._one(kernel, "record_setuid").events
        assert event.event_type == "host.process.credential_change"
        assert event.attributes["audit_uid"] != event.attributes["uid"]

    @pytest.mark.parametrize("name,event_type", [
        ("record_execve", "host.process.exec"),
        ("record_posix_spawn", "host.process.fork"),
        ("record_exit", "host.process.exit")])
    def test_process_records_use_the_shared_vocabulary(
            self, kernel, name, event_type):
        (event,) = self._one(kernel, name).events
        assert event.event_type == event_type

    def test_the_protocol_path_loses_neither_output(self, kernel):
        sensor = kernel.attach()
        try:
            for name in ("record_execve", "record_connect_ipv4",
                         "record_exit"):
                kernel.submit(_CASES[name])
            events = list(sensor.events(timeout=0.0))
            observations = sensor.observations()
            assert [e.sequence for e in events] == [1, 3]
            assert [_sequence_of(o) for o in observations] == [2]
            assert sensor.observations() == [], "an observation was replayed"
        finally:
            sensor.stop()

    def test_refusal_detail_never_carries_the_record_body(self, kernel):
        sensor = kernel.attach()
        try:
            broken = bytearray(_CASES["record_execve"])
            broken[18] = 0x99
            kernel.write_raw(bytes(broken))
            sensor.drain_all()
            (failure,) = sensor._pipe.decode_failures
            kept = bytes.fromhex(failure["header_hex"])
            assert len(kept) == 18
            assert bytes(broken[18:]) not in (
                json.dumps(failure).encode() + kept)
            assert "0x99" in failure["reason"]
        finally:
            sensor.stop()


# ---------------------------------------------------------------------
# Refusal. An adapter that cannot do its job says so before it starts.
# ---------------------------------------------------------------------

class TestRefusalBeforeStart(object):

    @pytest.mark.parametrize("platform", ["linux", "win32", "freebsd14"])
    def test_a_foreign_platform_is_refused_by_name(self, monkeypatch,
                                                   platform):
        from annulon.collectors.base import SensorUnavailable
        from annulon.collectors.bsm import sensor as module

        monkeypatch.setattr(module.sys, "platform", platform)
        candidate = module.BsmAuditSensor(fd=0, configure_pipe=False)
        ok, detail = candidate.preflight()
        assert ok is False and platform in detail
        with pytest.raises(SensorUnavailable):
            candidate.start()
        assert candidate.health().running is False

    @on_darwin
    def test_an_absent_device_is_refused(self, tmp_path):
        from annulon.collectors.base import SensorUnavailable
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        missing = str(tmp_path / "no-such-device")
        candidate = BsmAuditSensor(device=missing)
        ok, detail = candidate.preflight()
        assert ok is False and "absent" in detail
        with pytest.raises(SensorUnavailable):
            candidate.start()

    @on_darwin
    @pytest.mark.skipif(os.geteuid() == 0,
                        reason="NOT_RUN as root: root can read any mode")
    def test_an_unreadable_device_is_refused_not_elevated(self, tmp_path):
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        locked = tmp_path / "device"
        locked.write_bytes(b"")
        locked.chmod(0o000)
        ok, detail = BsmAuditSensor(device=str(locked)).preflight()
        assert ok is False
        assert "not readable" in detail and "refuses" in detail

    @on_darwin
    def test_a_readable_device_passes_preflight(self, tmp_path):
        """The negative control for the two refusals above."""
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        present = tmp_path / "device"
        present.write_bytes(b"")
        ok, detail = BsmAuditSensor(device=str(present)).preflight()
        assert ok is True and str(present) in detail

    @on_darwin
    def test_a_stopped_sensor_drains_nothing(self, kernel):
        sensor = kernel.attach()
        kernel.submit(_CASES["record_connect_ipv4"])
        sensor.stop()
        batch = sensor.drain_all()
        assert (batch.records, batch.observations, batch.events) == (0, [], [])

    def test_descriptor_zero_is_a_descriptor(self):
        """0 is falsy and valid. `if fd:` would discard it."""
        from annulon.collectors.bsm.sensor import BsmAuditSensor

        assert BsmAuditSensor(fd=0, configure_pipe=False)._fd == 0


# ---------------------------------------------------------------------
# What a process event carries, checked against what libbsm was told to
# write and not against what the sensor is observed to emit.
# ---------------------------------------------------------------------

_EXPECT = {c["name"]: c["expect"] for c in _RAW_CASES}


@on_darwin
class TestProcessEventContent(object):

    def _event(self, kernel, name):
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES[name])
            (event,) = sensor.drain_all().events
            return event
        finally:
            sensor.stop()

    @pytest.mark.parametrize("name", ["record_execve", "record_posix_spawn"])
    def test_the_executable_is_the_one_in_the_record(self, kernel, name):
        event = self._event(kernel, name)
        assert event.attributes["executable"] == _EXPECT[name]["path"]

    def test_arguments_are_carried_verbatim(self, kernel):
        event = self._event(kernel, "record_execve")
        assert event.attributes["argv"] == _EXPECT["record_execve"]["exec_args"]

    @pytest.mark.parametrize("name,absent", [
        ("record_exit", ("executable", "argv", "signing_id_claimed")),
        ("record_posix_spawn", ("argv", "exit_status")),
        ("record_setuid", ("executable", "argv", "exit_status")),
    ])
    def test_nothing_is_filled_in_that_the_record_lacks(self, kernel, name,
                                                       absent):
        event = self._event(kernel, name)
        for key in absent:
            assert key not in event.attributes, (
                f"{name} carries no {key}; the event invented one")

    def test_an_exit_carries_its_status(self, kernel):
        assert "exit_status" in self._event(kernel, "record_exit").attributes

    @pytest.mark.parametrize("name", ["record_execve", "record_exit",
                                      "record_setuid"])
    def test_a_successful_syscall_is_not_marked_failed(self, kernel, name):
        attributes = self._event(kernel, name).attributes
        assert "syscall_failed" not in attributes
        assert "errno" not in attributes

    def test_the_event_names_this_host_and_this_process(self, kernel):
        event = self._event(kernel, "record_execve")
        identifiers = {ref.identifier for ref in event.entity_refs}
        assert identifiers == {str(_PIDS["record_execve"]), "contract-host"}

    def test_a_measured_clean_stream_marks_events_healthy(self, kernel):
        """And an unmeasurable one does not: both sides of the flag."""
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES["record_execve"])
            sensor.health()
            (clean,) = sensor.drain_all().events
            assert clean.quality.healthy is True
            kernel.unreadable = frozenset({"drops"})
            kernel.submit(_CASES["record_exit"])
            sensor.health()
            (unmeasured,) = sensor.drain_all().events
            assert unmeasured.quality.healthy is False
        finally:
            sensor.stop()

    def test_known_loss_is_stamped_on_later_events(self, kernel):
        kernel.queue_limit = 1
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES["record_execve"])
            kernel.submit(_CASES["record_exit"])      # dropped by the model
            sensor.drain_all()
            sensor.health()
            kernel.queue_limit = 10
            kernel.submit(_CASES["record_exit"])
            (event,) = sensor.drain_all().events
            assert event.quality.dropped_events == 1
            assert event.quality.healthy is False
        finally:
            sensor.stop()


@on_darwin
class TestRefusalDetailIsBounded(object):
    """The count of refusals is unbounded; the kept detail is not. A
    hostile stream must not be able to grow the sensor's memory by being
    malformed at length."""

    def test_the_count_keeps_going_and_the_detail_stops(self, kernel):
        sensor = kernel.attach()
        try:
            pipe = sensor._pipe
            broken = bytearray(_CASES["record_connect_ipv4"])
            broken[18] = 0x99
            total = pipe.MAX_DECODE_FAILURES * 3
            for _ in range(total):
                kernel.write_raw(bytes(broken))
                sensor.drain_all()
            assert pipe.decode_errors == total
            assert len(pipe.decode_failures) == pipe.MAX_DECODE_FAILURES
        finally:
            sensor.stop()


# ---------------------------------------------------------------------
# ADR-064: stepping over an unsupported record is not scanning.
# ---------------------------------------------------------------------

import struct  # noqa: E402  (kept with the only code that uses it)

_SUBJECT = bytes.fromhex(next(
    c["hex"] for c in json.loads(GOLDEN.read_text())["cases"]
    if c["name"] == "subject32"))


def _frame(event: int, body: bytes, *, declared: int | None = None,
           magic: int = 0xB105, repeated: int | None = None,
           trailer_id: int = 0x13) -> bytes:
    """A record framed the way the kernel frames one, with each of the
    three size statements separately falsifiable."""
    size = 18 + len(body) + 7
    declared = size if declared is None else declared
    repeated = declared if repeated is None else repeated
    header = struct.pack(">BIBHHII", 0x14, declared, 11, event, 0, 1, 0)
    return header + body + struct.pack(">BHI", trailer_id, magic, repeated)


_UNKNOWN = b"\x99"
_CONNECT = _CASES["record_connect_ipv4"]
_CONNECT_PID = _PIDS["record_connect_ipv4"]


@on_darwin
class TestSteppingOverIsNotScanning(object):
    """The property under attack: after a record the parser refuses,
    nothing may be returned that the kernel did not frame as a record,
    and nothing from the refused record may be returned at all."""

    def _drain(self, kernel, data: bytes):
        sensor = kernel.attach()
        try:
            kernel.write_raw(data)
            batch = sensor.drain_all()
            return batch, sensor._pipe.decode_errors, sensor.health()
        finally:
            sensor.stop()

    def test_a_confirmed_frame_is_stepped_over(self, kernel):
        refused = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 9)
        batch, errors, health = self._drain(kernel, refused + _CONNECT)
        assert [o.process.pid for o in batch.observations] == [_CONNECT_PID]
        assert batch.events == [], "the refused record produced an event"
        assert errors == 1
        assert health.attests_completeness is False, (
            "a record was refused and the sensor still attests")

    def test_run_5_reproduced(self, kernel):
        """Two good records, an exec record with a token the parser does
        not know, then the records that mattered. Run 5 returned the
        first two and lost the rest."""
        refused = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 40)
        tail = [_CONNECT] * 12
        batch, errors, _ = self._drain(
            kernel, _CASES["record_posix_spawn"] + _CASES["record_exit"]
            + refused + b"".join(tail))
        assert len(batch.observations) == len(tail)
        assert len(batch.events) == 2
        assert errors == 1

    @pytest.mark.parametrize("label,kwargs", [
        ("wrong magic", {"magic": 0xB106}),
        ("trailer repeats another size", {"repeated": 9999}),
        # Magic and size both right, token id wrong: each of the three
        # parts of the confirmation has to be able to refuse alone.
        ("not a trailer token", {"trailer_id": 0x12}),
    ])
    def test_an_unconfirmed_frame_ends_the_buffer(self, kernel, label,
                                                  kwargs):
        refused = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 9, **kwargs)
        batch, errors, _ = self._drain(kernel, refused + _CONNECT)
        assert batch.observations == [] and batch.events == [], label
        assert errors == 1

    @pytest.mark.parametrize("delta", [-9, -1, 1, 5])
    def test_a_header_that_lies_about_its_size_is_not_followed(
            self, kernel, delta):
        """The declared end lands somewhere that is not this record's
        trailer. Whatever is there, it is not a confirmation."""
        honest = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 9)
        lying = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 9,
                       declared=len(honest) + delta,
                       repeated=len(honest))
        batch, _, health = self._drain(kernel, lying + _CONNECT)
        assert batch.observations == []
        assert health.attests_completeness is False

    def test_a_record_hidden_inside_the_refused_one_is_never_read(
            self, kernel):
        """The steering attempt. A complete, valid connect record naming
        pid 1 sits inside the refused record, after the unknown token --
        where a parser that scanned forward for a header would find it.
        """
        decoy = bytearray(_CONNECT)
        marker = struct.pack(">I", _CONNECT_PID)
        at = bytes(decoy).index(marker)
        decoy[at:at + 4] = struct.pack(">I", 1)
        refused = _frame(23, _SUBJECT + _UNKNOWN + bytes(decoy))
        batch, errors, _ = self._drain(kernel, refused + _CONNECT)
        pids = [o.process.pid for o in batch.observations]
        assert 1 not in pids, "bytes inside a refused record were read"
        assert pids == [_CONNECT_PID]
        assert errors == 1

    def test_the_decoy_is_a_real_record_on_its_own(self, kernel):
        """Negative control: the decoy above parses if presented as a
        record, so the test above fails for the right reason if the
        reader ever looks inside."""
        decoy = bytearray(_CONNECT)
        at = bytes(decoy).index(struct.pack(">I", _CONNECT_PID))
        decoy[at:at + 4] = struct.pack(">I", 1)
        batch, errors, _ = self._drain(kernel, bytes(decoy))
        assert [o.process.pid for o in batch.observations] == [1]
        assert errors == 0

    def test_many_refusals_in_a_row_all_count(self, kernel):
        refused = _frame(23, _SUBJECT + _UNKNOWN + b"\x00" * 4)
        batch, errors, _ = self._drain(kernel, refused * 7 + _CONNECT)
        assert errors == 7
        assert len(batch.observations) == 1

    def test_a_known_token_that_is_malformed_is_not_stepped_over(
            self, kernel):
        """Only an *unknown* token earns the step. A token the parser
        knows and cannot decode means the bytes are wrong, not merely
        unfamiliar, and the buffer ends."""
        bad_data = bytes([0x21, 3, 9, 1])        # AUT_DATA, unit type 9
        refused = _frame(23, _SUBJECT + bad_data + b"\x00" * 8)
        batch, errors, _ = self._drain(kernel, refused + _CONNECT)
        assert batch.observations == []
        assert errors == 1


@on_darwin
class TestTheDataToken(object):
    """AUT_DATA, the token run 5 tripped on. Fixtures are libbsm's."""

    def test_an_exec_record_carrying_data_is_reported(self, kernel):
        sensor = kernel.attach()
        try:
            kernel.submit(_CASES["record_execve_with_data"])
            (event,) = sensor.drain_all().events
            assert event.attributes["pid"] == _PIDS["record_execve_with_data"]
            assert event.attributes["executable"] == "/usr/bin/true"
            assert sensor._pipe.decode_errors == 0
        finally:
            sensor.stop()

    @pytest.mark.parametrize("unit_type,unit_size", [(0, 1), (1, 2), (2, 4),
                                                     (3, 8)])
    @pytest.mark.parametrize("count", [0, 1, 255])
    def test_length_is_units_times_count(self, kernel, unit_type, unit_size,
                                         count):
        from annulon.collectors.bsm.records import parse_record

        token = bytes([0x21, 3, unit_type, count]) + bytes(unit_size * count)
        record, end = parse_record(_frame(1, _SUBJECT + token))
        assert end == 18 + len(_SUBJECT) + len(token) + 7
        assert record.subject.pid == 4242

    @pytest.mark.parametrize("unit_type", [4, 5, 127, 255])
    def test_an_unknown_unit_type_is_refused(self, unit_type):
        from annulon.collectors.bsm.records import (
            BsmParseError, BsmUnsupportedRecord, parse_record,
        )

        token = bytes([0x21, 3, unit_type, 1]) + bytes(8)
        with pytest.raises(BsmParseError) as caught:
            parse_record(_frame(1, _SUBJECT + token))
        assert not isinstance(caught.value, BsmUnsupportedRecord)

    def test_a_count_that_overruns_the_record_is_refused(self):
        from annulon.collectors.bsm.records import BsmParseError, parse_record

        token = bytes([0x21, 3, 3, 255]) + bytes(16)   # claims 2040 bytes
        with pytest.raises(BsmParseError):
            parse_record(_frame(1, _SUBJECT + token))


_TOKENS = {c["name"]: bytes.fromhex(c["hex"])
           for c in json.loads(GOLDEN.read_text())["cases"]
           if c["kind"] == "token"}
_RETURN_OK = _TOKENS["return32_ok"]


@on_darwin
class TestTheExtendedSocketToken(object):
    """The token that carries a socket type and both ends of the flow.

    Mutation testing showed the address-version derivation for this
    token was asserted by nothing: flipping IPv4 and IPv6 in it passed
    every test, because only IPv4 fixtures existed and no test carried
    the token through to an observation. Each case here is libbsm's
    token framed as a connect record.
    """

    def _observe(self, kernel, token_name):
        from annulon.network.contract import AddressFamily

        sensor = kernel.attach()
        try:
            kernel.write_raw(_frame(
                32, _SUBJECT + _TOKENS[token_name] + _RETURN_OK))
            (observation,) = sensor.drain_all().observations
            return observation, AddressFamily
        finally:
            sensor.stop()

    def test_ipv4_stream(self, kernel):
        observation, family = self._observe(kernel, "socket_ex_ipv4")
        assert observation.remote.family is family.IPV4
        assert (observation.remote.address, observation.remote.port) == (
            "198.51.100.3", 9000)
        assert observation.transport is Transport.TCP

    def test_ipv6_stream(self, kernel):
        observation, family = self._observe(kernel, "socket_ex_ipv6")
        assert observation.remote.family is family.IPV6
        assert (observation.remote.address, observation.remote.port) == (
            "2001:db8::feed", 9001)
        assert observation.transport is Transport.TCP

    def test_datagram_is_not_called_tcp(self, kernel):
        observation, _ = self._observe(kernel, "socket_ex_dgram")
        assert observation.transport is Transport.UDP

    @pytest.mark.parametrize("address_type", [0, 1, 8, 15, 17, 32])
    def test_an_address_length_that_is_neither_is_refused(
            self, address_type):
        from annulon.collectors.bsm.records import BsmParseError, parse_record

        token = bytearray(_TOKENS["socket_ex_ipv4"])
        token[5:7] = struct.pack(">H", address_type)
        with pytest.raises(BsmParseError):
            parse_record(_frame(32, _SUBJECT + bytes(token) + _RETURN_OK))


# ---------------------------------------------------------------------
# Connect outcomes. The numbers come from three sources that are not
# this adapter: a kernel measurement, Apple's header, Apple's library.
# ---------------------------------------------------------------------

_RUN6 = REPO / "docs" / "evidence" / "v2-tel-01-refmac-probe-run6-attributed.json"
_ERRNO_HEADER = Path(
    "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform"
    "/Developer/SDKs/MacOSX.sdk/usr/include/bsm/audit_errno.h")

# (BSM number, errno name, outcome). The first generation of this table's
# test used Darwin's numbers -- 61, 60, 65 -- which is what the adapter
# also used, so the test and the code agreed with each other and with
# nothing else. Every row here is checked against something external.
OUTCOME_ROWS = [
    (150, "EINPROGRESS", ConnectionOutcome.PENDING),
    (11, "EAGAIN", ConnectionOutcome.PENDING),
    (146, "ECONNREFUSED", ConnectionOutcome.REFUSED),
    (145, "ETIMEDOUT", ConnectionOutcome.TIMED_OUT),
    (148, "EHOSTUNREACH", ConnectionOutcome.UNREACHABLE),
    (1, "EPERM", ConnectionOutcome.PERMISSION_DENIED),
    (13, "EACCES", ConnectionOutcome.PERMISSION_DENIED),
]


def _connect_with_status(status: int) -> bytes:
    """A connect record whose return token carries ``status``, built
    from libbsm's subject and socket tokens. The return token is one
    status byte and a 32-bit value, as libbsm's own fixtures show."""
    assert _TOKENS["return32_ok"] == bytes([0x27, 0]) + struct.pack(">I", 0)
    returned = bytes([0x27, status]) + struct.pack(">I", 0xFFFFFFFF)
    return _frame(32, _SUBJECT + _TOKENS["sockinet32"] + returned)


@on_darwin
class TestConnectOutcomes(object):

    def _outcome(self, kernel, status):
        sensor = kernel.attach()
        try:
            kernel.write_raw(_connect_with_status(status))
            (observation,) = sensor.drain_all().observations
            return observation
        finally:
            sensor.stop()

    @pytest.mark.parametrize("status,name,expected", OUTCOME_ROWS)
    def test_each_status_maps_to_its_outcome(self, kernel, status, name,
                                             expected):
        observation = self._outcome(kernel, status)
        assert observation.outcome is expected, name
        assert observation.errno == status

    def test_success_carries_no_error(self, kernel):
        observation = self._outcome(kernel, 0)
        assert observation.outcome is ConnectionOutcome.ESTABLISHED
        assert observation.errno is None

    def test_every_other_status_is_an_error_and_never_established(
            self, kernel):
        """All 256 values of the status byte. An unknown failure must
        not read as a successful connection, and must not borrow a
        specific meaning it was not given."""
        known = {row[0] for row in OUTCOME_ROWS} | {0}
        sensor = kernel.attach()
        try:
            for status in range(256):
                if status in known:
                    continue
                kernel.write_raw(_connect_with_status(status))
                (observation,) = sensor.drain_all().observations
                assert observation.outcome is ConnectionOutcome.OTHER_ERROR, (
                    f"status {status} was given a specific meaning")
        finally:
            sensor.stop()

    @pytest.mark.parametrize("darwin_number,name", [
        (61, "ECONNREFUSED"), (60, "ETIMEDOUT"), (65, "EHOSTUNREACH"),
        (36, "EINPROGRESS"), (35, "EAGAIN"), (51, "ENETUNREACH")])
    def test_darwin_numbers_are_not_read_as_their_darwin_meaning(
            self, kernel, darwin_number, name):
        """The defect itself (KF-124). 61 on the wire is BSM's ENODATA,
        not a refused connection."""
        observation = self._outcome(kernel, darwin_number)
        assert observation.outcome is ConnectionOutcome.OTHER_ERROR, name

    def test_the_kernel_measurement_agrees(self):
        """Run 6: a connect to a closed port, and what the kernel wrote."""
        measured = json.loads(_RUN6.read_text())
        refused = measured["questions"]["kf_124_refused_connect_status"]
        assert refused["raw_status_in_record"] == [146]
        assert refused["kernel_writes_bsm_numbering"] is True
        assert set(measured["connect_status_tally"]) == {"146", "150"}
        rows = {row[0]: row[2] for row in OUTCOME_ROWS}
        assert rows[146] is ConnectionOutcome.REFUSED
        assert rows[150] is ConnectionOutcome.PENDING

    @pytest.mark.parametrize("status,name,_expected", OUTCOME_ROWS)
    def test_apples_library_agrees(self, status, name, _expected):
        """libbsm converts each BSM number back to the errno we name."""
        import ctypes
        import ctypes.util
        import errno as errno_module

        lib = ctypes.CDLL(ctypes.util.find_library("bsm"))
        lib.au_bsm_to_errno.argtypes = [ctypes.c_ubyte,
                                        ctypes.POINTER(ctypes.c_int)]
        local = ctypes.c_int(-1)
        assert lib.au_bsm_to_errno(status, ctypes.byref(local)) == 0, name
        assert local.value == getattr(errno_module, name)

    @pytest.mark.parametrize("status,name,_expected", OUTCOME_ROWS)
    def test_apples_header_agrees(self, status, name, _expected):
        if not _ERRNO_HEADER.exists():
            pytest.skip(f"NOT_RUN: {_ERRNO_HEADER} absent on this host")
        import re

        match = re.search(rf"#define\s+BSM_ERRNO_{name}\s+(\d+)",
                          _ERRNO_HEADER.read_text())
        assert match and int(match.group(1)) == status

    def test_network_unreachable_is_left_unmapped_on_purpose(self, kernel):
        """Header and library disagree about ENETUNREACH, and it has not
        been measured. Until it is, the adapter does not claim to know
        it. If this fails because someone mapped 128, the measurement
        that justifies it must be cited here."""
        assert self._outcome(kernel, 128).outcome is (
            ConnectionOutcome.OTHER_ERROR)

    def test_a_connect_with_no_return_token_is_not_called_established(
            self, kernel):
        """No result in the record means no result to report."""
        sensor = kernel.attach()
        try:
            kernel.write_raw(_frame(32, _SUBJECT + _TOKENS["sockinet32"]))
            (observation,) = sensor.drain_all().observations
            assert observation.outcome is ConnectionOutcome.OTHER_ERROR
        finally:
            sensor.stop()
