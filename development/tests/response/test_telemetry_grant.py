"""Who the broker will hand the telemetry descriptor to, and who it won't.

A real broker server on a real Unix socket, with peer credentials read
from the kernel. The descriptor on offer is the read end of a real pipe
standing in for the audit device, which is root-only and so cannot be
opened by this suite; what is under test is the *grant*, not the device.

Denial is explored harder than permission (AGENTS.md): one test shows a
grant, the rest try to get one that should not be given, or to hurt the
broker by asking.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from annulon.response import ipc
from annulon.response.broker import (
    Broker, BrokerConfig, BrokerServer, MAX_TELEMETRY_REQUESTS_PER_MINUTE,
)
from annulon.response.client import (
    BrokerClient, TelemetryGrant, TelemetryRefused,
)
from annulon.response.contract import SCHEMA_VERSION
from annulon.response.policy import BrokerPolicy
from annulon.response.telemetry import TelemetryUnavailable

from .test_descriptor_transport import open_descriptors

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "bsm" / "golden.json"
STREAM = "bsm_audit"


class PipeStream:
    """A telemetry source whose descriptors are read ends of one pipe.

    A test double for ``BsmAuditTelemetry``. It counts what it opened so
    a test can tell 'refused' from 'opened and thrown away'.
    """

    stream_id = STREAM

    def __init__(self) -> None:
        self.read_end, self.write_end = os.pipe()
        self.opened = 0
        self.available = True
        self.explode = False
        self.started = self.stopped = self.maintained = 0

    def start(self) -> bool:
        self.started += 1
        return True

    def stop(self) -> tuple[str, ...]:
        self.stopped += 1
        return ()

    def open_descriptor(self):
        if self.explode:
            raise RuntimeError("a defect, with /secret/path in its text")
        if not self.available:
            raise TelemetryUnavailable("kernel auditing is not provisioned")
        self.opened += 1
        return os.dup(self.read_end), {"local_preselect": True, "requested_classes": 384}

    def maintain(self) -> tuple[str, ...]:
        self.maintained += 1
        return (f"upkeep {self.maintained}",)

    def status(self) -> dict:
        return {"stream": STREAM, "available": self.available}

    def close(self) -> None:
        for fd in (self.read_end, self.write_end):
            try:
                os.close(fd)
            except OSError:
                pass


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


class Harness:
    def __init__(self, tmp_path: Path, *, telemetry_callers=("annulon-core",),
                 caller_uids=None, stream=None, with_stream=True) -> None:
        self.stream = stream or PipeStream()
        self.clock = Clock()
        # The socket path has to fit sun_path (104 bytes on Darwin), and
        # pytest's per-test directory is too deep for that.
        self.directory = Path(tempfile.mkdtemp(prefix="ag"))
        self.config = BrokerConfig(
            host_id="host-alpha", boot_id="boot-7",
            socket_path=str(self.directory / "r" / "b.sock"),
            journal_path=self.directory / "j" / "actions.jsonl",
            caller_uids=caller_uids if caller_uids is not None
            else {os.getuid(): "annulon-core"},
            telemetry_callers=frozenset(telemetry_callers))
        self.broker = Broker(
            self.config,
            BrokerPolicy(authorized_callers=frozenset({"annulon-core"})),
            clock=self.clock,
            telemetry=self.stream if with_stream else None)
        self.server = BrokerServer(self.broker, self.config, sweep_interval=60)
        self.server.start()
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.client = BrokerClient(self.config.socket_path, timeout=3)

    def _serve(self) -> None:
        while not self._stop.is_set():
            self.server.serve_once(timeout=0.05)

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=5)
        self.server.stop()
        self.stream.close()
        shutil.rmtree(self.directory, ignore_errors=True)

    def raw(self, message: dict):
        """Send any message and read the reply as the core would."""
        connection = ipc.connect(self.config.socket_path, timeout=3)
        with connection:
            ipc.write_message(connection, message)
            return ipc.read_message_with_descriptors(connection)


@pytest.fixture
def harness(tmp_path):
    made: list[Harness] = []

    def build(**kwargs) -> Harness:
        made.append(Harness(tmp_path, **kwargs))
        return made[-1]

    yield build
    for item in made:
        item.close()


def request(**changes) -> dict:
    message = {"schema_version": SCHEMA_VERSION,
               "type": "telemetry_descriptor_request", "stream": STREAM}
    message.update(changes)
    return {k: v for k, v in message.items() if v is not ...}


class TestAGrant:
    def test_the_authorized_core_gets_one_read_only_descriptor(self, harness):
        h = harness()
        grant = h.client.request_telemetry_descriptor(STREAM)
        try:
            assert isinstance(grant, TelemetryGrant)
            assert grant.configuration["requested_classes"] == 384
            os.write(h.stream.write_end, b"kernel bytes")
            assert os.read(grant.descriptor, 64) == b"kernel bytes"
            with pytest.raises(OSError):
                os.write(grant.descriptor, b"x")
            assert os.get_inheritable(grant.descriptor) is False
        finally:
            os.close(grant.descriptor)
        assert h.broker.telemetry_granted == 1

    @pytest.mark.skipif(sys.platform != "darwin",
                        reason="the BSM sensor is the Darwin adapter")
    def test_the_sensor_runs_on_the_granted_descriptor(self, harness):
        """The path the product takes: broker -> descriptor -> sensor,
        with the sensor configuring nothing. The bytes are a record
        Apple's own library produced (golden fixture)."""
        from annulon.collectors.bsm.sensor import BsmAuditSensor
        cases = {c["name"]: c for c in json.loads(GOLDEN.read_text())["cases"]}
        record = bytes.fromhex(cases["record_connect_ipv4"]["hex"])
        h = harness()
        grant = h.client.request_telemetry_descriptor(STREAM)
        sensor = BsmAuditSensor(fd=grant.descriptor, configure_pipe=False,
                                host_id="host-alpha")
        try:
            sensor.start()
            os.write(h.stream.write_end, record)
            (observation,) = sensor.drain_all(timeout=1.0).observations
            expect = cases["record_connect_ipv4"]["expect"]
            assert observation.process.pid == expect["pid"] == 4242
            assert str(observation.remote.address) == expect["address"]
            assert observation.remote.port == expect["port"]
            assert sensor.configuration() == {}, (
                "the sensor configured a pipe the broker had already set up")
        finally:
            sensor.stop()
            os.close(grant.descriptor)


class TestWhoIsRefused:
    def refused(self, h, reason):
        opened = h.stream.opened
        with pytest.raises(TelemetryRefused) as info:
            h.client.request_telemetry_descriptor(STREAM)
        assert info.value.reason == reason
        assert h.stream.opened == opened, "a descriptor was opened anyway"
        return info.value

    def test_a_broker_told_nothing_grants_nobody(self, harness):
        self.refused(harness(telemetry_callers=()), "unauthorized_caller")

    def test_a_uid_the_broker_does_not_know(self, harness):
        h = harness(caller_uids={os.getuid() + 1: "annulon-core"})
        self.refused(h, "unauthorized_caller")

    def test_the_right_to_request_containment_is_not_the_right_to_read(self, harness):
        """The caller here is authorized by action policy. That is a
        different list, and it must not leak across."""
        h = harness(telemetry_callers=("some-other-component",))
        assert "annulon-core" in h.broker.policy.authorized_callers
        self.refused(h, "unauthorized_caller")

    def test_naming_the_unknown_caller_in_the_list_does_not_admit_strangers(self, harness):
        h = harness(telemetry_callers=("unknown",),
                    caller_uids={os.getuid() + 1: "annulon-core"})
        self.refused(h, "unauthorized_caller")

    def test_an_identity_claimed_in_the_message_is_not_an_identity(self, harness):
        h = harness(caller_uids={os.getuid() + 1: "annulon-core"})
        for extra in ({"caller": "annulon-core"}, {"uid": os.getuid() + 1},
                      {"requesting_component": "annulon-core"}):
            body, descriptors = h.raw(request(**extra))
            assert body["granted"] is False and descriptors == ()
            assert body["reason"] == "unauthorized_caller"
        assert h.stream.opened == 0

    def test_an_unauthorized_caller_learns_nothing_about_the_stream(self, harness):
        """Same answer whether the stream is up, down, misnamed or the
        request malformed: the refusal must not be an oracle."""
        answers = set()
        for available in (True, False):
            for message in (request(), request(stream="nonsense"),
                            request(extra=1), request(stream=...)):
                h = harness(telemetry_callers=())
                h.stream.available = available
                body, descriptors = h.raw(message)
                assert descriptors == ()
                answers.add(json.dumps(body, sort_keys=True))
                h.close()
        assert len(answers) == 1

    def test_the_stream_is_down(self, harness):
        h = harness()
        h.stream.available = False
        refusal = self.refused(h, "unavailable")
        assert "not provisioned" in refusal.detail

    def test_a_broker_with_no_stream_at_all(self, harness):
        h = harness(with_stream=False)
        body, descriptors = h.raw(request(stream="none"))
        assert body["granted"] is False and body["reason"] == "unavailable"
        assert descriptors == ()
        body, _ = h.raw(request())
        assert body["reason"] == "unknown_stream"

    def test_a_defect_in_the_stream_is_a_refusal_and_does_not_leak_its_text(self, harness):
        h = harness()
        h.stream.explode = True
        with pytest.raises(TelemetryRefused) as info:
            h.client.request_telemetry_descriptor(STREAM)
        assert info.value.reason == "unavailable"
        assert "secret" not in str(info.value)
        h.stream.explode = False
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)

    @pytest.mark.parametrize("stream", ["", "BSM_AUDIT", "bsm_audit ", "none",
                                        "../bsm_audit", "bsm_audit\x00",
                                        None, 1, True, ["bsm_audit"],
                                        {"name": "bsm_audit"}])
    def test_any_other_stream_name(self, harness, stream):
        h = harness()
        body, descriptors = h.raw(request(stream=stream))
        assert body["granted"] is False and descriptors == ()
        assert body["reason"] == "unknown_stream"
        assert h.stream.opened == 0

    @pytest.mark.parametrize("change", [
        {"extra": 1}, {"request": {}}, {"stream": ...},
        {"path": "/dev/auditpipe"}, {"flags": 2}, {"count": 64},
    ])
    def test_a_request_with_anything_but_the_three_fields(self, harness, change):
        h = harness()
        body, descriptors = h.raw(request(**change))
        assert body["granted"] is False and descriptors == ()
        assert body["reason"] == "malformed_request"
        assert h.stream.opened == 0

    @pytest.mark.parametrize("version", [None, 0, SCHEMA_VERSION + 1, "1",
                                         -1, True])
    def test_another_schema_version(self, harness, version):
        h = harness()
        body, descriptors = h.raw(request(schema_version=version))
        assert descriptors == () and h.stream.opened == 0
        assert body.get("granted") is not True


class TestTheSchemaVersionIsAnInteger:
    """KF-128. JSON ``true`` equals 1 in Python and was accepted as
    schema version 1, on every message type."""

    @pytest.mark.parametrize("kind", ["status_request", "action_request",
                                      "telemetry_descriptor_request"])
    @pytest.mark.parametrize("version", [True, 1.0, "1", [1]])
    def test_nothing_merely_equal_to_it_is_accepted(self, harness, kind, version):
        h = harness()
        message = {"schema_version": version, "type": kind}
        if kind == "telemetry_descriptor_request":
            message["stream"] = STREAM
        body, descriptors = h.raw(message)
        assert descriptors == () and h.stream.opened == 0
        assert body.get("type") != "status"
        assert "schema version" in body.get("detail", "")


class TestTheRateLimit:
    def test_the_limit_holds_and_then_recovers(self, harness):
        h = harness()
        for _ in range(MAX_TELEMETRY_REQUESTS_PER_MINUTE):
            os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        with pytest.raises(TelemetryRefused) as info:
            h.client.request_telemetry_descriptor(STREAM)
        assert info.value.reason == "rate_limited"
        assert h.stream.opened == MAX_TELEMETRY_REQUESTS_PER_MINUTE
        h.clock.now += timedelta(seconds=59)
        with pytest.raises(TelemetryRefused):
            h.client.request_telemetry_descriptor(STREAM)
        h.clock.now += timedelta(seconds=2)
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)

    def test_the_window_is_exactly_one_minute(self, harness):
        """A request made exactly sixty seconds ago still counts; one
        microsecond more and it does not."""
        h = harness()
        for _ in range(MAX_TELEMETRY_REQUESTS_PER_MINUTE):
            os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        h.clock.now += timedelta(seconds=60)
        with pytest.raises(TelemetryRefused) as info:
            h.client.request_telemetry_descriptor(STREAM)
        assert info.value.reason == "rate_limited"
        h.clock.now += timedelta(microseconds=1)
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)

    def test_a_stream_that_is_down_is_not_a_free_retry_loop(self, harness):
        h = harness()
        h.stream.available = False
        reasons = []
        for _ in range(MAX_TELEMETRY_REQUESTS_PER_MINUTE + 3):
            with pytest.raises(TelemetryRefused) as info:
                h.client.request_telemetry_descriptor(STREAM)
            reasons.append(info.value.reason)
        assert reasons[:MAX_TELEMETRY_REQUESTS_PER_MINUTE] == \
            ["unavailable"] * MAX_TELEMETRY_REQUESTS_PER_MINUTE
        assert set(reasons[MAX_TELEMETRY_REQUESTS_PER_MINUTE:]) == {"rate_limited"}

    def test_refused_strangers_do_not_use_up_the_cores_allowance(self, harness):
        h = harness()
        stranger = Broker.handle_with_descriptor
        for _ in range(50):
            body, fd = stranger(h.broker, request(), caller="unknown")
            assert fd is None and body["reason"] == "unauthorized_caller"
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)


class TestTheBrokerIsNotHurtByBeingAsked:
    def test_the_broker_keeps_no_descriptor_per_grant(self, harness):
        h = harness()
        h.config.max_telemetry_requests_per_minute = 10_000
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        before = open_descriptors()
        for _ in range(300):
            os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        assert open_descriptors() == before
        assert h.stream.opened == 301

    def test_a_caller_that_hangs_up_before_the_reply(self, harness):
        h = harness()
        h.config.max_telemetry_requests_per_minute = 10_000
        before = open_descriptors()
        for _ in range(100):
            # The listen backlog is bounded on purpose, so a burst can be
            # refused at connect. That is the bound working; wait for room.
            for _attempt in range(200):
                try:
                    connection = ipc.connect(h.config.socket_path, timeout=3)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.01)
            else:
                pytest.fail("the broker stopped accepting connections")
            ipc.write_message(connection, request())
            connection.close()
        # One real round trip drains the queue behind the abandoned ones.
        os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        assert open_descriptors() == before

    def test_a_caller_pushing_descriptors_at_the_broker(self, harness):
        """KF-127. A caller attaches the most descriptors a message can
        carry, over and over. The broker must end with the table it
        started with, and must still serve."""
        h = harness()
        junk_read, junk_write = os.pipe()
        try:
            before = open_descriptors()
            for _ in range(200):
                connection = ipc.connect(h.config.socket_path, timeout=3)
                with connection:
                    body = json.dumps(request()).encode()
                    socket.send_fds(connection,
                                    [struct.pack("!I", len(body)) + body],
                                    [junk_read] * 250)
                    reply, descriptors = ipc.read_message_with_descriptors(
                        connection)
                assert descriptors == ()
                assert reply.get("granted") is not True
                assert "DescriptorError" in reply.get("detail", "")
            assert open_descriptors() == before
            assert h.stream.opened == 0
            os.close(h.client.request_telemetry_descriptor(STREAM).descriptor)
        finally:
            os.close(junk_read)
            os.close(junk_write)

    def test_the_in_process_entry_point_cannot_be_made_to_open_one(self, harness):
        h = harness()
        body = h.broker.handle(request(), caller="annulon-core")
        assert body["granted"] is False
        assert body["reason"] == "no_descriptor_transport"
        assert h.stream.opened == 0

    def test_other_messages_never_come_back_with_a_descriptor(self, harness):
        h = harness()
        for message in ({"schema_version": SCHEMA_VERSION,
                         "type": "status_request"},
                        {"schema_version": SCHEMA_VERSION,
                         "type": "action_request", "request": {}},
                        {"type": "nonsense"}, {}):
            _, descriptors = h.raw(message)
            assert descriptors == ()
        assert h.stream.opened == 0

    def test_status_names_the_stream_and_nothing_more(self, harness):
        h = harness()
        status = h.client.status()
        assert status["telemetry_stream"] == STREAM
        assert not any("trail" in key or "sweep" in key for key in status)


class TestTheConfigurationReportIsMadePlain:
    """Whatever the stream reports about the pipe goes into a response.
    It is reduced to bounded JSON so nothing in it can make the response
    unsendable or large."""

    def test_scalars_and_none_pass_through(self):
        from annulon.response.broker import _plain
        assert _plain({"a": None, "b": True, "c": 7, "d": "x"}) == {
            "a": None, "b": True, "c": 7, "d": "x"}

    def test_lists_and_tuples_become_lists(self):
        from annulon.response.broker import _plain
        assert _plain({"a": (1, 2), "b": [3, "y"]}) == {"a": [1, 2],
                                                        "b": [3, "y"]}

    def test_depth_is_cut_at_three_levels_and_not_before(self):
        from annulon.response.broker import _plain
        assert _plain({"1": {"2": {"3": "kept"}}}) == {
            "1": {"2": {"3": "kept"}}}
        assert _plain({"1": {"2": {"3": {"4": "dropped"}}}}) == {
            "1": {"2": {"3": {"4": None}}}}

    def test_long_and_strange_values_are_bounded(self):
        from annulon.response.broker import _plain
        out = _plain({"s": "z" * 500, "o": object(), "k" * 200: 1,
                      "many": list(range(100))})
        assert len(out["s"]) == 128
        assert isinstance(out["o"], str) and len(out["o"]) <= 128
        assert max(len(key) for key in out) == 64
        assert len(out["many"]) == 32
        json.dumps(out)


class TestTheCoreDoesNotTrustWhatArrives:
    """The client side, against a 'broker' that misbehaves."""

    def serve_once(self, tmp_path, reply, descriptors):
        self._directory = tempfile.mkdtemp(prefix="ag")
        path = str(Path(self._directory) / "fake.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(1)

        def run():
            connection, _ = listener.accept()
            with connection:
                ipc.read_message(connection)
                body = json.dumps(reply).encode()
                data = struct.pack("!I", len(body)) + body
                if descriptors:
                    socket.send_fds(connection, [data], descriptors)
                else:
                    connection.sendall(data)
            listener.close()
            shutil.rmtree(self._directory, ignore_errors=True)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return path, thread

    GRANT = {"schema_version": SCHEMA_VERSION, "granted": True,
             "type": "telemetry_descriptor_response", "stream": STREAM,
             "reason": "granted", "configuration": {}}

    def attempt(self, tmp_path, reply, descriptors, reason):
        before = open_descriptors()
        path, thread = self.serve_once(tmp_path, reply, descriptors)
        with pytest.raises(TelemetryRefused) as info:
            BrokerClient(path, timeout=3).request_telemetry_descriptor(STREAM)
        thread.join(timeout=5)
        assert info.value.reason == reason
        assert open_descriptors() == before, "the core kept a descriptor"

    def test_a_writable_descriptor_is_refused(self, tmp_path):
        read_end, write_end = os.pipe()
        try:
            self.attempt(tmp_path, self.GRANT, [write_end],
                         "descriptor_not_read_only")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_a_read_write_descriptor_is_refused(self, tmp_path):
        fd = os.open(tmp_path / "rw", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            self.attempt(tmp_path, self.GRANT, [fd], "descriptor_not_read_only")
        finally:
            os.close(fd)

    def test_a_grant_with_no_descriptor(self, tmp_path):
        self.attempt(tmp_path, self.GRANT, [], "no_descriptor")

    def test_a_descriptor_with_a_refusal_is_closed(self, tmp_path):
        read_end, write_end = os.pipe()
        try:
            self.attempt(tmp_path, dict(self.GRANT, granted=False,
                                        reason="unavailable"),
                         [read_end], "unavailable")
        finally:
            os.close(read_end)
            os.close(write_end)

    @pytest.mark.parametrize("granted", [1, "true", "yes", [True], None])
    def test_only_the_boolean_true_is_a_grant(self, tmp_path, granted):
        read_end, write_end = os.pipe()
        try:
            before = open_descriptors()
            path, thread = self.serve_once(
                tmp_path, dict(self.GRANT, granted=granted), [read_end])
            with pytest.raises(TelemetryRefused):
                BrokerClient(path, timeout=3).request_telemetry_descriptor(STREAM)
            thread.join(timeout=5)
            assert open_descriptors() == before
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_a_grant_for_a_different_stream(self, tmp_path):
        read_end, write_end = os.pipe()
        try:
            self.attempt(tmp_path, dict(self.GRANT, stream="other"),
                         [read_end], "wrong_stream")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_a_response_of_the_wrong_type(self, tmp_path):
        read_end, write_end = os.pipe()
        try:
            self.attempt(tmp_path, dict(self.GRANT, type="action_response"),
                         [read_end], "unexpected_response")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_a_grant_whose_schema_version_is_only_equal_to_ours(self, tmp_path):
        read_end, write_end = os.pipe()
        try:
            self.attempt(tmp_path, dict(self.GRANT, schema_version=True),
                         [read_end], "unexpected_response")
        finally:
            os.close(read_end)
            os.close(write_end)

    def test_no_broker_at_all(self, tmp_path):
        with pytest.raises(TelemetryRefused) as info:
            BrokerClient(str(tmp_path / "absent.sock")
                         ).request_telemetry_descriptor(STREAM)
        assert info.value.reason == "broker_unreachable"


class TestLifecycle:
    def test_the_stream_is_started_with_the_server_and_stopped_with_it(self, harness):
        h = harness()
        assert h.stream.started == 1 and h.stream.stopped == 0
        h.close()
        assert h.stream.stopped == 1

    def test_a_stream_that_cannot_start_does_not_stop_containment(self, tmp_path):
        class Broken(PipeStream):
            def start(self):
                raise RuntimeError("cannot provision")

        h = Harness(tmp_path, stream=Broken())
        try:
            assert h.client.status()["type"] == "status"
        finally:
            h.close()

    def test_a_stop_request_ends_serving_without_touching_the_lock(self, harness):
        """What the signal handler does. It must work while the broker's
        lock is held -- that is the situation a handler interrupts."""
        h = harness()
        h._stop.set()
        h.thread.join(timeout=5)
        finished = threading.Event()

        def serve():
            h.server.serve_forever()
            finished.set()

        with h.broker._lock:
            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            h.server.request_stop()
            assert finished.wait(timeout=5), "serving did not end"
            assert h.stream.stopped == 0, "teardown ran inside the handler"

    @pytest.mark.skipif(sys.platform != "darwin" or os.geteuid() == 0,
                        reason="needs Darwin and an unprivileged user")
    def test_the_real_broker_process_exits_cleanly_on_sigterm(self):
        """The CLI as a separate process, asked for kernel telemetry it
        cannot have as this user. It must come up, say why telemetry is
        unavailable, and exit 0 on SIGTERM having changed nothing."""
        import signal
        import subprocess
        work = Path(tempfile.mkdtemp(prefix="ag"))
        try:
            config = work / "broker.json"
            config.write_text(json.dumps({
                "socket_path": str(work / "s" / "b.sock"),
                "journal_path": str(work / "j" / "a.jsonl"),
                "caller_uids": {str(os.getuid()): "annulon-core"},
                "backend": "unavailable", "require_privilege": False,
                "telemetry": {"stream": "bsm_audit",
                              "state_dir": str(work / "audit"),
                              "callers": ["annulon-core"]}}))
            source = Path(__file__).resolve().parents[2] / "src"
            process = subprocess.Popen(
                [sys.executable, "-m", "annulon.cli.broker", "--config",
                 str(config)], stderr=subprocess.PIPE, text=True,
                env=dict(os.environ, PYTHONPATH=str(source)))
            client = BrokerClient(str(work / "s" / "b.sock"), timeout=3)
            for _ in range(100):
                if client.status() is not None:
                    break
                time.sleep(0.05)
            with pytest.raises(TelemetryRefused) as info:
                client.request_telemetry_descriptor(STREAM)
            assert info.value.reason == "unavailable"
            assert "cannot be read" in info.value.detail
            process.send_signal(signal.SIGTERM)
            _, errors = process.communicate(timeout=15)
            assert process.returncode == 0, errors[-400:]
            assert '"available": false' in errors
            assert "NOT RESTORED" not in errors
            assert os.listdir(work / "audit") == []
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_the_sweeper_keeps_running_and_does_the_streams_upkeep(self, tmp_path):
        """The sweeper is what expires restrictions, rotates the trail and
        re-selects processes. It must run every interval, not once."""
        stream = PipeStream()
        directory = Path(tempfile.mkdtemp(prefix="ag"))
        config = BrokerConfig(
            host_id="h", boot_id="b", socket_path=str(directory / "b.sock"),
            journal_path=directory / "j" / "a.jsonl")
        server = BrokerServer(Broker(config, BrokerPolicy(), telemetry=stream),
                              config, sweep_interval=0.02)
        server.start()
        try:
            deadline = time.monotonic() + 5
            while stream.maintained < 5 and time.monotonic() < deadline:
                time.sleep(0.01)
            assert stream.maintained >= 5, "the sweeper stopped sweeping"
            assert list(server.telemetry_notes)[:2] == ["upkeep 1", "upkeep 2"]
        finally:
            server.stop()
            stream.close()
            shutil.rmtree(directory, ignore_errors=True)
        settled = stream.maintained
        time.sleep(0.1)
        assert stream.maintained == settled, "the sweeper outlived stop()"

    def test_a_server_that_never_started_restores_nothing(self, tmp_path):
        stream = PipeStream()
        config = BrokerConfig(
            host_id="h", boot_id="b",
            socket_path=str(tmp_path / "b.sock"),
            journal_path=tmp_path / "j" / "a.jsonl")
        server = BrokerServer(Broker(config, BrokerPolicy(), telemetry=stream),
                              config)
        server.stop()
        assert stream.stopped == 0
        stream.close()
