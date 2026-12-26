"""Loss counters relayed by the broker (ADR-067): who may ask, and what
the broker refuses to vouch for.

A core reading a broker-supplied descriptor cannot see the kernel's loss
counters. The danger is one-directional: an answer that is too *low* --
zeros for "unknown", a malformed number passed along, a counter from
another stream -- lets the core attest a complete observation over a
window with a hole in it. So every test here tries to obtain a number
that should not be given, or to get "unknown" rendered as a count.

A real broker server on a real Unix socket with kernel peer
credentials; the stream is a test double (``CountingStream``).
"""

from __future__ import annotations

import os
from datetime import timedelta

import pytest

from annulon.response import ipc
from annulon.response.broker import (
    MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE, MAX_TELEMETRY_COUNTERS,
    MAX_TELEMETRY_REQUESTS_PER_MINUTE,
)
from annulon.response.client import TelemetryRefused
from annulon.response.contract import SCHEMA_VERSION
from annulon.response.telemetry import (
    TelemetryUnavailable, UnavailableTelemetry,
)

from .test_telemetry_grant import Harness, PipeStream, STREAM

GOOD = {"overrun": 3, "commit_overrun": 0, "dropped": 12}


class CountingStream(PipeStream):
    def __init__(self) -> None:
        super().__init__()
        self.answer: object = dict(GOOD)
        self.asked = 0
        self.fail: BaseException | None = None

    def counters(self):
        self.asked += 1
        if self.fail is not None:
            raise self.fail
        return self.answer


@pytest.fixture
def harness(tmp_path):
    made: list[Harness] = []

    def build(**kwargs) -> Harness:
        kwargs.setdefault("stream", CountingStream())
        made.append(Harness(tmp_path, **kwargs))
        return made[-1]

    yield build
    for item in made:
        item.close()


@pytest.fixture
def impostor():
    """Something that is not the broker, listening where the broker
    should be, speaking the real framing and answering with whatever a
    test gives it. Real sockets, so nothing shared with the client is
    patched -- patching ``ipc.read_message`` also changed what a real
    broker thread read, and made one of these tests fail one run in
    several."""
    import shutil
    import socket
    import tempfile
    import threading
    from pathlib import Path
    from annulon.response.client import BrokerClient

    directory = Path(tempfile.mkdtemp(prefix="ag"))
    stop = threading.Event()
    threads: list[threading.Thread] = []
    listeners: list[socket.socket] = []

    def build(body) -> BrokerClient:
        path = str(directory / f"i{len(listeners)}.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(4)
        listener.settimeout(0.05)
        listeners.append(listener)

        def serve() -> None:
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except OSError:
                    continue
                with connection:
                    connection.settimeout(3)
                    try:
                        ipc.read_message(connection)
                        if body is not None:
                            ipc.write_message(connection, body)
                    except (OSError, ipc.IpcError):
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return BrokerClient(path, timeout=3)

    yield build
    stop.set()
    for thread in threads:
        thread.join(timeout=5)
    for listener in listeners:
        listener.close()
    shutil.rmtree(directory, ignore_errors=True)


def ask(**changes) -> dict:
    message = {"schema_version": SCHEMA_VERSION,
               "type": "telemetry_counters_request", "stream": STREAM}
    message.update(changes)
    return {k: v for k, v in message.items() if v is not ...}


def test_the_authorized_core_gets_the_streams_counters(harness):
    h = harness()
    assert h.client.request_telemetry_counters(STREAM) == GOOD
    body, descriptors = h.raw(ask())
    assert tuple(descriptors) == ()
    assert body == {"schema_version": SCHEMA_VERSION,
                    "type": "telemetry_counters_response", "granted": True,
                    "reason": "granted", "stream": STREAM, "counters": GOOD}


def test_the_answer_is_a_copy(harness):
    h = harness()
    body = h.broker.handle(ask(), caller="annulon-core")
    body["counters"]["overrun"] = 999
    assert h.stream.answer == GOOD


def test_an_empty_answer_is_an_answer(harness):
    """A stream whose holder reads its own counters returns nothing."""
    h = harness()
    h.stream.answer = {}
    assert h.client.request_telemetry_counters(STREAM) == {}


class TestWhoMayAsk:
    @pytest.mark.parametrize("config", [
        {"telemetry_callers": ()},                       # known, not entitled
        {"caller_uids": {}},                             # not known at all
        {"caller_uids": {os.getuid() + 1: "annulon-core"}},
    ])
    def test_a_caller_without_the_right_learns_nothing(self, harness, config):
        h = harness(**config)
        h.stream.answer = {"overrun": 41}
        for message in (ask(), ask(stream="other"), ask(extra=1),
                        ask(stream=...)):
            body, _ = h.raw(message)
            assert body["granted"] is False
            assert body["reason"] == "unauthorized_caller"
            assert body["type"] == "telemetry_counters_response"
            assert "counters" not in body and "41" not in repr(body)
        assert h.stream.asked == 0
        with pytest.raises(TelemetryRefused) as caught:
            h.client.request_telemetry_counters(STREAM)
        assert caught.value.reason == "unauthorized_caller"

    def test_the_stream_is_not_consulted_for_a_refused_caller(self, harness):
        h = harness(telemetry_callers=())
        h.stream.fail = RuntimeError("must not be reached")
        body, _ = h.raw(ask())
        assert body["reason"] == "unauthorized_caller"
        assert h.stream.asked == 0


class TestTheRequest:
    @pytest.mark.parametrize("message", [
        ask(extra="x"), ask(stream=...), ask(counters={"overrun": 0}),
        ask(request={}),
    ])
    def test_unexpected_or_missing_fields_are_malformed(self, harness, message):
        h = harness()
        body, _ = h.raw(message)
        assert body["granted"] is False
        assert body["reason"] == "malformed_request"
        assert h.stream.asked == 0

    @pytest.mark.parametrize("stream", ["", "bsm", STREAM.upper(), STREAM + " ",
                                        "tracefs_network", None, 1, True,
                                        [STREAM], {"s": STREAM}])
    def test_another_streams_name_is_refused(self, harness, stream):
        h = harness()
        body, _ = h.raw(ask(stream=stream))
        assert body["granted"] is False and body["reason"] == "unknown_stream"
        assert h.stream.asked == 0

    @pytest.mark.parametrize("version", [True, 1.0, "1", None,
                                         SCHEMA_VERSION + 1, 0])
    def test_a_schema_version_that_is_not_the_integer_is_refused(
            self, harness, version):
        h = harness()
        body, _ = h.raw(ask(schema_version=version))
        assert body.get("granted") is not True
        assert h.stream.asked == 0


class TestWhatTheBrokerWillNotVouchFor:
    @pytest.mark.parametrize("answer", [
        None, [], "overrun: 0", 0, (("overrun", 0),),
        {"overrun": True}, {"overrun": False}, {"overrun": 1.0},
        {"overrun": "0"}, {"overrun": None}, {"overrun": -1},
        {"overrun": 1 << 63}, {"overrun": [0]}, {1: 0}, {"": 0},
        {"k" * 65: 0}, {None: 0},
        {f"c{i}": 0 for i in range(MAX_TELEMETRY_COUNTERS + 1)},
        {"overrun": 0, "dropped": -5},
    ])
    def test_an_answer_that_is_not_counts_is_unknown(self, harness, answer):
        h = harness()
        h.stream.answer = answer
        body, _ = h.raw(ask())
        assert body["granted"] is False and body["reason"] == "unavailable"
        assert "counters" not in body
        with pytest.raises(TelemetryRefused):
            h.client.request_telemetry_counters(STREAM)

    @pytest.mark.parametrize("answer", [
        {"overrun": (1 << 63) - 1},
        {f"c{i}": i for i in range(MAX_TELEMETRY_COUNTERS)},
        {"k" * 64: 0},
    ])
    def test_the_bounds_are_inclusive(self, harness, answer):
        h = harness()
        h.stream.answer = answer
        assert h.client.request_telemetry_counters(STREAM) == answer

    def test_a_stream_that_cannot_read_them_is_unavailable(self, harness):
        h = harness()
        h.stream.fail = TelemetryUnavailable("the counters could not be read")
        body, _ = h.raw(ask())
        assert body["granted"] is False and body["reason"] == "unavailable"
        assert body["detail"] == "the counters could not be read"

    def test_a_defect_in_the_stream_does_not_leak_or_crash(self, harness):
        h = harness()
        h.stream.fail = RuntimeError("a defect, with /secret/path in it")
        body, _ = h.raw(ask())
        assert body["granted"] is False and body["reason"] == "unavailable"
        assert "/secret/path" not in repr(body)
        assert "RuntimeError" in body["detail"]
        h.stream.fail = None
        assert h.client.request_telemetry_counters(STREAM) == GOOD

    def test_a_broker_with_no_stream_refuses(self, harness):
        h = harness(with_stream=False)
        for name in (STREAM, "none"):
            with pytest.raises(TelemetryRefused):
                h.client.request_telemetry_counters(name)
        with pytest.raises(TelemetryUnavailable):
            UnavailableTelemetry().counters()

    def test_a_long_detail_is_cut(self, harness):
        h = harness()
        h.stream.fail = TelemetryUnavailable("x" * 5000)
        body, _ = h.raw(ask())
        assert len(body["detail"]) == 256


class TestTheRateLimit:
    def test_the_limit_is_exact_and_refusals_do_not_reach_the_stream(
            self, harness):
        h = harness()
        limit = MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE
        for _ in range(limit):
            assert h.broker.handle(ask(), caller="annulon-core")["granted"]
        refused = h.broker.handle(ask(), caller="annulon-core")
        assert refused["granted"] is False
        assert refused["reason"] == "rate_limited"
        assert h.stream.asked == limit

    def test_the_window_slides(self, harness):
        h = harness()
        limit = MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE
        for _ in range(limit):
            h.broker.handle(ask(), caller="annulon-core")
        h.clock.now += timedelta(seconds=59)
        assert h.broker.handle(ask(), caller="annulon-core")["granted"] is False
        h.clock.now += timedelta(seconds=2)
        assert h.broker.handle(ask(), caller="annulon-core")["granted"] is True

    def test_a_request_exactly_a_minute_old_still_counts(self, harness):
        """The boundary, pinned. ``<`` keeps a request made exactly 60 s
        ago inside the window; changing that loosens the limit by one
        request per minute, and should be a decision, not an accident."""
        h = harness()
        for _ in range(MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE):
            h.broker.handle(ask(), caller="annulon-core")
        h.clock.now += timedelta(minutes=1)
        assert h.broker.handle(ask(), caller="annulon-core")["reason"] \
            == "rate_limited"
        h.clock.now += timedelta(microseconds=1)
        assert h.broker.handle(ask(), caller="annulon-core")["granted"] is True

    def test_a_failing_stream_still_counts_against_the_limit(self, harness):
        h = harness()
        h.stream.fail = TelemetryUnavailable("down")
        for _ in range(MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE):
            h.broker.handle(ask(), caller="annulon-core")
        h.stream.fail = None
        assert h.broker.handle(
            ask(), caller="annulon-core")["reason"] == "rate_limited"

    def test_counter_requests_do_not_spend_the_descriptor_allowance(
            self, harness):
        """Two budgets. Asking for counters every turn must not lock the
        core out of a descriptor after a restart, and the reverse."""
        h = harness()
        for _ in range(MAX_TELEMETRY_REQUESTS_PER_MINUTE + 5):
            assert h.broker.handle(ask(), caller="annulon-core")["granted"]
        grant = h.client.request_telemetry_descriptor(STREAM)
        os.close(grant.descriptor)
        for _ in range(MAX_TELEMETRY_REQUESTS_PER_MINUTE):
            h.raw({"schema_version": SCHEMA_VERSION,
                   "type": "telemetry_descriptor_request", "stream": STREAM})
        assert h.client.request_telemetry_counters(STREAM) == GOOD

    def test_one_callers_requests_do_not_spend_anothers(self, harness):
        h = harness(telemetry_callers=("annulon-core", "second"))
        for _ in range(MAX_TELEMETRY_COUNTER_REQUESTS_PER_MINUTE):
            h.broker.handle(ask(), caller="annulon-core")
        assert h.broker.handle(ask(), caller="second")["granted"] is True


class TestTheClientBelievesOnlyAWellFormedGrant:
    """The client is the core's side. A broker that answers wrongly --
    or something else listening on the socket -- must come out as
    'unknown', never as numbers."""

    def _client_against(self, impostor, body):
        return impostor(body)

    @pytest.mark.parametrize("change,reason", [
        ({"type": "telemetry_descriptor_response"}, "unexpected_response"),
        ({"type": "status"}, "unexpected_response"),
        ({"schema_version": True}, "unexpected_response"),
        ({"schema_version": SCHEMA_VERSION + 1}, "unexpected_response"),
        ({"schema_version": str(SCHEMA_VERSION)}, "unexpected_response"),
        ({"granted": 1}, "refused"),
        ({"granted": "true"}, "refused"),
        ({"granted": None, "reason": "unavailable"}, "unavailable"),
        ({"stream": "another"}, "wrong_stream"),
        ({"stream": None}, "wrong_stream"),
        ({"counters": None}, "bad_counters"),
        ({"counters": [1, 2, 3]}, "bad_counters"),
        ({"counters": {"overrun": True}}, "bad_counters"),
        ({"counters": {"overrun": -1}}, "bad_counters"),
        ({"counters": {"overrun": "3"}}, "bad_counters"),
        ({"counters": {"overrun": 1.5}}, "bad_counters"),
    ])
    def test_a_wrong_answer_is_a_refusal(self, impostor, change, reason):
        body = {"schema_version": SCHEMA_VERSION,
                "type": "telemetry_counters_response", "granted": True,
                "reason": "granted", "stream": STREAM, "counters": dict(GOOD)}
        body.update(change)
        client = self._client_against(impostor, body)
        with pytest.raises(TelemetryRefused) as caught:
            client.request_telemetry_counters(STREAM)
        assert caught.value.reason == reason

    def test_a_well_formed_answer_from_the_same_listener_is_believed(
            self, impostor):
        """The control for every case above: the listener is not what
        makes them fail."""
        client = impostor({
            "schema_version": SCHEMA_VERSION,
            "type": "telemetry_counters_response", "granted": True,
            "reason": "granted", "stream": STREAM, "counters": dict(GOOD)})
        assert client.request_telemetry_counters(STREAM) == GOOD

    def test_a_refusal_with_a_non_text_reason_is_still_a_refusal(
            self, impostor):
        client = self._client_against(impostor, {
            "schema_version": SCHEMA_VERSION,
            "type": "telemetry_counters_response", "granted": False,
            "reason": {"x": 1}, "detail": ["y"]})
        with pytest.raises(TelemetryRefused) as caught:
            client.request_telemetry_counters(STREAM)
        assert caught.value.reason == "refused" and caught.value.detail == ""

    @pytest.mark.parametrize("reason,expected", [
        ("granted", "refused"), ("unavailable", "unavailable"),
        (None, "refused"), (7, "refused")])
    def test_a_descriptor_refusal_never_reads_granted(self, impostor,
                                                      reason, expected):
        """The same rule on the descriptor request: a body that is not a
        grant cannot put the word into the refusal."""
        client = impostor({
            "schema_version": SCHEMA_VERSION,
            "type": "telemetry_descriptor_response", "granted": False,
            "reason": reason, "detail": "d"})
        with pytest.raises(TelemetryRefused) as caught:
            client.request_telemetry_descriptor(STREAM)
        assert caught.value.reason == expected

    def test_no_broker_is_unreachable_not_zero(self, tmp_path):
        from annulon.response.client import BrokerClient
        client = BrokerClient(str(tmp_path / "absent.sock"), timeout=1)
        with pytest.raises(TelemetryRefused) as caught:
            client.request_telemetry_counters(STREAM)
        assert caught.value.reason == "broker_unreachable"

    def test_a_broker_that_hangs_up_is_no_answer(self, impostor):
        client = impostor(None)             # accepts, reads, closes
        with pytest.raises(TelemetryRefused) as caught:
            client.request_telemetry_counters(STREAM)
        assert caught.value.reason == "no_answer"
