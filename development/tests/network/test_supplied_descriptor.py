"""The network sensor on a descriptor it did not open (ADR-067).

In this mode the sensor must do two things it never had to before:
touch nothing under tracefs, and treat the kernel's loss counters as
*unknown* whenever the party it has to ask does not give a clean answer.
The second is where the risk is. Unknown loss rendered as zero lets the
agent attest a complete observation, and every supported finding rests
on that attestation.

The descriptor here is the read end of a pipe: read-only, as the
broker's is. What tracefs itself delivers through such a descriptor is
the lab run's claim, not this suite's.
"""

from __future__ import annotations

import fcntl
import os
import time

import pytest

from annulon.network.liveness import (
    LivenessResult, NetworkLivenessMonitor, NetworkLivenessReceipt,
    network_collection_health,
)
from annulon.network.tracefs import (
    LossCounters, TracefsNetworkSensor, TracefsUnavailable,
)

LINE = ("          python3-4242    [001] ..... 100.000001: "
        "inet_sock_set_state: family=AF_INET protocol=IPPROTO_TCP "
        "sport=40000 dport=443 saddr=10.0.0.5 daddr=10.0.0.9 "
        "saddrv6=::ffff:10.0.0.5 daddrv6=::ffff:10.0.0.9 "
        "oldstate=TCP_CLOSE newstate=TCP_SYN_SENT\n")


@pytest.fixture
def pipe():
    read_end, write_end = os.pipe()
    state = {"read": read_end, "write": write_end}
    yield state
    for fd in state.values():
        try:
            os.close(fd)
        except OSError:
            pass


def sensor_on(pipe, loss=lambda: (0, 0, 0), **kwargs) -> TracefsNetworkSensor:
    return TracefsNetworkSensor(descriptor=pipe["read"], kernel_loss=loss,
                                **kwargs)


def drain_until(sensor, count=1, timeout=3.0):
    events, end = [], time.monotonic() + timeout
    while len(events) < count and time.monotonic() < end:
        events += sensor.drain()
        time.sleep(0.02)
    return events


# -- construction ------------------------------------------------------------

@pytest.mark.parametrize("descriptor", [-1, True, False, "3", 3.0, [3]])
def test_a_descriptor_that_is_not_a_descriptor_is_refused(descriptor):
    with pytest.raises(ValueError):
        TracefsNetworkSensor(descriptor=descriptor, kernel_loss=lambda: (0, 0, 0))


def test_a_supplied_descriptor_needs_a_way_to_ask_about_loss(pipe):
    with pytest.raises(ValueError):
        TracefsNetworkSensor(descriptor=pipe["read"])


def test_descriptor_zero_is_a_descriptor():
    sensor = TracefsNetworkSensor(descriptor=0, kernel_loss=lambda: None)
    assert sensor.reads_supplied_descriptor is True


@pytest.mark.parametrize("kwargs", [
    {"kernel_loss": lambda: (0, 0, 0)},
    {"enabled_events": ("sock/inet_sock_set_state",)},
])
def test_descriptor_settings_without_a_descriptor_are_refused(kwargs):
    with pytest.raises(ValueError):
        TracefsNetworkSensor(**kwargs)


def test_the_self_provisioning_sensor_is_unchanged():
    assert TracefsNetworkSensor().reads_supplied_descriptor is False


# -- start -------------------------------------------------------------------

def test_it_reads_events_from_the_descriptor_and_touches_no_tracefs(
        pipe, monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("a sensor on a supplied descriptor reached "
                             "for tracefs")

    monkeypatch.setattr(TracefsNetworkSensor, "_locate_tracefs",
                        staticmethod(forbidden))
    monkeypatch.setattr(TracefsNetworkSensor, "_write",
                        staticmethod(forbidden))
    sensor = sensor_on(pipe, enabled_events=("sock/inet_sock_set_state",))
    sensor.start()
    try:
        os.write(pipe["write"], LINE.encode())
        (event,) = drain_until(sensor)
        assert event.pid == 4242 and event.fields["dport"] == "443"
        health = sensor.health()
        assert health["running"] is True
        assert health["enabled_events"] == ["sock/inet_sock_set_state"]
        assert health["attests_completeness"] is True
        assert sensor.reads_supplied_descriptor is True   # while running too
    finally:
        sensor.stop()
        sensor.remove_instance()                 # must also be a no-op
    pipe.pop("read")                             # the sensor closed it


def test_a_blocking_descriptor_is_made_non_blocking(pipe):
    assert not fcntl.fcntl(pipe["read"], fcntl.F_GETFL) & os.O_NONBLOCK
    sensor = sensor_on(pipe)
    sensor.start()
    try:
        assert fcntl.fcntl(pipe["read"], fcntl.F_GETFL) & os.O_NONBLOCK
    finally:
        sensor.stop()
    pipe.pop("read")


@pytest.mark.parametrize("flags", [os.O_RDWR, os.O_WRONLY])
def test_a_writable_descriptor_is_refused_and_left_open(tmp_path, flags):
    """Holding a writable handle on kernel tracing is the thing this
    design exists to prevent; the sensor will not be the one to hold it.
    It does not close what it refused -- the caller still owns it."""
    target = tmp_path / "f"
    target.write_text("")
    fd = os.open(target, flags)
    try:
        sensor = TracefsNetworkSensor(descriptor=fd, kernel_loss=lambda: None)
        with pytest.raises(TracefsUnavailable) as caught:
            sensor.start()
        assert "not read-only" in str(caught.value)
        os.fstat(fd)                             # still open
        assert sensor.health()["running"] is False
    finally:
        os.close(fd)


def test_a_closed_descriptor_is_refused():
    read_end, write_end = os.pipe()
    os.close(read_end)
    os.close(write_end)
    sensor = TracefsNetworkSensor(descriptor=read_end, kernel_loss=lambda: None)
    with pytest.raises(TracefsUnavailable):
        sensor.start()


def test_starting_twice_is_refused(pipe):
    sensor = sensor_on(pipe)
    sensor.start()
    try:
        with pytest.raises(TracefsUnavailable):
            sensor.start()
    finally:
        sensor.stop()
    pipe.pop("read")
    with pytest.raises(TracefsUnavailable):
        sensor.start()                           # used and closed


def test_stop_closes_the_descriptor_and_writes_nothing(pipe, monkeypatch):
    writes = []
    monkeypatch.setattr(TracefsNetworkSensor, "_write",
                        staticmethod(lambda *a: writes.append(a)))
    sensor = sensor_on(pipe, enabled_events=("sock/inet_sock_set_state",))
    sensor.start()
    sensor.stop()
    with pytest.raises(OSError):
        os.fstat(pipe.pop("read"))
    assert writes == []


# -- loss: unknown is never zero ----------------------------------------------

def test_counters_from_the_supplier_are_reported(pipe):
    sensor = sensor_on(pipe, loss=lambda: (2, 1, 5))
    loss = sensor.loss()
    assert (loss.overrun, loss.commit_overrun, loss.dropped) == (2, 1, 5)
    assert loss.known is True and loss.lossless is False and loss.total == 8


def test_zero_from_the_supplier_is_lossless(pipe):
    loss = sensor_on(pipe).loss()
    assert loss.known is True and loss.lossless is True


def _raises():
    raise RuntimeError("the broker is down")


@pytest.mark.parametrize("answer", [
    lambda: None, _raises, lambda: [0, 0, 0], lambda: (0, 0), lambda: (0, 0, 0, 0),
    lambda: (0, 0, -1), lambda: (True, 0, 0), lambda: (0, 0.0, 0),
    lambda: ("0", 0, 0), lambda: {"overrun": 0}, lambda: 0, lambda: (None, 0, 0),
])
def test_anything_but_three_counts_is_unknown(pipe, answer):
    sensor = sensor_on(pipe, loss=answer)
    loss = sensor.loss()
    assert loss.known is False
    assert loss.lossless is False                # total is 0 and it is NOT lossless
    assert loss.to_dict()["known"] is False
    assert loss.to_dict()["lossless"] is False
    sensor.start()
    try:
        health = sensor.health()
        assert health["running"] is True
        assert health["attests_completeness"] is False
        assert any("could not be obtained" in r
                   for r in health["degraded_reasons"])
    finally:
        sensor.stop()
    pipe.pop("read")


def test_loss_recovers_when_the_supplier_does(pipe):
    answers = iter([None, (0, 0, 0)])
    sensor = sensor_on(pipe, loss=lambda: next(answers))
    assert sensor.loss().known is False
    assert sensor.loss().known is True


def test_the_default_counters_are_known():
    assert LossCounters().known is True and LossCounters().lossless is True
    assert LossCounters(known=False).lossless is False
    assert LossCounters(overrun=1).lossless is False


# -- liveness: a probe measured against unknown loss proves nothing -----------

def _receipt(before: LossCounters, after: LossCounters) -> NetworkLivenessReceipt:
    from datetime import datetime, timezone
    result = LivenessResult("p", True, 0.1,
                            datetime(2026, 12, 27, tzinfo=timezone.utc))
    return NetworkLivenessReceipt(result=result, loss_before=before,
                                  loss_after=after)


KNOWN, UNKNOWN = LossCounters(), LossCounters(known=False)


@pytest.mark.parametrize("before,after", [
    (UNKNOWN, KNOWN), (KNOWN, UNKNOWN), (UNKNOWN, UNKNOWN)])
def test_an_observed_probe_with_unknown_loss_is_not_clean(before, after):
    receipt = _receipt(before, after)
    assert receipt.loss_delta == 0               # the trap: zero, and meaningless
    assert receipt.loss_known is False
    assert receipt.clean is False
    assert receipt.to_dict()["loss_known"] is False
    monitor = NetworkLivenessMonitor()
    monitor.record_external(receipt)
    assert monitor.status() == "DEGRADED"
    health = network_collection_health(
        {"running": True, "attests_completeness": True, "loss": {}}, monitor)
    assert health.trustworthy_absence is False
    assert "could not be measured" in health.blind_spot
    assert "were lost" not in health.blind_spot


def test_an_observed_probe_with_known_zero_loss_is_clean():
    receipt = _receipt(KNOWN, KNOWN)
    assert receipt.loss_known is True and receipt.clean is True
    monitor = NetworkLivenessMonitor()
    monitor.record_external(receipt)
    assert monitor.status() == "HEALTHY"


def test_real_loss_is_still_named_as_loss():
    monitor = NetworkLivenessMonitor()
    monitor.record_external(_receipt(KNOWN, LossCounters(overrun=3)))
    assert monitor.status() == "DEGRADED"
    health = network_collection_health(
        {"running": True, "attests_completeness": True, "loss": {}}, monitor)
    assert "were lost" in health.blind_spot


def test_the_probe_detail_says_loss_was_unmeasured():
    detail = NetworkLivenessMonitor._detail(True, True, KNOWN, UNKNOWN)
    assert "could not be read" in detail
    assert "no loss occurred" not in detail
    assert "no loss occurred" in NetworkLivenessMonitor._detail(
        True, True, KNOWN, KNOWN)
