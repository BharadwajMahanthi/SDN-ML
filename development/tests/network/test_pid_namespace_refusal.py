"""KF-145: the sensor refuses to run where it would name the wrong process.

tracefs writes each event's pid as the kernel's initial PID namespace
numbers it. Measured in a container with its own PID namespace on
Docker Desktop: the core's own probes were pids 41-45 to themselves,
and the events it read carried 24036 and up. A sensor resolving those
numbers locally would attribute connections to whatever process shared
the number. Liveness failed there and nothing was contained -- by luck
of the probe, not by design.

The first fix read ``NSpid`` and did not work: inside a container
``/proc`` is the container's, so ``NSpid`` shows one pid. The repeat run
started the agent in the very configuration it was meant to refuse. The
check now uses the namespace inode, which the kernel fixes for its
initial namespace.
"""

from __future__ import annotations

import os

import pytest

from annulon.network.tracefs import (
    INITIAL_PID_NAMESPACE_INODE, TracefsNetworkSensor, TracefsUnavailable,
)


def _set(monkeypatch, inode):
    monkeypatch.setattr(TracefsNetworkSensor, "_own_pid_namespace",
                        staticmethod(lambda: inode))


def test_the_constant_is_the_kernels():
    assert INITIAL_PID_NAMESPACE_INODE == 4026531836


@pytest.mark.real_pid_namespace
@pytest.mark.parametrize("inode", [
    4026532449,                          # a container's own namespace
    INITIAL_PID_NAMESPACE_INODE + 1, INITIAL_PID_NAMESPACE_INODE - 1,
    0, None,                             # unknown is not initial
])
def test_outside_the_initial_namespace_both_modes_refuse(monkeypatch, inode):
    _set(monkeypatch, inode)
    read_end, write_end = os.pipe()
    try:
        for sensor in (TracefsNetworkSensor(),
                       TracefsNetworkSensor(descriptor=read_end,
                                            kernel_loss=lambda: (0, 0, 0))):
            with pytest.raises(TracefsUnavailable) as caught:
                sensor.start()
            assert "initial PID namespace" in str(caught.value)
            assert sensor.health()["running"] is False
        os.fstat(read_end)                 # not taken, not closed
    finally:
        os.close(read_end)
        os.close(write_end)


@pytest.mark.real_pid_namespace
def test_the_check_runs_before_anything_is_touched(monkeypatch):
    _set(monkeypatch, 4026532449)

    def forbidden(*a, **k):
        raise AssertionError("touched tracefs before refusing")

    monkeypatch.setattr(TracefsNetworkSensor, "_locate_tracefs",
                        staticmethod(forbidden))
    monkeypatch.setattr(TracefsNetworkSensor, "_write", staticmethod(forbidden))
    with pytest.raises(TracefsUnavailable):
        TracefsNetworkSensor().start()


@pytest.mark.real_pid_namespace
def test_the_initial_namespace_is_allowed_through(monkeypatch):
    _set(monkeypatch, INITIAL_PID_NAMESPACE_INODE)
    read_end, write_end = os.pipe()
    sensor = TracefsNetworkSensor(descriptor=read_end,
                                  kernel_loss=lambda: (0, 0, 0))
    sensor.start()
    try:
        assert sensor.health()["running"] is True
    finally:
        sensor.stop()
        os.close(write_end)


@pytest.mark.real_pid_namespace
def test_the_real_reader_on_this_host():
    """On Linux, a real inode; on macOS there is no /proc, so None --
    which refuses, as the Linux-only sensor should there."""
    found = TracefsNetworkSensor._own_pid_namespace()
    if os.path.exists("/proc/self/ns/pid"):
        assert isinstance(found, int) and found > 0
    else:
        assert found is None


def test_the_stated_limitation_is_the_measured_one():
    limits = TracefsNetworkSensor().health()["known_limitations"]
    assert "initial PID namespace" in limits["pid_namespace"]
    assert "sensor's namespace" not in limits["pid_namespace"]
