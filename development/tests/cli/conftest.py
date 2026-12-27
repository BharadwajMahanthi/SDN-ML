"""The network sensor refuses to start outside the kernel's initial PID
namespace (KF-145). These suites exercise its logic on any platform,
including macOS where there is no ``/proc``, so they read as being in
the initial namespace unless a test asks for the real check with the
``real_pid_namespace`` marker. The check itself is tested in
``network/test_pid_namespace_refusal.py``."""

from __future__ import annotations

import pytest

from annulon.network.tracefs import (
    INITIAL_PID_NAMESPACE_INODE, TracefsNetworkSensor,
)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "real_pid_namespace: run the sensor's real PID "
                   "namespace check instead of the initial-namespace stand-in")


@pytest.fixture(autouse=True)
def _initial_pid_namespace(request, monkeypatch):
    if request.node.get_closest_marker("real_pid_namespace"):
        return
    monkeypatch.setattr(TracefsNetworkSensor, "_own_pid_namespace",
                        staticmethod(lambda: INITIAL_PID_NAMESPACE_INODE))
