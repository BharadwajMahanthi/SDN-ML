"""Gaps the first mutation run of ``network/tracefs.py`` exposed.

The module had never been mutation-tested. On 2026-12-27 forty mutants
survived the network suite; some were in code written that day, most
were not. These tests are for the ones that change what the sensor
attests or how much it holds -- the queue bound, what counts as an
unparsed line, the reasons given for degraded health, and the answer an
unprivileged process gets when it cannot see tracefs (KF-140).
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from annulon.network import tracefs as module
from annulon.network.tracefs import (
    REQUIRED_EVENTS, TracefsNetworkSensor, TracefsUnavailable,
)

LINE = ("          python3-4242    [001] ..... 100.000001: "
        "inet_sock_set_state: family=AF_INET protocol=IPPROTO_TCP "
        "sport=40000 dport=443 saddr=10.0.0.5 daddr=10.0.0.9 "
        "oldstate=TCP_CLOSE newstate=TCP_SYN_SENT\n")


# -- an unprivileged process looking for tracefs (KF-140) ---------------------

class _Denied(type(Path())):
    """A path whose ``is_dir`` fails the way tracefs does for non-root."""

    code = errno.EACCES

    def is_dir(self, **kwargs):
        raise PermissionError(self.code, os.strerror(self.code), str(self))


def _roots(monkeypatch, tracing, debugfs):
    monkeypatch.setattr(module, "TRACEFS_ROOT", tracing)
    monkeypatch.setattr(module, "_DEBUGFS_TRACING", debugfs)


@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM])
def test_tracefs_that_may_not_be_read_is_unavailable_and_says_why(
        monkeypatch, tmp_path, code):
    denied = type("D", (_Denied,), {"code": code})
    _roots(monkeypatch, denied(tmp_path / "t"), denied(tmp_path / "d"))
    with pytest.raises(TracefsUnavailable) as caught:
        TracefsNetworkSensor._locate_tracefs()
    said = str(caught.value)
    assert "not accessible" in said and "needs root" in said
    assert f"uid {os.geteuid()}" in said
    assert str(tmp_path / "t") in said and str(tmp_path / "d") in said
    assert "not mounted" not in said
    assert TracefsNetworkSensor.available() is False
    assert "not accessible" in TracefsNetworkSensor.missing_requirements()[0]


def test_a_readable_debugfs_mount_is_used_when_tracefs_is_denied(
        monkeypatch, tmp_path):
    (tmp_path / "d" / "events").mkdir(parents=True)
    _roots(monkeypatch, _Denied(tmp_path / "t"), tmp_path / "d")
    assert TracefsNetworkSensor._locate_tracefs() == tmp_path / "d"


def test_another_error_is_reported_as_itself_not_as_a_permission(
        monkeypatch, tmp_path):
    broken = type("B", (_Denied,), {"code": errno.EIO})
    _roots(monkeypatch, broken(tmp_path / "t"), tmp_path / "d")
    with pytest.raises(TracefsUnavailable) as caught:
        TracefsNetworkSensor._locate_tracefs()
    assert "cannot inspect" in str(caught.value)
    assert "not accessible" not in str(caught.value)


def test_no_tracefs_at_all_is_not_mounted(monkeypatch, tmp_path):
    _roots(monkeypatch, tmp_path / "t", tmp_path / "d")
    with pytest.raises(TracefsUnavailable) as caught:
        TracefsNetworkSensor._locate_tracefs()
    assert "not mounted" in str(caught.value)
    assert "not accessible" not in str(caught.value)


def test_tracepoints_that_cannot_be_inspected_are_a_named_gap(
        monkeypatch, tmp_path):
    class Half(type(Path())):
        def is_dir(self, **kwargs):
            if self.name == "events":
                return True
            raise PermissionError(errno.EACCES, "denied", str(self))

    monkeypatch.setattr(TracefsNetworkSensor, "_locate_tracefs",
                        staticmethod(lambda: Half(tmp_path)))
    assert TracefsNetworkSensor.available() is False
    (gap,) = TracefsNetworkSensor.missing_requirements()
    assert "cannot inspect tracepoints" in gap


# -- start: an event that cannot be enabled is fatal --------------------------

def _tree(tmp_path: Path, *, skip_enable: str | None = None) -> Path:
    for event in REQUIRED_EVENTS:
        (tmp_path / "events" / event).mkdir(parents=True)
    instance = tmp_path / "instances" / "annulon_net"
    instance.mkdir(parents=True)
    (instance / "buffer_size_kb").write_text("")
    (instance / "trace").write_text("")
    (instance / "trace_pipe").write_text("")
    for event in REQUIRED_EVENTS:
        (instance / "events" / event).mkdir(parents=True)
        if event != skip_enable:
            (instance / "events" / event / "enable").write_text("0")
    return tmp_path


def test_the_configured_root_is_used_without_searching(monkeypatch, tmp_path):
    root = _tree(tmp_path)
    monkeypatch.setattr(TracefsNetworkSensor, "missing_requirements",
                        classmethod(lambda cls: ()))

    def forbidden():
        raise AssertionError("searched for tracefs despite a given root")

    monkeypatch.setattr(TracefsNetworkSensor, "_locate_tracefs",
                        staticmethod(forbidden))
    sensor = TracefsNetworkSensor(root=root, buffer_kb=64)
    sensor.start()
    try:
        instance = root / "instances" / "annulon_net"
        assert (instance / "buffer_size_kb").read_text() == "64"
        assert all((instance / "events" / e / "enable").read_text() == "1"
                   for e in REQUIRED_EVENTS)
        assert sensor.health()["enabled_events"] == list(REQUIRED_EVENTS)
    finally:
        sensor.stop()
    assert all((instance / "events" / e / "enable").read_text() == "0"
               for e in REQUIRED_EVENTS)


@pytest.mark.parametrize("missing", REQUIRED_EVENTS)
def test_an_event_with_no_enable_file_stops_the_start(
        monkeypatch, tmp_path, missing):
    root = _tree(tmp_path, skip_enable=missing)
    monkeypatch.setattr(TracefsNetworkSensor, "missing_requirements",
                        classmethod(lambda cls: ()))
    sensor = TracefsNetworkSensor(root=root)
    with pytest.raises(TracefsUnavailable) as caught:
        sensor.start()
    assert f"cannot enable {missing}" in str(caught.value)
    assert sensor.health()["running"] is False
    assert not (root / "instances" / "annulon_net" / "events" / missing
                / "enable").exists()             # and it was not created


# -- loss read by the self-provisioning sensor --------------------------------

def test_the_self_provisioning_sensor_reads_its_own_instances_counters(tmp_path):
    instance = tmp_path / "inst"
    for cpu, (overrun, commit, dropped) in enumerate([(1, 2, 3), (10, 20, 30)]):
        (instance / "per_cpu" / f"cpu{cpu}").mkdir(parents=True)
        (instance / "per_cpu" / f"cpu{cpu}" / "stats").write_text(
            f"entries: 5\noverrun: {overrun}\ncommit overrun: {commit}\n"
            f"dropped events: {dropped}\nread events: 9\n")
    sensor = TracefsNetworkSensor()
    assert sensor.loss().total == 0              # no instance yet
    sensor._instance = instance
    loss = sensor.loss()
    assert (loss.overrun, loss.commit_overrun, loss.dropped) == (11, 22, 33)
    assert loss.known is True


# -- the bounded queue, the line cap, and what counts as unparsed -------------

def test_the_queue_holds_exactly_its_limit_and_counts_the_rest():
    sensor = TracefsNetworkSensor(queue_limit=3)
    sensor._consume(LINE * 5)
    assert sensor.pending == 3
    assert sensor.loss().queue_dropped == 2
    assert len(sensor.drain()) == 3
    sensor._consume(LINE)
    assert sensor.pending == 1 and sensor.loss().queue_dropped == 2


def test_a_line_split_across_reads_is_one_event_not_two_failures():
    sensor = TracefsNetworkSensor()
    sensor._consume(LINE[:40])
    assert sensor.pending == 0 and sensor._unparsed == 0
    sensor._consume(LINE[40:])
    assert sensor.pending == 1 and sensor._unparsed == 0


def test_headers_and_blank_lines_are_not_losses_and_garbage_is():
    sensor = TracefsNetworkSensor()
    sensor._consume("# tracer: nop\n#\n\n   \n")
    assert sensor._unparsed == 0
    sensor._consume("CPU:3 [LOST 57 EVENTS]\n")
    assert sensor._unparsed == 1
    sensor._consume("not an event at all\n" + LINE)
    assert sensor._unparsed == 2 and sensor.pending == 1


def test_the_partial_line_cap_is_exact():
    cap = 1 << 20
    sensor = TracefsNetworkSensor()
    sensor._consume("x" * cap)                   # at the cap: still held
    assert len(sensor._partial) == cap and sensor._unparsed == 0
    sensor._consume("x")                         # one over: dropped, counted
    assert sensor._partial == "" and sensor._unparsed == 1


# -- the reasons health gives ------------------------------------------------

def _reasons(sensor) -> str:
    return " | ".join(sensor.health()["degraded_reasons"])


@pytest.mark.parametrize("field,value", [
    ("overrun", 2), ("commit_overrun", 3), ("dropped", 4)])
def test_each_kernel_counter_alone_is_named_as_kernel_loss(
        monkeypatch, field, value):
    from annulon.network.tracefs import LossCounters
    sensor = TracefsNetworkSensor()
    monkeypatch.setattr(sensor, "loss", lambda: LossCounters(**{field: value}))
    assert f"ring buffer lost {value} event(s)" in _reasons(sensor)
    assert "userspace queue" not in _reasons(sensor)


def test_queue_drops_are_named_separately_from_kernel_loss():
    sensor = TracefsNetworkSensor(queue_limit=1)
    sensor._consume(LINE * 3)
    reasons = _reasons(sensor)
    assert "userspace queue dropped 2 event(s)" in reasons
    assert "ring buffer lost" not in reasons


def test_a_reader_failure_and_unparsed_lines_are_each_given_as_reasons():
    sensor = TracefsNetworkSensor()
    quiet = _reasons(sensor)
    assert "reader failed" not in quiet and "could not be parsed" not in quiet
    assert "userspace queue" not in quiet and "ring buffer" not in quiet
    sensor._reader_error = "OSError: gone"
    sensor._unparsed = 4
    reasons = _reasons(sensor)
    assert "the reader failed: OSError: gone" in reasons
    assert "4 line(s) could not be parsed" in reasons


# -- softirq context -----------------------------------------------------------

@pytest.mark.parametrize("flags,softirq", [
    (".....", False), ("..s1.", True), ("d.h..", True), ("d.H..", True),
    ("..s", True), ("...", False), ("..", False), (".s", False), ("", False),
    ("s....", False),
])
def test_the_context_flag_is_the_third_character(flags, softirq):
    from annulon.network.tracefs import RawEvent
    event = RawEvent(kind="k", comm="c", pid=1, cpu=0, timestamp=0.0,
                     flags=flags, fields={})
    assert event.in_softirq is softirq
    assert event.attributable is (not softirq)


# -- read_kernel_loss, strict vs lenient (mutation survivors) -----------------

from annulon.network.tracefs import read_kernel_loss  # noqa: E402


def _cpu(instance: Path, cpu: int, body: str) -> None:
    (instance / "per_cpu" / f"cpu{cpu}").mkdir(parents=True)
    (instance / "per_cpu" / f"cpu{cpu}" / "stats").write_text(body)


FULL = "overrun: {o}\ncommit overrun: {c}\ndropped events: {d}\n"


def test_strict_reads_zeros_as_zeros_not_as_missing(tmp_path):
    """A real 0 counter is valid. `number <= 0` would reject it and read
    a lossless CPU as unknown."""
    inst = tmp_path / "i"
    _cpu(inst, 0, FULL.format(o=0, c=0, d=0))
    assert read_kernel_loss(inst, strict=True) == (0, 0, 0)


def test_strict_sums_several_cpus(tmp_path):
    inst = tmp_path / "i"
    _cpu(inst, 0, FULL.format(o=1, c=2, d=3))
    _cpu(inst, 1, FULL.format(o=10, c=0, d=0))
    assert read_kernel_loss(inst, strict=True) == (11, 2, 3)


@pytest.mark.parametrize("make", [
    lambda i: None,                                          # no per_cpu dir
    lambda i: (i / "per_cpu").mkdir(parents=True),           # no cpus
])
def test_strict_without_cpus_is_unknown_lenient_is_zero(tmp_path, make):
    inst = tmp_path / "i"
    make(inst)
    assert read_kernel_loss(inst, strict=True) is None
    assert read_kernel_loss(inst) == (0, 0, 0)


def test_strict_is_unknown_if_any_cpu_is_unreadable(tmp_path):
    inst = tmp_path / "i"
    _cpu(inst, 0, FULL.format(o=5, c=0, d=0))
    (inst / "per_cpu" / "cpu1").mkdir()                      # present, no stats
    assert read_kernel_loss(inst, strict=True) is None
    assert read_kernel_loss(inst) == (5, 0, 0)              # lenient skips it


@pytest.mark.parametrize("body", [
    "overrun: 0\ncommit overrun: 0\n",                       # dropped missing
    "overrun: 0\ndropped events: 0\n",                       # commit missing
    "commit overrun: 0\ndropped events: 0\n",                # overrun missing
])
def test_strict_needs_every_counter_present(tmp_path, body):
    inst = tmp_path / "i"
    _cpu(inst, 0, body)
    assert read_kernel_loss(inst, strict=True) is None


@pytest.mark.parametrize("bad", ["many", "0x5", "", "1.0", "-3"])
def test_strict_rejects_a_counter_that_is_not_a_nonnegative_int(tmp_path, bad):
    inst = tmp_path / "i"
    _cpu(inst, 0, f"overrun: {bad}\ncommit overrun: 0\ndropped events: 0\n")
    assert read_kernel_loss(inst, strict=True) is None


def test_lenient_skips_a_bad_counter_rather_than_failing(tmp_path):
    inst = tmp_path / "i"
    _cpu(inst, 0, "overrun: many\ncommit overrun: 2\ndropped events: 0\n")
    assert read_kernel_loss(inst) == (0, 2, 0)             # overrun skipped


def test_a_negative_counter_is_rejected_strict_and_skipped_lenient(tmp_path):
    inst = tmp_path / "i"
    _cpu(inst, 0, FULL.format(o=-1, c=0, d=0))
    assert read_kernel_loss(inst, strict=True) is None
    assert read_kernel_loss(inst) == (0, 0, 0)


# -- parse edges (mutation survivors on the parser) ---------------------------

@pytest.mark.parametrize("value", [None, 42, b"bytes", ["a line"]])
def test_a_non_string_line_parses_to_nothing_and_is_not_ignorable(value):
    from annulon.network.tracefs import is_ignorable_trace_line, parse_trace_line
    assert parse_trace_line(value) is None
    assert is_ignorable_trace_line(value) is False


def test_a_blank_line_is_ignorable_and_a_comment_is_ignorable():
    from annulon.network.tracefs import is_ignorable_trace_line
    assert is_ignorable_trace_line("") is True
    assert is_ignorable_trace_line("   \t ") is True
    assert is_ignorable_trace_line("# header") is True
    assert is_ignorable_trace_line("#") is True
    # Neither blank nor a comment: a line that should have been an event.
    assert is_ignorable_trace_line("CPU:0 [LOST 5 EVENTS]") is False
    assert is_ignorable_trace_line("x # not a comment") is False


def test_consume_does_not_count_blank_or_comment_lines_as_lost():
    sensor = TracefsNetworkSensor()
    sensor._consume("\n")
    sensor._consume("# tracer\n")
    sensor._consume("    \n")
    assert sensor._unparsed == 0


def test_stopping_a_sensor_that_never_started_does_nothing():
    sensor = TracefsNetworkSensor()
    sensor.stop()
    sensor.stop()
    assert sensor.health()["running"] is False


def test_stop_joins_the_reader_before_closing_its_descriptor(monkeypatch):
    """KF-44: closing under a reader deadlocked. The order is the fix."""
    read_end, write_end = os.pipe()
    order = []
    sensor = TracefsNetworkSensor(descriptor=read_end,
                                  kernel_loss=lambda: (0, 0, 0))
    sensor.start()
    thread = sensor._thread
    real_join, real_close = thread.join, os.close
    monkeypatch.setattr(thread, "join",
                        lambda *a, **k: (order.append("join"),
                                         real_join(*a, **k)))
    monkeypatch.setattr(module.os, "close",
                        lambda fd: (order.append("close"), real_close(fd)))
    sensor.stop()
    os.close(write_end)
    assert order[:2] == ["join", "close"]


def test_strict_refuses_a_duplicated_counter_with_a_bad_value(tmp_path):
    """Malformed input. Kernels do not repeat a key, but a file that
    does, with one copy unreadable, is not to be read as complete."""
    inst = tmp_path / "i"
    _cpu(inst, 0, "overrun: bad\noverrun: 3\ncommit overrun: 0\n"
                  "dropped events: 0\n")
    assert read_kernel_loss(inst, strict=True) is None
    inst2 = tmp_path / "j"
    _cpu(inst2, 0, "overrun: -2\noverrun: 3\ncommit overrun: 0\n"
                   "dropped events: 0\n")
    assert read_kernel_loss(inst2, strict=True) is None
