"""The broker's Linux telemetry stream (ADR-067): what it will create,
adopt, hand out and undo -- and above all what it refuses.

These run against ``tracefs_model.TraceTree``, a test double. The real
kernel run is ``infra/lab/refvm_separated_chain_verify.py``; this suite
covers the decisions a real kernel will not stage on demand.
"""

from __future__ import annotations

import errno
import fcntl
import os
from pathlib import Path

import pytest

from annulon.network.tracefs import (
    BROKER_STREAM, INSTANCE_NAME, REQUIRED_EVENTS, read_kernel_loss,
)
from annulon.response import tracefs_provisioning as module
from annulon.response.telemetry import TelemetryUnavailable
from annulon.response.tracefs_provisioning import (
    MAX_BUFFER_KB, STREAM_ID, TracefsTelemetry,
)

from .tracefs_model import EVENTS, TraceTree


@pytest.fixture
def tree(tmp_path, monkeypatch):
    made = TraceTree(tmp_path)
    made.install(monkeypatch, module)
    return made


def stream(tree, **kwargs) -> TracefsTelemetry:
    return TracefsTelemetry(root=tree.root, **kwargs)


def open_count() -> int:
    return len(os.listdir("/dev/fd"))


def test_the_model_and_the_product_agree_on_names():
    assert EVENTS == REQUIRED_EVENTS
    assert STREAM_ID == BROKER_STREAM == "tracefs_network"
    assert TracefsTelemetry.stream_id == STREAM_ID


# -- construction: the name becomes a path under a root-owned tree --------

@pytest.mark.parametrize("name", [
    "", "..", "../x", "a/b", "/abs", "A", "annulon-net", "1abc", "a" * 33,
    "a b", "a\n", "a\x00", ".hidden", None, 7, b"annulon",
])
def test_an_instance_name_that_is_not_a_plain_name_is_refused(tree, name):
    with pytest.raises(ValueError):
        stream(tree, instance=name)


@pytest.mark.parametrize("name", ["a", "annulon_net", "a" * 32, "x9_"])
def test_plain_names_are_accepted(tree, name):
    stream(tree, instance=name)


@pytest.mark.parametrize("size", [0, -1, MAX_BUFFER_KB + 1, True, 4096.0,
                                  "4096", None])
def test_a_buffer_size_out_of_range_or_of_the_wrong_type_is_refused(tree, size):
    with pytest.raises(ValueError):
        stream(tree, buffer_kb=size)


@pytest.mark.parametrize("size", [1, MAX_BUFFER_KB])
def test_the_buffer_bounds_are_inclusive(tree, size):
    stream(tree, buffer_kb=size)


@pytest.mark.parametrize("events", [
    (), ("sock",), ("../../x/y",), ("sock/../x",), ("sock/inet/extra",),
    ("Sock/inet",), ("sock/inet", 5), ("sock/" + "a" * 65,), ("/inet",),
    ("sock/",),
])
def test_event_names_that_are_not_subsystem_name_pairs_are_refused(tree, events):
    with pytest.raises(ValueError):
        stream(tree, events=events)


# -- start -----------------------------------------------------------------

def test_start_creates_sizes_clears_and_enables(tree):
    source = stream(tree, buffer_kb=512)
    assert source.start() is True
    instance = tree.instance()
    assert instance.is_dir() and tree.mkdirs == 1
    assert (instance / "buffer_size_kb").read_text() == "512"
    assert (instance / "trace").read_text() == ""
    assert tree.enabled() == {event: "1" for event in EVENTS}
    status = source.status()
    assert status["available"] is True and status["adopted"] is False
    assert status["stream"] == STREAM_ID and status["instance"] == INSTANCE_NAME
    assert status["not_removed"] == []


def test_starting_twice_changes_nothing_the_second_time(tree):
    source = stream(tree)
    assert source.start() is True
    (tree.instance() / "trace").write_text("events since the first start\n")
    assert source.start() is True
    assert tree.mkdirs == 1
    # Not re-provisioned: a second start that adopted its own instance
    # would empty a buffer the core is in the middle of reading.
    assert (tree.instance() / "trace").read_text() != ""
    assert source.status()["adopted"] is False
    assert source.status()["detail"] == "trace instance provisioned"


def test_no_tracefs_is_unavailable_and_creates_nothing(tmp_path):
    source = TracefsTelemetry(root=tmp_path / "absent")
    assert source.start() is False
    assert "not mounted" in source.status()["detail"]
    assert not (tmp_path / "absent").exists()
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()


@pytest.mark.parametrize("gone", EVENTS)
def test_a_kernel_without_a_required_event_is_refused_before_any_change(
        tree, gone):
    (tree.root / "events" / gone).rmdir()
    source = stream(tree)
    assert source.start() is False
    assert gone in source.status()["detail"]
    assert tree.mkdirs == 0 and not tree.instance().exists()


def test_an_instance_left_behind_is_silenced_before_it_is_resized(tree):
    """A killed broker leaves events enabled. Adopting must disable them
    first: resizing a live buffer and then clearing it is the order that
    lets a previous run's events be read as this one's."""
    instance = tree.instance()
    instance.mkdir()                    # the model populates it, as tracefs does
    assert tree.mkdirs == 1
    for event in EVENTS:
        (instance / "events" / event / "enable").write_text("1")
    (instance / "trace").write_text("stale event from the last broker\n")

    order: list[str] = []
    real = TracefsTelemetry._write

    def recording(path, value):
        order.append(f"{Path(path).relative_to(instance)}={value}")
        real(path, value)

    source = stream(tree)
    source._write = recording
    assert source.start() is True
    assert tree.mkdirs == 1             # adopted, not created again
    disables = [i for i, step in enumerate(order) if step.endswith("enable=0")]
    assert len(disables) == len(EVENTS)
    assert max(disables) < order.index("buffer_size_kb=4096")
    assert order.index("buffer_size_kb=4096") < order.index("trace=")
    enables = [i for i, step in enumerate(order) if step.endswith("enable=1")]
    assert min(enables) > order.index("trace=")
    assert (instance / "trace").read_text() == ""
    assert source.status()["adopted"] is True
    assert "adopted" in source.status()["detail"]


def test_a_symlink_under_the_instance_name_is_not_followed(tree, tmp_path):
    elsewhere = tmp_path / "someone_elses_instance"
    elsewhere.mkdir()
    tree.populate(elsewhere)
    tree.instance().symlink_to(elsewhere)
    source = stream(tree)
    assert source.start() is False
    assert "not a directory" in source.status()["detail"]
    assert (elsewhere / "buffer_size_kb").read_text() == "1408\n"
    assert all((elsewhere / "events" / e / "enable").read_text() == "0\n"
               for e in EVENTS)
    assert tree.instance().is_symlink()        # and not removed either


def test_a_file_under_the_instance_name_is_refused(tree):
    tree.instance().write_text("not an instance")
    source = stream(tree)
    assert source.start() is False
    assert tree.instance().read_text() == "not an instance"


def test_an_event_that_does_not_stay_enabled_fails_the_start_and_is_undone(
        tree, monkeypatch):
    """Writing 1 is not the claim; reading 1 back is."""
    real = TracefsTelemetry._write
    stubborn = "sock/inet_sock_set_state"

    def write(path, value):
        if str(path).endswith(f"{stubborn}/enable") and value == "1":
            return                              # accepted, and ignored
        real(path, value)

    monkeypatch.setattr(TracefsTelemetry, "_write", staticmethod(write))
    source = stream(tree)
    assert source.start() is False
    assert stubborn in source.status()["detail"]
    assert not tree.instance().exists()         # removed, not left half-on
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()
    with pytest.raises(TelemetryUnavailable):
        source.counters()


def test_a_failure_part_way_disables_what_it_enabled(tree, monkeypatch):
    real = TracefsTelemetry._write
    seen: list[str] = []

    def write(path, value):
        if str(path).endswith("sys_exit_connect/enable") and value == "1":
            raise OSError(errno.EIO, "injected")
        real(path, value)
        if str(path).endswith("enable"):
            seen.append(f"{Path(path).parent.name}={value}")

    monkeypatch.setattr(TracefsTelemetry, "_write", staticmethod(write))
    tree.busy = True                            # and it cannot be removed
    source = stream(tree)
    assert source.start() is False
    assert "sys_enter_connect=1" in seen
    assert tree.enabled()["syscalls/sys_enter_connect"] == "0"
    status = source.status()
    assert status["available"] is False
    assert any("not removed" in item for item in status["not_removed"])
    assert "NOT undone" in status["detail"]


def test_a_missing_control_file_is_not_created(tree, monkeypatch):
    """No O_CREAT: a wrong path must fail, not make a file."""
    real_populate = tree.populate

    def populate(instance):
        real_populate(instance)
        (instance / "buffer_size_kb").unlink()

    tree.populate = populate
    source = stream(tree)
    assert source.start() is False
    assert not tree.instance().exists()


def test_the_write_helper_refuses_a_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_text("untouched")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        TracefsTelemetry._write(link, "1")
    assert target.read_text() == "untouched"
    with pytest.raises(FileNotFoundError):
        TracefsTelemetry._write(tmp_path / "absent", "1")
    assert not (tmp_path / "absent").exists()


# -- the descriptor ---------------------------------------------------------

def test_the_descriptor_is_read_only_non_blocking_and_on_the_pipe(tree):
    source = stream(tree, buffer_kb=64)
    source.start()
    (tree.instance() / "trace_pipe").write_text("one line\n")
    fd, configuration = source.open_descriptor()
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        assert flags & os.O_ACCMODE == os.O_RDONLY
        assert flags & os.O_NONBLOCK
        assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
        assert os.read(fd, 100) == b"one line\n"
        with pytest.raises(OSError):
            os.write(fd, b"x")
    finally:
        os.close(fd)
    assert configuration == {"instance": INSTANCE_NAME,
                             "events": list(EVENTS), "buffer_kb": 64}
    assert source.descriptors_opened == 1
    assert source.status()["descriptors_opened"] == 1


def test_each_grant_is_a_separate_descriptor(tree):
    source = stream(tree)
    source.start()
    first, _ = source.open_descriptor()
    second, _ = source.open_descriptor()
    try:
        assert first != second
        assert source.descriptors_opened == 2
    finally:
        os.close(first)
        os.close(second)


@pytest.mark.parametrize("when", ["before_start", "after_stop"])
def test_no_descriptor_outside_a_running_stream(tree, when):
    source = stream(tree)
    if when == "after_stop":
        source.start()
        source.stop()
    before = open_count()
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()
    assert open_count() == before and source.descriptors_opened == 0


def test_a_pipe_replaced_by_a_symlink_is_not_opened(tree, tmp_path):
    source = stream(tree)
    source.start()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("not telemetry")
    pipe = tree.instance() / "trace_pipe"
    pipe.unlink()
    pipe.symlink_to(elsewhere)
    before = open_count()
    with pytest.raises(TelemetryUnavailable) as caught:
        source.open_descriptor()
    assert str(tmp_path) not in str(caught.value)
    assert open_count() == before and source.descriptors_opened == 0


def test_a_pipe_that_is_not_a_file_is_refused_and_not_leaked(tree):
    source = stream(tree)
    source.start()
    pipe = tree.instance() / "trace_pipe"
    pipe.unlink()
    pipe.mkdir()
    before = open_count()
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()
    assert open_count() == before and source.descriptors_opened == 0


def test_a_missing_pipe_is_unavailable(tree):
    source = stream(tree)
    source.start()
    (tree.instance() / "trace_pipe").unlink()
    with pytest.raises(TelemetryUnavailable) as caught:
        source.open_descriptor()
    assert "ENOENT" in str(caught.value)


# -- stop -------------------------------------------------------------------

def test_stop_disables_and_removes(tree):
    source = stream(tree)
    source.start()
    assert source.stop() == ()
    assert not tree.instance().exists() and tree.rmdirs == 1
    assert source.status()["available"] is False
    assert source.status()["detail"] == "stopped and removed"


def test_stop_before_start_does_nothing(tree):
    assert stream(tree).stop() == ()
    assert tree.rmdirs == 0


def test_a_held_pipe_is_reported_and_the_events_are_still_off(tree):
    source = stream(tree)
    source.start()
    tree.busy = True
    failures = source.stop()
    assert len(failures) == 1 and "reader still holds" in failures[0]
    assert tree.enabled() == {event: "0" for event in EVENTS}
    assert tree.instance().is_dir()
    assert source.status()["not_removed"] == list(failures)
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()
    # Once the reader has gone, the same stop can be repeated.
    tree.busy = False
    assert source.stop() == ()
    assert not tree.instance().exists()
    assert source.status()["not_removed"] == []


def test_a_new_broker_adopts_what_a_held_pipe_left_behind(tree):
    first = stream(tree)
    first.start()
    tree.busy = True
    assert first.stop()
    tree.busy = False
    again = stream(tree)
    assert again.start() is True and again.status()["adopted"] is True
    assert tree.mkdirs == 1
    assert tree.enabled() == {event: "1" for event in EVENTS}
    assert again.stop() == ()
    assert not tree.instance().exists()


def test_a_removal_refused_for_another_reason_is_named(tree, monkeypatch):
    source = stream(tree)
    source.start()

    def rmdir(path, *args, **kwargs):
        raise PermissionError(errno.EPERM, "no", str(path))

    monkeypatch.setattr(module.os, "rmdir", rmdir)
    failures = source.stop()
    assert len(failures) == 1 and "EPERM" in failures[0]
    assert "reader" not in failures[0]


def test_an_instance_already_gone_at_stop_is_not_a_failure(tree):
    import shutil
    source = stream(tree)
    source.start()
    shutil.rmtree(tree.instance())
    assert source.stop() == ()


def test_an_event_that_cannot_be_disabled_at_stop_is_reported(tree, monkeypatch):
    source = stream(tree)
    source.start()
    real = TracefsTelemetry._write

    def write(path, value):
        if value == "0" and str(path).endswith("inet_sock_set_state/enable"):
            raise PermissionError(errno.EACCES, "no")
        real(path, value)

    monkeypatch.setattr(TracefsTelemetry, "_write", staticmethod(write))
    failures = source.stop()
    assert any("could not disable sock/inet_sock_set_state: EACCES" in f
               for f in failures)


# -- upkeep ------------------------------------------------------------------

def test_upkeep_is_silent_when_nothing_is_wrong(tree):
    source = stream(tree)
    assert source.maintain() == ()              # not started
    source.start()
    assert source.maintain() == ()
    assert source.repairs == 0


@pytest.mark.parametrize("off", EVENTS)
def test_an_event_switched_off_is_put_back_and_said(tree, off):
    source = stream(tree)
    source.start()
    (tree.instance() / "events" / off / "enable").write_text("0")
    notes = source.maintain()
    assert len(notes) == 1 and off in notes[0]
    assert tree.enabled() == {event: "1" for event in EVENTS}
    assert source.repairs == 1 and source.status()["repairs"] == 1
    assert source.status()["available"] is True


def test_an_event_that_cannot_be_put_back_takes_the_stream_down(tree):
    source = stream(tree)
    source.start()
    (tree.instance() / "events" / EVENTS[0] / "enable").unlink()
    notes = source.maintain()
    assert any("could not re-enable" in n for n in notes)
    assert source.status()["available"] is False
    assert source.repairs == 0
    with pytest.raises(TelemetryUnavailable):
        source.open_descriptor()
    with pytest.raises(TelemetryUnavailable):
        source.counters()


# -- loss counters -----------------------------------------------------------

def test_counters_sum_every_cpu(tree):
    source = stream(tree)
    source.start()
    tree.set_loss(0, 3, 1, 10)
    tree.set_loss(1, 4, 2, 20)
    assert source.counters() == {"overrun": 7, "commit_overrun": 3,
                                 "dropped": 30}


def test_counters_are_refused_outside_a_running_stream(tree):
    source = stream(tree)
    with pytest.raises(TelemetryUnavailable):
        source.counters()


def _break_unreadable(tree):
    (tree.instance() / "per_cpu" / "cpu1" / "stats").unlink()


def _break_missing_key(tree):
    (tree.instance() / "per_cpu" / "cpu1" / "stats").write_text(
        "overrun: 0\ncommit overrun: 0\n")


def _break_not_a_number(tree):
    (tree.instance() / "per_cpu" / "cpu0" / "stats").write_text(
        "overrun: many\ncommit overrun: 0\ndropped events: 0\n")


def _break_negative(tree):
    (tree.instance() / "per_cpu" / "cpu0" / "stats").write_text(
        "overrun: -1\ncommit overrun: 0\ndropped events: 0\n")


def _break_no_cpus(tree):
    import shutil
    shutil.rmtree(tree.instance() / "per_cpu")


@pytest.mark.parametrize("damage", [
    _break_unreadable, _break_missing_key, _break_not_a_number,
    _break_negative, _break_no_cpus])
def test_counters_that_cannot_be_read_whole_are_unknown_not_zero(tree, damage):
    """One CPU left out of the sum is a loss figure that is silently too
    low -- and a low loss figure is the dangerous direction."""
    source = stream(tree)
    source.start()
    tree.set_loss(0, 5, 0, 0)
    damage(tree)
    with pytest.raises(TelemetryUnavailable):
        source.counters()
    assert read_kernel_loss(tree.instance(), strict=True) is None


def test_the_lenient_reader_keeps_its_old_behaviour(tree):
    """The self-provisioning sensor always skipped what it could not
    read; that path is unchanged."""
    source = stream(tree)
    source.start()
    tree.set_loss(0, 5, 1, 2)
    _break_unreadable(tree)
    assert read_kernel_loss(tree.instance()) == (5, 1, 2)
    _break_no_cpus(tree)
    assert read_kernel_loss(tree.instance()) == (0, 0, 0)


def test_status_is_bounded_and_carries_nothing_from_the_stream(tree):
    source = stream(tree)
    source.start()
    (tree.instance() / "trace_pipe").write_text("private-looking event\n")
    text = repr(source.status())
    assert "private-looking" not in text and len(text) < 600


# -- KF-144: a tracefs mount anyone can list is said, not hidden -------------

@pytest.mark.parametrize("mode,exposed", [
    (0o700, False), (0o755, True), (0o750, True), (0o701, True), (0o711, True)])
def test_a_listable_mount_is_reported(tree, mode, exposed):
    os.chmod(tree.root, mode)
    try:
        source = stream(tree)
        assert source.start() is True          # reported, not refused
        said = source.status()["exposure"]
        assert bool(said) is exposed
        if exposed:
            assert f"{mode:o}" in said and "mode=700" in said
    finally:
        os.chmod(tree.root, 0o755)


def test_nothing_is_reported_before_start(tree):
    assert stream(tree).status()["exposure"] == ""


def test_an_unreadable_mode_is_said(tmp_path):
    said = TracefsTelemetry._exposure_of(tmp_path / "absent")
    assert "could not be read" in said and "ENOENT" in said
