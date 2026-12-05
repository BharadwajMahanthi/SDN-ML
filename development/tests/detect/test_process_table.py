"""The process table, attacked where it could attribute the wrong workload.

The table exists because reading `/proc` after a network event is too late:
measured, 0 of 40 short-lived processes could be attributed that way and 40
of 40 could be attributed from a table fed at exec time.

Buying that improvement introduces one new risk, and it is the serious one.
A table that remembers pids will be asked about a pid that has since been
reused, and answering with the current occupant attributes one workload's
connection to another — which is worse than the gap it replaced. Most of
what follows is about that.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from annulon.detect.process_table import (
    DEFAULT_RETENTION, ProcessRecord, ProcessTable,
)
from annulon.identity import EntityKind
from annulon.network.contract import (
    AddressFamily, AttributionConfidence, Direction, Endpoint,
    NetworkObservation, NetworkOperation, ProcessRef, Transport,
)

T0 = datetime(2026, 9, 24, 12, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, start=T0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds: float):
        self.now += timedelta(seconds=seconds)


def _table(tmp_path, clock=None, **kwargs) -> ProcessTable:
    return ProcessTable(host_id="h", boot_id="b", proc_root=str(tmp_path),
                        clock=clock or Clock(), **kwargs)


def _proc(tmp_path, pid: int, uid: int, start_ticks: int, comm="worker"):
    """A fake `/proc/<pid>` the table can enrich from."""
    directory = tmp_path / str(pid)
    directory.mkdir(exist_ok=True)
    (directory / "stat").write_text(
        f"{pid} ({comm}) S " + " ".join(["0"] * 18) + f" {start_ticks} "
        + " ".join(["0"] * 30))
    (directory / "status").write_text(
        f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
        f"Gid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (directory / "comm").write_text(comm + "\n")
    return directory


def _observation(pid: int, when: datetime) -> NetworkObservation:
    return NetworkObservation(
        observation_id="netobs-000000000001",
        operation=NetworkOperation.CONNECT_ATTEMPT, transport=Transport.TCP,
        direction=Direction.OUTBOUND,
        process=ProcessRef(pid=pid, tgid=pid, comm="worker",
                           confidence=AttributionConfidence.PID_ONLY),
        local=Endpoint("10.0.0.2", 51234, AddressFamily.IPV4),
        remote=Endpoint("10.0.0.3", 443, AddressFamily.IPV4),
        observed_at=when, sensor_id="tracefs_network")


# --- the improvement it exists for -----------------------------------------

def test_an_exited_process_is_still_attributable(tmp_path):
    """The whole point: identity captured at start survives the exit."""
    clock = Clock()
    table = _table(tmp_path, clock)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    event_time = clock.now
    clock.advance(0.5)
    table.note_exit(4242)
    clock.advance(5)

    resolved = table.resolve(_observation(4242, event_time),
                             fall_back_to_proc=False)
    assert resolved.process.entity is not None
    assert resolved.process.entity.identifier == "1500"
    assert resolved.process.confidence is AttributionConfidence.CORRELATED
    assert resolved.process.start_ticks == 111


def test_the_start_ticks_are_coerced_to_an_integer(tmp_path):
    """`/proc` fields are text; the contract requires an integer. Coercing at
    the boundary keeps the failure here rather than in whichever consumer
    touches the value first."""
    table = _table(tmp_path)
    _proc(tmp_path, 7, uid=1000, start_ticks=99)
    record = table.note_start(7)
    assert record.start_ticks == 99
    assert isinstance(record.start_ticks, int)


# --- PID reuse: the risk the table introduces ------------------------------

def test_a_reused_pid_does_not_answer_for_the_earlier_generation(tmp_path):
    """The dangerous case, and the reason generations are kept.

    A network event from before the reuse must not be attributed to the
    workload that now holds the number.
    """
    clock = Clock()
    table = _table(tmp_path, clock)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    first_event = clock.now
    clock.advance(1)
    table.note_exit(4242)

    clock.advance(30)
    _proc(tmp_path, 4242, uid=1600, start_ticks=222)   # same pid, new process
    table.note_start(4242)
    second_event = clock.now

    first = table.resolve(_observation(4242, first_event), fall_back_to_proc=False)
    second = table.resolve(_observation(4242, second_event), fall_back_to_proc=False)
    assert first.process.entity.identifier == "1500"
    assert second.process.entity.identifier == "1600"
    assert first.process.start_ticks != second.process.start_ticks


def test_an_event_from_a_gap_between_generations_is_not_attributed(tmp_path):
    """A pid that was free when the event happened belongs to nobody."""
    clock = Clock()
    table = _table(tmp_path, clock)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    clock.advance(1)
    table.note_exit(4242)
    gap = clock.now + timedelta(seconds=30)

    clock.advance(60)
    _proc(tmp_path, 4242, uid=1600, start_ticks=222)
    table.note_start(4242)

    resolved = table.resolve(_observation(4242, gap), fall_back_to_proc=False)
    assert resolved.process.entity is None, (
        "an event from a reuse gap was attributed to a live process")
    assert table.stats.generation_mismatch >= 1


def test_an_event_before_the_process_started_is_not_attributed(tmp_path):
    clock = Clock()
    table = _table(tmp_path, clock)
    before = clock.now - timedelta(minutes=5)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    resolved = table.resolve(_observation(4242, before), fall_back_to_proc=False)
    assert resolved.process.entity is None


def test_a_second_start_closes_the_previous_generation(tmp_path):
    """An exit notification can be missed. Two live generations of one pid is
    impossible, so the older one must be treated as gone."""
    clock = Clock()
    table = _table(tmp_path, clock)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    clock.advance(10)
    _proc(tmp_path, 4242, uid=1600, start_ticks=222)
    table.note_start(4242)

    generations = table._by_pid[4242]
    assert generations[0].exited_at is not None, (
        "the superseded generation was left open and can still answer")


def test_the_clock_tolerance_does_not_span_a_reuse(tmp_path):
    """Slack covers timestamp reconstruction, not a different process."""
    clock = Clock()
    table = _table(tmp_path, clock)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    clock.advance(0.2)
    table.note_exit(4242)
    exited = clock.now
    clock.advance(600)
    _proc(tmp_path, 4242, uid=1600, start_ticks=222)
    table.note_start(4242)

    long_after = exited + timedelta(seconds=300)
    assert table.resolve(_observation(4242, long_after),
                         fall_back_to_proc=False).process.entity is None


# --- what it refuses to do -------------------------------------------------

def test_an_unattributable_observation_is_left_alone(tmp_path):
    """Interrupt context already discarded the pid. Re-deriving one would
    undo that decision."""
    table = _table(tmp_path)
    observation = NetworkObservation(
        observation_id="netobs-000000000002",
        operation=NetworkOperation.CONNECT_ATTEMPT, transport=Transport.TCP,
        direction=Direction.OUTBOUND,
        process=ProcessRef(pid=0, confidence=AttributionConfidence.NONE),
        local=None, remote=Endpoint("10.0.0.3", 443, AddressFamily.IPV4),
        observed_at=T0, sensor_id="tracefs_network")
    assert table.resolve(observation) is observation


def test_an_unknown_pid_with_no_proc_entry_stays_unresolved(tmp_path):
    table = _table(tmp_path)
    resolved = table.resolve(_observation(9999, T0))
    assert resolved.process.entity is None
    assert table.stats.unresolved == 1


def test_a_process_without_a_readable_uid_is_recorded_but_not_used(tmp_path):
    """Knowing a pid existed is weaker than knowing its uid, and the table
    must not invent the difference."""
    clock = Clock()
    table = _table(tmp_path, clock)
    record = table.note_start(5555)          # no /proc entry at all
    assert record is not None
    assert record.uid is None
    assert not record.enriched_live
    assert table.resolve(_observation(5555, clock.now),
                         fall_back_to_proc=False).process.entity is None


def test_the_fallback_to_proc_is_available_for_processes_predating_the_table(tmp_path):
    """An agent that just started has an empty table and a host full of
    running processes."""
    table = _table(tmp_path)
    _proc(tmp_path, 8888, uid=1700, start_ticks=333)
    resolved = table.resolve(_observation(8888, T0))
    assert resolved.process.entity.identifier == "1700"
    assert table.stats.resolved_from_proc == 1


# --- bounds ----------------------------------------------------------------

def test_exited_processes_age_out(tmp_path):
    clock = Clock()
    table = _table(tmp_path, clock, retention=timedelta(seconds=30))
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    table.note_exit(4242)
    clock.advance(31)
    _proc(tmp_path, 4243, uid=1500, start_ticks=112)
    table.note_start(4243)                    # triggers eviction
    assert 4242 not in table._by_pid
    assert table.stats.evicted_for_age >= 1


def test_a_live_process_is_not_evicted_by_age(tmp_path):
    """Only exited generations age out. Evicting a running process would
    make its connections unattributable while it is still connecting."""
    clock = Clock()
    table = _table(tmp_path, clock, retention=timedelta(seconds=1))
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.note_start(4242)
    clock.advance(600)
    _proc(tmp_path, 4243, uid=1500, start_ticks=112)
    table.note_start(4243)
    assert 4242 in table._by_pid


def test_the_table_is_bounded_by_size(tmp_path):
    """A table fed by every fork on a busy host is otherwise a memory attack
    reachable by anyone who can start processes."""
    clock = Clock()
    table = _table(tmp_path, clock, max_processes=20)
    for pid in range(1000, 1100):
        _proc(tmp_path, pid, uid=1500, start_ticks=pid)
        table.note_start(pid)
    assert table.tracked <= 20
    assert table.stats.evicted_for_size >= 1


def test_generations_per_pid_are_bounded(tmp_path):
    clock = Clock()
    table = _table(tmp_path, clock)
    for generation in range(50):
        _proc(tmp_path, 4242, uid=1500 + generation, start_ticks=generation)
        table.note_start(4242)
        clock.advance(1)
    assert len(table._by_pid[4242]) <= 4


# --- ingest ----------------------------------------------------------------

@pytest.mark.parametrize("kind", ["host.process.exec", "host.process.fork"])
def test_a_start_event_feeds_the_table(tmp_path, kind):
    table = _table(tmp_path)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.ingest({"kind": kind, "attributes": {"pid": 4242}})
    assert table.stats.observed_starts == 1


def test_an_exit_event_closes_the_generation(tmp_path):
    table = _table(tmp_path)
    _proc(tmp_path, 4242, uid=1500, start_ticks=111)
    table.ingest({"kind": "host.process.exec", "attributes": {"pid": 4242}})
    table.ingest({"kind": "host.process.exit", "attributes": {"pid": 4242}})
    assert table._by_pid[4242][-1].exited_at is not None


@pytest.mark.parametrize("event", [
    {}, {"kind": "host.process.exec"}, {"kind": "x", "attributes": {"pid": "x"}},
    {"kind": "host.process.exec", "attributes": {"pid": None}},
    {"kind": "unrelated.event", "attributes": {"pid": 1}}, None, 42, "exec"])
def test_a_malformed_event_is_ignored_rather_than_raising(tmp_path, event):
    """The table is fed from a sensor reader thread; raising there would
    stop process notifications entirely."""
    table = _table(tmp_path)
    table.ingest(event)


def test_health_reports_the_residual_limitation(tmp_path):
    """The window this does not close is stated in the data, not only in a
    docstring."""
    limitation = _table(tmp_path).health()["limitation"]
    assert "in-kernel" in limitation


# --- KF-76 and KF-77: pid reuse must not resolve toward the newer process ---

def _generations(table: ProcessTable, *, pid: int = 4242) -> None:
    """Two consecutive generations of one pid, the second replacing the
    first the instant it exits. This is the pid-reuse case the module
    exists for, built directly so the test does not depend on /proc."""
    old = ProcessRecord(pid=pid, uid=1001, start_ticks=100, comm="victim",
                        exe="/usr/bin/victim", first_seen=T0,
                        exited_at=T0 + timedelta(seconds=10))
    new = ProcessRecord(pid=pid, uid=1002, start_ticks=200, comm="attacker",
                        exe="/usr/bin/attacker",
                        first_seen=T0 + timedelta(seconds=10))
    with table._lock:
        table._by_pid[pid] = [old, new]


@pytest.mark.parametrize("offset", [8.0, 9.0, 9.5, 10.0, 10.5, 11.0, 12.0])
def test_an_overlapping_generation_is_refused_not_resolved(tmp_path, offset):
    """`alive_at` widens each window by its 2s clock tolerance at BOTH
    ends, so consecutive generations of one pid overlap by up to 4s, and
    `lookup` returned `matching[-1]` -- the newest. A connection made by
    the process that was really running was therefore attributed to the one
    that replaced it, which is the exact misattribution direction this
    module exists to prevent. Measured before the fix: every offset in this
    list resolved to `attacker`, including t0+8 and t0+9, two seconds
    before that process existed at all."""
    table = _table(tmp_path)
    _generations(table)
    moment = T0 + timedelta(seconds=offset)
    record, outcome = table.lookup_detail(4242, moment)
    assert record is None
    assert outcome == "ambiguous"
    assert table.stats.generation_ambiguous >= 1


def test_an_unambiguous_generation_still_resolves(tmp_path):
    """Negative control. Refusing every overlapping lookup is only correct
    if a non-overlapping one still answers."""
    table = _table(tmp_path)
    _generations(table)
    record, outcome = table.lookup_detail(4242, T0 + timedelta(seconds=2))
    assert outcome == "hit"
    assert record is not None and record.comm == "victim"
    record, outcome = table.lookup_detail(4242, T0 + timedelta(seconds=30))
    assert outcome == "hit"
    assert record is not None and record.comm == "attacker"


def test_an_ambiguous_observation_is_not_attributed_to_either(tmp_path):
    table = _table(tmp_path)
    _generations(table)
    observation = _observation(4242, T0 + timedelta(seconds=9.5))
    resolved = table.resolve(observation)
    assert resolved.process.confidence is AttributionConfidence.PID_ONLY
    assert table.stats.refused_reused_pid == 1
    assert table.stats.resolved_from_proc == 0


def test_a_detected_reuse_boundary_does_not_fall_back_to_proc(tmp_path):
    """`lookup` returned None both for "pid unknown" and for "pid known,
    reused across this moment". `resolve` could not tell them apart, so
    after counting a generation_mismatch it asked /proc, which can only
    report the pid's CURRENT occupant -- undoing the generation check three
    lines after making it, and labelling the result CORRELATED."""
    _proc(tmp_path, 4242, uid=1002, start_ticks=200)
    table = _table(tmp_path)
    with table._lock:
        table._by_pid[4242] = [
            ProcessRecord(pid=4242, uid=1001, start_ticks=100, comm="victim",
                          exe="/usr/bin/victim", first_seen=T0,
                          exited_at=T0 + timedelta(seconds=10))]
    # Long after that generation exited: a reuse boundary, not ignorance.
    observation = _observation(4242, T0 + timedelta(seconds=600))
    resolved = table.resolve(observation)
    assert resolved.process.confidence is AttributionConfidence.PID_ONLY, (
        "the current occupant of a reused pid is provably the wrong answer")
    assert table.stats.generation_mismatch == 1
    assert table.stats.refused_reused_pid == 1
    assert table.stats.resolved_from_proc == 0


def test_a_genuinely_unknown_pid_still_falls_back_to_proc(tmp_path):
    """The negative control that keeps the fix honest: refusing the
    fallback for a *known* reuse boundary must not disable it for a pid the
    table never saw, which is the case the fallback exists for."""
    _proc(tmp_path, 7777, uid=1500, start_ticks=5550000)
    table = _table(tmp_path)
    resolved = table.resolve(_observation(7777, T0 + timedelta(seconds=5)))
    assert resolved.process.confidence is AttributionConfidence.CORRELATED
    assert table.stats.resolved_from_proc == 1
    assert table.stats.refused_reused_pid == 0


# --- an exec is not a new process (KF-102) ---------------------------------
#
# `ingest` routed `.fork` and `.exec` both to `note_start`, which appends a
# generation, so an ordinary process -- fork, then exec -- held two
# generations of one pid. `alive_at` widens each window by the clock
# tolerance at both ends, so the two overlapped and every lookup inside the
# overlap was refused as ambiguous. Measured on REF-VM: 25 starts, 18
# lookups, 18 ambiguous, 18 refused, zero resolved. The symptom was the
# reuse guard of KF-76 appearing to earn its place.
#
# The dangerous half of the fix is the other direction: an exec must NOT be
# folded into a generation that the kernel says is a different process
# instance, because that is the misattribution the module exists to stop.


class TestAnExecUpdatesRatherThanAppends:

    def test_an_exec_does_not_create_a_second_generation(self, tmp_path):
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(0.05)
        table.note_exec(4242)
        assert table.stats.observed_execs == 1
        assert len(table._by_pid[4242]) == 1

    def test_the_exec_is_resolvable_not_ambiguous(self, tmp_path):
        """The behaviour the defect destroyed, end to end."""
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(0.05)
        table.note_exec(4242)
        clock.advance(0.1)
        resolved = table.resolve(_observation(4242, clock.now),
                                 fall_back_to_proc=False)
        assert resolved.process.confidence is AttributionConfidence.CORRELATED
        assert resolved.process.entity.identifier == "1500"
        assert table.stats.generation_ambiguous == 0
        assert table.stats.refused_reused_pid == 0

    def test_two_note_starts_still_make_two_generations(self, tmp_path):
        """Negative control. If fork no longer appends, pid reuse is invisible."""
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(0.05)
        _proc(tmp_path, 4242, uid=1600, start_ticks=222)
        table.note_start(4242)
        assert len(table._by_pid[4242]) == 2

    def test_the_window_is_not_shrunk_by_the_exec(self, tmp_path):
        """A connection made between fork and exec must still resolve.

        Moving `first_seen` forward to the exec would leave that connection
        outside the generation's window, and the process it belongs to
        unattributable for the gap.
        """
        clock = Clock()
        table = _table(tmp_path, clock)
        started = clock.now
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(5.0)
        table.note_exec(4242)
        assert table._by_pid[4242][-1].first_seen == started

    def test_the_exec_refreshes_what_changed(self, tmp_path):
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=0, start_ticks=111, comm="setpriv")
        table.note_start(4242)
        # setpriv drops privilege and execs the workload in the same pid.
        _proc(tmp_path, 4242, uid=1500, start_ticks=111, comm="worker")
        clock.advance(0.05)
        table.note_exec(4242)
        record = table._by_pid[4242][-1]
        assert record.uid == 1500
        assert record.comm == "worker"
        assert record.start_ticks == 111


class TestAnExecIsNotFoldedAcrossProcessInstances:
    """The safety half. A folded exec that crossed a reuse boundary would
    attribute one workload's connection to another."""

    def test_a_different_start_time_is_a_different_instance(self, tmp_path):
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        # The exit notification was lost and the pid was reused.
        clock.advance(0.05)
        _proc(tmp_path, 4242, uid=1600, start_ticks=999)
        table.note_exec(4242)
        assert table.stats.generation_mismatch == 1
        assert len(table._by_pid[4242]) == 2
        assert table._by_pid[4242][0].exited_at is not None
        assert table._by_pid[4242][-1].uid == 1600

    def test_the_old_generation_still_answers_for_its_own_window(self, tmp_path):
        """Closing it must not erase it: it is still true about its window."""
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        early = clock.now
        clock.advance(30.0)
        _proc(tmp_path, 4242, uid=1600, start_ticks=999)
        table.note_exec(4242)
        record = table.lookup(4242, early)
        assert record is not None and record.uid == 1500

    def test_near_the_boundary_it_refuses_rather_than_guesses(self, tmp_path):
        """Inside the 2s clock tolerance both generations cover the moment.

        The old one is closed at the instant the new one opens, so a
        timestamp within the tolerance of that instant genuinely cannot be
        assigned -- and refusing is the answer, not picking the newer. This
        is the KF-76 guard doing the job it was written for, as opposed to
        firing on a duplicate the table invented (KF-102).
        """
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(30.0)
        _proc(tmp_path, 4242, uid=1600, start_ticks=999)
        table.note_exec(4242)
        clock.advance(0.1)
        assert table.lookup(4242, clock.now) is None
        assert table.stats.generation_ambiguous == 1

    def test_past_the_boundary_the_new_instance_answers(self, tmp_path):
        """Beyond the tolerance it must resolve, and to the NEW identity.

        Without this the refusal above could be satisfied by a table that
        never answers again after a mismatch, which is safe and useless.
        """
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        clock.advance(30.0)
        _proc(tmp_path, 4242, uid=1600, start_ticks=999)
        table.note_exec(4242)
        clock.advance(5.0)
        record = table.lookup(4242, clock.now)
        assert record is not None
        assert record.uid == 1600
        assert record.start_ticks == 999


class TestAnExecWithNothingToUpdate:

    def test_an_exec_for_an_unknown_pid_is_recorded_as_a_start(self, tmp_path):
        """A process that predates the table, and a sensor that reports exec
        but not fork, must not leave the table empty."""
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_exec(4242)
        assert table.stats.observed_starts == 1
        assert table._by_pid[4242][-1].uid == 1500

    def test_an_exec_after_an_exit_is_a_new_generation(self, tmp_path):
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        table.note_exit(4242)
        clock.advance(0.05)
        _proc(tmp_path, 4242, uid=1600, start_ticks=222)
        table.note_exec(4242)
        assert len(table._by_pid[4242]) == 2
        assert table._by_pid[4242][-1].uid == 1600

    @pytest.mark.parametrize("pid", [0, -1, -4242])
    def test_a_nonsense_pid_is_refused(self, tmp_path, pid):
        table = _table(tmp_path)
        assert table.note_exec(pid) is None
        assert table.stats.observed_execs == 0

    def test_an_unenrichable_exec_does_not_destroy_what_was_known(self,
                                                                 tmp_path):
        """No `/proc` for the exec: the earlier identity must survive."""
        clock = Clock()
        table = _table(tmp_path, clock)
        directory = _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        for child in directory.iterdir():
            child.unlink()
        directory.rmdir()
        clock.advance(0.05)
        table.note_exec(4242)
        record = table._by_pid[4242][-1]
        assert record.uid == 1500
        assert record.start_ticks == 111


class TestTheExecBoundaryGuardsItsInputs:
    """Mutation testing left these two reachable without any test failing."""

    @pytest.mark.parametrize("pid", ["4242", None, 4.5, True, [4242]])
    def test_a_non_integer_pid_is_refused_without_raising(self, tmp_path, pid):
        """The pid comes from a sensor decoding kernel bytes, so it is a
        trust boundary. The guard is `not isinstance(...) or pid <= 0`, and
        with `or` changed to `and` a string pid reaches `pid <= 0` and
        raises TypeError inside the ingest loop -- which would take out the
        whole drain, the shape of KF-92.
        """
        table = _table(tmp_path)
        assert table.note_exec(pid) is None
        assert table.stats.observed_execs == 0

    def test_a_process_that_exits_during_enrichment_is_not_folded_into(
            self, tmp_path, monkeypatch):
        """`/proc` is read outside the lock, so the generation can exit
        underneath it. Folding the exec into an already-closed generation
        would reopen a window that had legitimately ended.
        """
        import annulon.detect.process_table as module
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 4242, uid=1500, start_ticks=111)
        table.note_start(4242)
        original = module.enrich_pid

        def _exit_midway(pid, **kwargs):
            table.note_exit(pid)          # the race, made deterministic
            return original(pid, **kwargs)

        monkeypatch.setattr(module, "enrich_pid", _exit_midway)
        clock.advance(0.05)
        assert table.note_exec(4242) is None
        record = table._by_pid[4242][-1]
        assert record.exited_at is not None, (
            "the exec reopened a generation that had already closed")


class TestABooleanIsNotAPid:
    """KF-106. `isinstance(True, int)` is True in Python and `True > 0`, so
    `not isinstance(pid, int) or pid <= 0` admitted booleans and a `pid` of
    `true` in a decoded event became **pid 1** -- attributing a connection
    to init. `ingest` coerces with `int(pid)`, and `int(True)` is 1, so a
    JSON `true` arrived here as a plausible-looking pid.

    The same confusion was KF-90, where `schema_version: true` parsed as
    schema version 1. Every entry point is checked, because a shared
    boundary with four copies drifts.
    """

    @pytest.mark.parametrize("value", [True, False])
    def test_note_start_refuses_a_boolean(self, tmp_path, value):
        table = _table(tmp_path)
        assert table.note_start(value) is None
        assert table.stats.observed_starts == 0
        assert 1 not in table._by_pid

    @pytest.mark.parametrize("value", [True, False])
    def test_note_exec_refuses_a_boolean(self, tmp_path, value):
        table = _table(tmp_path)
        assert table.note_exec(value) is None
        assert 1 not in table._by_pid

    @pytest.mark.parametrize("value", [True, False])
    def test_note_credential_change_refuses_a_boolean(self, tmp_path, value):
        table = _table(tmp_path)
        assert table.note_credential_change(value) is None
        assert 1 not in table._by_pid

    @pytest.mark.parametrize("value", [True, False])
    def test_note_exit_refuses_a_boolean(self, tmp_path, value):
        """A boolean here would close init's generation if one existed."""
        clock = Clock()
        table = _table(tmp_path, clock)
        _proc(tmp_path, 1, uid=0, start_ticks=1)
        table.note_start(1)
        table.note_exit(value)
        assert table._by_pid[1][-1].exited_at is None
        assert table.stats.observed_exits == 0

    def test_a_boolean_pid_through_ingest_is_counted_not_attributed(self,
                                                                   tmp_path):
        """The path a real event would take."""
        table = _table(tmp_path)
        table.ingest({"event_type": "host.process.exec",
                      "attributes": {"pid": True}})
        assert 1 not in table._by_pid
        assert table.stats.observed_starts == 0
        assert table.stats.ingest_uninterpretable == 1

    def test_a_real_pid_of_one_still_works(self, tmp_path):
        """Negative control: pid 1 is a legitimate pid, and refusing it
        would be a different defect."""
        table = _table(tmp_path)
        _proc(tmp_path, 1, uid=0, start_ticks=1)
        assert table.note_start(1) is not None
        assert table._by_pid[1][-1].uid == 0
