"""A live process table, so identity is captured before the process exits.

Measured on the reference host: resolving a network event's pid by reading
`/proc` afterwards succeeded 34 times and found the process already gone 30
times. Nearly half of short-lived connections could not be attributed, and
the observation stayed correct but weak (KF-49).

The `/proc` read is late by construction. The process connector is not: it
delivers a fork or exec notification *while the process is running*, which
is the moment its uid and start time can still be read. This table is fed by
that stream and keeps what it learned, so a network event arriving after the
process has exited still resolves.

That is why this, rather than eBPF, is the strongest **justified** tier
today. eBPF would capture `start_boottime` inside the kernel at the instant
of the connect, which is strictly better and removes the last race. It also
costs a compiler, BTF and a maintained probe. This reuses a sensor that has
already been physically validated on the reference profile and needs
nothing new — so it is what the evidence supports building now, and
`NETWORK_TELEMETRY_INKERNEL` (ADR-062; named for eBPF until then) stays
an honest NOT_RUN rather than a plan nobody
has measured.

**PID reuse is handled by generation, not by hope.** The table keeps a short
history per pid, each entry carrying the window it was alive for. A lookup
takes the event's timestamp and returns the generation that was running
*then*. A pid whose current occupant started after the event does not answer
for it.
"""

from __future__ import annotations

import threading
import time
from bisect import insort
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from annulon.agent.enrichment import ProcessDetails, enrich_pid
from annulon.identity import EntityKind, EntityRef
from annulon.network.contract import (
    AttributionConfidence, NetworkObservation, ProcessRef,
)

__all__ = ["ProcessRecord", "ProcessTable", "ProcessTableStats",
           "MAX_TRACKED_PROCESSES", "DEFAULT_RETENTION"]

#: Bounded, because a table fed by every fork on a busy host is otherwise a
#: memory attack reachable by anyone who can start processes.
MAX_TRACKED_PROCESSES = 32_768
#: How long an exited process stays resolvable. Long enough that a network
#: event delayed through the queue still finds its process, short enough
#: that the table does not become a log.
DEFAULT_RETENTION = timedelta(minutes=10)


def _usable_pid(value) -> int | None:
    """A pid from a sensor, or ``None``.

    `isinstance(True, int)` is True in Python, so `not isinstance(pid, int)`
    admits booleans and `True > 0`: a `pid` of `true` in a decoded event
    became **pid 1**, and a connection would have been attributed to init.
    The same confusion was KF-90, where `schema_version: true` parsed as
    schema version 1 (KF-106).

    Shared rather than repeated at each entry point, because four copies of
    a boundary check are four chances for one of them to be the old shape.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _as_int(value) -> int | None:
    """A `/proc` field as an integer, or ``None`` when it is not one."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class ProcessRecord:
    """One generation of one pid, and when it was alive."""

    pid: int
    uid: int | None
    start_ticks: int | None
    comm: str
    exe: str
    first_seen: datetime
    exited_at: datetime | None = None
    #: True when `/proc` could be read while the process still existed. A
    #: record built after the fact is weaker and says so.
    enriched_live: bool = True

    def alive_at(self, moment: datetime, *,
                 tolerance: timedelta = timedelta(seconds=2)) -> bool:
        """Whether this generation was running at ``moment``.

        The tolerance covers clock reconstruction: a network observation's
        time is rebuilt from boot time plus a trace timestamp, and boot time
        has one-second resolution. It is slack on *our* arithmetic, not a
        grace period -- a generation that exited long before the event still
        does not answer for it.
        """
        if moment + tolerance < self.first_seen:
            return False
        if self.exited_at is not None and moment - tolerance > self.exited_at:
            return False
        return True

    @property
    def instance_key(self) -> str | None:
        if self.start_ticks is None:
            return None
        return f"{self.pid}@{self.start_ticks}"

    def to_dict(self) -> dict:
        return {"pid": self.pid, "uid": self.uid,
                "start_ticks": self.start_ticks, "comm": self.comm,
                "first_seen": self.first_seen.isoformat(),
                "exited_at": self.exited_at.isoformat() if self.exited_at else None,
                "enriched_live": self.enriched_live,
                "instance_key": self.instance_key}


#: Why ``lookup_detail`` answered as it did.
HIT = "hit"
UNKNOWN_PID = "unknown_pid"
REUSE_BOUNDARY = "reuse_boundary"
AMBIGUOUS = "ambiguous"


@dataclass
class ProcessTableStats:
    observed_starts: int = 0
    observed_exits: int = 0
    enriched_live: int = 0
    enrichment_failed: int = 0
    evicted_for_age: int = 0
    evicted_for_size: int = 0
    resolved_from_table: int = 0
    resolved_from_proc: int = 0
    unresolved: int = 0
    generation_mismatch: int = 0
    #: Two generations of one pid both matched the moment. Possible only
    #: because `alive_at` widens each window by its clock tolerance at both
    #: ends, so consecutive generations overlap by up to twice it. Counted
    #: rather than silently resolved toward the newest (KF-76).
    generation_ambiguous: int = 0
    #: The table positively knew the pid had been reused across the moment,
    #: so the `/proc` fallback was refused instead of answering with the
    #: pid's current occupant (KF-77).
    refused_reused_pid: int = 0
    #: A second start notification for a pid that the kernel says is the
    #: same process instance -- the exec after a fork. Folded into the
    #: existing generation rather than recorded as a new one, because two
    #: generations for one process made every normal process ambiguous and
    #: therefore unattributable (KF-102).
    coalesced_same_instance: int = 0
    #: Exec notifications folded into an existing generation. An exec
    #: replaces a process's image without creating a process, so it must
    #: not add a generation (KF-102).
    observed_execs: int = 0
    #: Events `ingest` was handed and could not interpret. Counted because
    #: this reader accepts several event shapes on purpose, and a tolerant
    #: reader that drops silently is how it came to accept none of the real
    #: ones (KF-100): every connector event was discarded for a year
    #: because they carry `event_type` and this looked only for `kind`.
    ingest_uninterpretable: int = 0

    def to_dict(self) -> dict:
        return dict(vars(self))


class ProcessTable:
    """Process identity, captured early and kept briefly.

    Thread-safe because the connector feeds it from its own reader while the
    network pipeline reads it.
    """

    def __init__(self, *, host_id: str, boot_id: str,
                 retention: timedelta = DEFAULT_RETENTION,
                 max_processes: int = MAX_TRACKED_PROCESSES,
                 proc_root: str = "/proc",
                 clock=None) -> None:
        self._host_id = host_id
        self._boot_id = boot_id
        self._retention = retention
        self._max = max_processes
        self._proc_root = proc_root
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        #: pid -> generations, oldest first. A list because pid reuse is the
        #: whole point; a dict keyed by pid alone would overwrite the
        #: generation that the event in flight belongs to.
        self._by_pid: dict[int, list[ProcessRecord]] = {}
        self._lock = threading.Lock()
        self.stats = ProcessTableStats()

    # -- being fed --------------------------------------------------------

    def note_start(self, pid: int, *, when: datetime | None = None) -> ProcessRecord | None:
        """Record a process the connector just told us about.

        Enrichment happens here, immediately, because here is the only place
        the process is known to exist. Everything downstream reads the record
        rather than `/proc`.
        """
        pid = _usable_pid(pid)
        if pid is None:
            return None
        moment = when or self._clock()
        self.stats.observed_starts += 1
        details = enrich_pid(pid, capture_argv=False, root=self._proc_root)
        # `complete` also covers argv and exe, which are deliberately not
        # captured here. What attribution needs is a uid and a start time,
        # so that is what "live" means -- requiring `complete` would discard
        # a perfectly usable identity because an unrelated field was absent.
        live = details.uid is not None and details.start_ticks is not None
        if live:
            self.stats.enriched_live += 1
        else:
            # The process was gone before we could read it. Recorded anyway:
            # knowing a pid existed at a time is weaker than knowing its uid,
            # and still better than nothing.
            self.stats.enrichment_failed += 1
        record = ProcessRecord(
            pid=pid, uid=details.uid,
            # `enrich_pid` returns the raw `/proc` field, which is text. The
            # contract requires an integer, and coercing at the boundary is
            # right here where the value is read -- passing a string onward
            # would fail in whichever consumer happened to touch it first.
            start_ticks=_as_int(details.start_ticks),
            comm=details.comm or "", exe=details.exe or "",
            first_seen=moment, enriched_live=live)
        with self._lock:
            generations = self._by_pid.setdefault(pid, [])
            previous = generations[-1] if generations else None
            # **An exec is not a new process.** The connector reports fork
            # and exec separately, and both arrive as a start, so an
            # ordinary process -- fork, then exec -- produced two
            # generations of one pid. `alive_at` widens each window by the
            # clock tolerance at both ends, so the two then overlapped and
            # every lookup landed on `generation_ambiguous` and was
            # refused. Measured on REF-VM before this change: 25 starts
            # ingested, 18 observations, 18 ambiguous, 18 refused, zero
            # resolved -- the reuse guard of KF-76 firing on a duplicate
            # this table created itself, and the symptom was the guard
            # appearing to work (KF-102).
            #
            # `start_ticks` is the kernel's own process start time and does
            # not change across exec, so it separates the two cases without
            # guessing. Two notifications carrying the same pid and the
            # same start time are the same process instance.
            same_instance = (
                previous is not None
                and previous.exited_at is None
                and record.start_ticks is not None
                and previous.start_ticks == record.start_ticks)
            if same_instance:
                # Keep the earlier `first_seen`: the instance began then,
                # and moving it forward would shrink the window a
                # connection made between fork and exec falls in.
                generations[-1] = replace(
                    previous,
                    uid=(record.uid if record.uid is not None
                         else previous.uid),
                    start_ticks=previous.start_ticks,
                    comm=record.comm or previous.comm,
                    exe=record.exe or previous.exe,
                    enriched_live=previous.enriched_live or record.enriched_live)
                self.stats.coalesced_same_instance += 1
                record = generations[-1]
            else:
                generations.append(record)
                # Two live generations of one pid cannot both be current;
                # the older one must have exited even if we missed the
                # notification.
                if len(generations) > 1 and generations[-2].exited_at is None:
                    generations[-2] = replace(generations[-2],
                                              exited_at=moment)
                if len(generations) > 4:
                    del generations[0]
        self._evict(moment)
        return record

    def note_exec(self, pid: int, *, when: datetime | None = None) -> ProcessRecord | None:
        """Refresh the generation an exec replaced the image of.

        An exec keeps the pid, keeps the kernel start time, and changes the
        program. So it must update the existing generation rather than
        create one: a second generation for the same running process makes
        the pid ambiguous at every moment both windows cover, and the reuse
        guard then refuses to attribute anything at all.

        If there is no live generation, the process predates the table --
        this is the first thing heard about it -- and the exec is recorded
        as a start. That also covers a sensor that reports exec but not
        fork, which must not end up with an empty table.
        """
        pid = _usable_pid(pid)
        if pid is None:
            return None
        moment = when or self._clock()
        with self._lock:
            generations = self._by_pid.get(pid)
            live = (generations[-1] if generations
                    and generations[-1].exited_at is None else None)
        if live is None:
            return self.note_start(pid, when=moment)

        self.stats.observed_execs += 1
        details = enrich_pid(pid, capture_argv=False, root=self._proc_root)
        with self._lock:
            generations = self._by_pid.get(pid) or []
            if not generations or generations[-1].exited_at is not None:
                # It exited while `/proc` was being read. Leave the record
                # as it stands: it is still true about the window it names.
                return None
            previous = generations[-1]
            start_ticks = _as_int(details.start_ticks)
            if (start_ticks is not None and previous.start_ticks is not None
                    and start_ticks != previous.start_ticks):
                # The kernel says this is a DIFFERENT process instance, so
                # the pid was reused and the exit was missed. Not folded in:
                # that is exactly the misattribution this module exists to
                # prevent. Closed and recorded as a new generation.
                self.stats.generation_mismatch += 1
                generations[-1] = replace(previous, exited_at=moment)
                record = ProcessRecord(
                    pid=pid, uid=details.uid, start_ticks=start_ticks,
                    comm=details.comm or "", exe=details.exe or "",
                    first_seen=moment,
                    enriched_live=details.uid is not None
                    and start_ticks is not None)
                generations.append(record)
                if len(generations) > 4:
                    del generations[0]
                return record
            # Same instance. Keep `first_seen`: the process began then, and
            # moving it forward would shrink the window a connection made
            # between fork and exec falls in.
            updated = replace(
                previous,
                uid=details.uid if details.uid is not None else previous.uid,
                start_ticks=(previous.start_ticks if previous.start_ticks
                             is not None else start_ticks),
                comm=details.comm or previous.comm,
                exe=details.exe or previous.exe,
                enriched_live=(previous.enriched_live
                               or details.uid is not None))
            generations[-1] = updated
        return updated

    def note_credential_change(self, pid: int, *,
                               when: datetime | None = None) -> ProcessRecord | None:
        """A process changed uid. That is a new identity, not an edit.

        The connector reports `PROC_EVENT_UID` separately from exec, and a
        process that drops privilege mid-life has two identities across its
        lifetime. Overwriting the uid in place would retroactively
        re-attribute connections it made *before* the change, which is the
        same error as answering for a reused pid.

        So the current generation is closed and a new one opened. A lookup
        by event time then lands on whichever identity was in force.
        """
        pid = _usable_pid(pid)
        if pid is None:
            return None
        moment = when or self._clock()
        details = enrich_pid(pid, capture_argv=False, root=self._proc_root)
        if details.uid is None:
            return None
        with self._lock:
            generations = self._by_pid.get(pid)
            if generations and generations[-1].uid == details.uid:
                return generations[-1]          # nothing actually changed
            if generations and generations[-1].exited_at is None:
                generations[-1] = replace(generations[-1], exited_at=moment)
        return self.note_start(pid, when=moment)

    def note_exit(self, pid: int, *, when: datetime | None = None) -> None:
        pid = _usable_pid(pid)
        if pid is None:
            return
        moment = when or self._clock()
        self.stats.observed_exits += 1
        with self._lock:
            generations = self._by_pid.get(pid)
            if not generations:
                return
            if generations[-1].exited_at is None:
                generations[-1] = replace(generations[-1], exited_at=moment)

    def ingest(self, event) -> None:
        """Feed a process-sensor event straight in.

        Accepts an event whose type ends in `.exec`, `.fork`, `.exit` or
        `.credential_change` and which carries a pid, so the table is not
        coupled to one sensor's event class.

        **It read only `kind`, and the one real sensor carries
        `event_type`.** `ProcConnectorSensor` emits `host.process.exec` and
        friends in an `Event` whose field is `event_type`, so
        `getattr(event, "kind", "")` was always empty and every real event
        was dropped here without a trace. Measured on REF-VM before the
        fix: the sensor delivered 150 events for 50 processes, the agent
        wired the table, and the table recorded `observed_starts: 0` while
        the report's `attribution_tier` said it was "fed by the netlink
        process connector". The 40-of-40 attribution figure came from the
        experiment harness, which calls `note_start` directly and so never
        crossed this boundary (KF-100).

        An event that matches nothing is now counted. The tolerance here is
        deliberate -- a second sensor should not have to adopt one event
        class -- but a tolerant reader that discards in silence cannot be
        distinguished from a quiet host, which is the failure this project
        keeps meeting.
        """
        kind = ""
        for attribute in ("event_type", "kind"):
            value = getattr(event, attribute, None)
            if value is None and isinstance(event, dict):
                value = event.get(attribute)
            if value:
                kind = str(value)
                break
        attributes = getattr(event, "attributes", None)
        if attributes is None and isinstance(event, dict):
            attributes = event.get("attributes", {})
        pid = (attributes or {}).get("pid")
        # `int(True)` is 1, so coercing here LAUNDERED a boolean into a
        # plausible pid and the downstream guards -- which do reject
        # booleans -- never saw one. A coercion at a trust boundary has to
        # refuse the types it cannot meaningfully convert before it
        # converts, or it manufactures valid-looking input (KF-106).
        if isinstance(pid, bool):
            self.stats.ingest_uninterpretable += 1
            return
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            self.stats.ingest_uninterpretable += 1
            return
        if kind.endswith(".exit"):
            self.note_exit(pid)
        elif kind.endswith(".credential_change"):
            self.note_credential_change(pid)
        elif kind.endswith(".exec"):
            # **An exec does not create a process.** Routing it to
            # `note_start` alongside fork gave every ordinary process two
            # generations of one pid, which `alive_at` then found
            # ambiguous, so the reuse guard refused every lookup. Measured
            # on REF-VM: 54 starts ingested, 40 lookups, 40 ambiguous, 40
            # refused, zero resolved (KF-102). The kernel already
            # distinguishes the two notifications; nothing had to be
            # inferred.
            self.note_exec(pid)
        elif kind.endswith(".fork"):
            self.note_start(pid)
        else:
            self.stats.ingest_uninterpretable += 1

    # -- being read -------------------------------------------------------

    def lookup(self, pid: int, moment: datetime) -> ProcessRecord | None:
        """The generation of ``pid`` that was running at ``moment``."""
        return self.lookup_detail(pid, moment)[0]

    def lookup_detail(self, pid: int,
                      moment: datetime) -> tuple[ProcessRecord | None, str]:
        """``lookup`` plus *why* it answered that way.

        ``lookup`` alone returned ``None`` for three different situations,
        and the caller could not tell them apart. That mattered because two
        of them mean "the current occupant of this pid is provably the
        wrong answer" while the third means "we have no information", and
        `resolve` was treating all three as the third (KF-77).
        """
        with self._lock:
            generations = list(self._by_pid.get(pid, ()))
        if not generations:
            return None, UNKNOWN_PID
        matching = [r for r in generations if r.alive_at(moment)]
        if not matching:
            # The pid is known, but no generation covers this time. That is
            # a reuse boundary, and answering with the current occupant would
            # attribute one workload's connection to another.
            self.stats.generation_mismatch += 1
            return None, REUSE_BOUNDARY
        if len(matching) > 1:
            # More than one generation of one pid cannot genuinely have been
            # running at one moment; the overlap is an artefact of the clock
            # tolerance. Returning `matching[-1]` resolved it toward the
            # newest, which is the direction this module exists to prevent:
            # a connection made by the generation that was really running
            # was attributed to the one that replaced it -- including at
            # moments up to the tolerance BEFORE the newer one started
            # (KF-76). Ambiguity is refused instead.
            self.stats.generation_ambiguous += 1
            return None, AMBIGUOUS
        return matching[0], HIT

    def resolve(self, observation: NetworkObservation, *,
                fall_back_to_proc: bool = True) -> NetworkObservation:
        """Attach a workload identity, preferring the table over `/proc`.

        A table hit is `CORRELATED` and carries the start time recorded while
        the process was alive. A `/proc` fallback is for processes that
        predate the table -- it can only succeed if the process still exists,
        which is the case the table exists to stop depending on.
        """
        if not isinstance(observation, NetworkObservation):
            return observation
        process = observation.process
        if process.confidence is AttributionConfidence.NONE or process.pid <= 0:
            return observation

        record, outcome = self.lookup_detail(process.pid,
                                             observation.observed_at)
        if outcome in (REUSE_BOUNDARY, AMBIGUOUS):
            # The table knows this pid did not belong to one process across
            # this moment. `/proc` can only report the current occupant,
            # which is the misattribution the generation check just caught
            # -- so falling through to it would undo that check three lines
            # after making it, and label the result CORRELATED (KF-77).
            self.stats.refused_reused_pid += 1
            return observation
        if record is not None and record.uid is not None:
            self.stats.resolved_from_table += 1
            return replace(observation, process=replace(
                process, start_ticks=record.start_ticks,
                comm=record.comm[:64] or process.comm,
                entity=EntityRef(EntityKind.WORKLOAD,
                                 f"host={self._host_id};boot={self._boot_id}",
                                 str(record.uid)),
                confidence=AttributionConfidence.CORRELATED))

        if not fall_back_to_proc:
            self.stats.unresolved += 1
            return observation

        details = enrich_pid(process.pid, capture_argv=False,
                             root=self._proc_root)
        if details.uid is None:
            self.stats.unresolved += 1
            return observation
        # The process is still alive but the table never saw it start, so it
        # predates the agent. Usable, and no stronger than CORRELATED.
        self.stats.resolved_from_proc += 1
        return replace(observation, process=replace(
            process, start_ticks=_as_int(details.start_ticks),
            entity=EntityRef(EntityKind.WORKLOAD,
                             f"host={self._host_id};boot={self._boot_id}",
                             str(details.uid)),
            confidence=AttributionConfidence.CORRELATED))

    def resolve_all(self, observations, **kwargs) -> list[NetworkObservation]:
        return [self.resolve(o, **kwargs) for o in observations]

    # -- bounds -----------------------------------------------------------

    def _evict(self, now: datetime) -> None:
        cutoff = now - self._retention
        with self._lock:
            for pid in list(self._by_pid):
                generations = [
                    r for r in self._by_pid[pid]
                    if r.exited_at is None or r.exited_at > cutoff]
                if generations:
                    self._by_pid[pid] = generations
                else:
                    del self._by_pid[pid]
                    self.stats.evicted_for_age += 1
            # A hard ceiling as well as an age bound: a burst of short-lived
            # processes can exceed the size limit long before anything ages
            # out, and an unbounded table is a memory attack.
            while len(self._by_pid) > self._max:
                oldest = min(self._by_pid,
                             key=lambda p: self._by_pid[p][-1].first_seen)
                del self._by_pid[oldest]
                self.stats.evicted_for_size += 1

    @property
    def tracked(self) -> int:
        with self._lock:
            return len(self._by_pid)

    def health(self) -> dict:
        resolved = self.stats.resolved_from_table + self.stats.resolved_from_proc
        attempted = resolved + self.stats.unresolved
        return {
            "tracked_processes": self.tracked,
            "stats": self.stats.to_dict(),
            "attribution_rate": (round(resolved / attempted, 4)
                                 if attempted else None),
            "limitation": "a process that starts and connects before its "
                          "start notification is processed is still "
                          "unattributable; only an in-kernel capture at the "
                          "moment of the connect removes that window",
        }
