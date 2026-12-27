"""The network sensor: three tracepoints in a ring buffer Annulon owns.

Selected by measurement over `/proc` polling and eBPF (ADR-053). The whole
mechanism is a directory, three writes and a read, which is why it needs no
compiler, no libbpf and no BCC.

Three properties carry the design.

**The buffer is private.** Creating `/sys/kernel/tracing/instances/annulon`
gives a ring buffer no other tracer shares. Annulon cannot be starved by
another tool enabling events, and cannot starve one either — which matters
because a security sensor that fights the operator's debugging tools gets
turned off.

**Loss is measured, not assumed.** `per_cpu/cpuN/stats` reports `overrun` and
`dropped events`. Every batch of observations carries the loss counters that
were true when it was produced, so a consumer can tell "nothing happened"
from "we stopped being able to see". That distinction is the one this project
keeps finding defects in.

**Three probes, because no one of them can tell the whole truth — and the
obvious one is not the primary.** The syscall entry has the right process
context and the wrong content: tracefs renders its argument as a *pointer*,
so it cannot supply a destination, a port or even an address family, and it
fires for AF_UNIX connects too. Measured, that made the interpreter's own
startup look like four network connections (KF-45).

So the primary process-attributed event is the `TCP_CLOSE -> TCP_SYN_SENT`
transition from `inet_sock_set_state`. It is IP-only by construction, carries
`saddr`, `daddr`, `sport`, `dport`, `family` and `protocol`, and runs in task
context: **35 of 35 task-context transitions carried the correct PID.** The
syscall pair is kept for the outcome errno and for attempts that never reach
SYN_SENT. Measurement also showed all 500 successful connections returned
`EINPROGRESS`, so a sensor built on the exit alone would have called every
one a failure.

What this sensor cannot do is stated in :meth:`TracefsNetworkSensor.health`
rather than left for a reader to infer: it observes PIDs in its own
namespace, it cannot capture process start time in-kernel, and the process
context on a state transition is unreliable because that can run in softirq.
"""

from __future__ import annotations

import errno as errno_module
import fcntl
import os
import re
import select
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from annulon.collectors.base import SensorUnavailable

__all__ = [
    "TracefsNetworkSensor", "TracefsUnavailable", "RawEvent", "LossCounters",
    "TRACEFS_ROOT", "INSTANCE_NAME", "BROKER_STREAM",
    "INITIAL_PID_NAMESPACE_INODE", "REQUIRED_EVENTS", "DEFAULT_BUFFER_KB",
    "parse_trace_line", "read_kernel_loss",
]

TRACEFS_ROOT = Path("/sys/kernel/tracing")
_DEBUGFS_TRACING = Path("/sys/kernel/debug/tracing")
INSTANCE_NAME = "annulon_net"
#: The inode the kernel gives its initial PID namespace (PROC_PID_INIT_INO,
#: fixed since Linux 3.8). Every nested namespace has a different one.
INITIAL_PID_NAMESPACE_INODE = 0xEFFFFFFC
#: The name the broker serves this stream under (ADR-067). Defined here,
#: on the reading side, so the core never imports the broker's
#: provisioning module to learn it.
BROKER_STREAM = "tracefs_network"
REQUIRED_EVENTS = ("syscalls/sys_enter_connect", "syscalls/sys_exit_connect",
                   "sock/inet_sock_set_state")
#: Per-CPU, so the real allocation is this times the CPU count. Large enough
#: that an ordinary burst does not drop, small enough to bound memory.
DEFAULT_BUFFER_KB = 4096
#: The reader hands observations on through a bounded queue. Unbounded would
#: mean a slow consumer turns a traffic burst into an out-of-memory kill of
#: the security agent, which is a denial of service reachable by anyone who
#: can make network connections.
DEFAULT_QUEUE_LIMIT = 50_000


class TracefsUnavailable(SensorUnavailable):
    """This kernel or container cannot provide the sensor.

    Raised rather than degraded. A sensor that silently falls back to a
    weaker mechanism while keeping the stronger capability's name is how a
    blind spot becomes invisible.
    """


@dataclass(frozen=True)
class LossCounters:
    """What the kernel says it could not deliver.

    ``overrun`` counts events the ring buffer discarded because the reader
    was too slow. It is the honest measure of a blind window, and it travels
    with the observations rather than being queried separately, so a consumer
    cannot accidentally reason about events without it.
    """

    overrun: int = 0
    commit_overrun: int = 0
    dropped: int = 0
    #: Events the userspace queue refused because it was full. Distinct from
    #: kernel loss: this one is Annulon's own fault and is fixable by tuning.
    queue_dropped: int = 0
    #: False when the kernel's counters could not be read at all. A core
    #: that reads through a broker-supplied descriptor cannot see tracefs
    #: and asks the broker for them (ADR-067); when that fails the three
    #: kernel fields are zero because nothing is known, not because
    #: nothing was lost, and this is what tells the two apart.
    known: bool = True

    @property
    def total(self) -> int:
        return self.overrun + self.commit_overrun + self.dropped + self.queue_dropped

    @property
    def lossless(self) -> bool:
        return self.known and self.total == 0

    def to_dict(self) -> dict:
        return {"overrun": self.overrun, "commit_overrun": self.commit_overrun,
                "dropped": self.dropped, "queue_dropped": self.queue_dropped,
                "total": self.total, "lossless": self.lossless,
                "known": self.known}


_LOSS_KEYS = {"overrun": 0, "commit overrun": 1, "dropped events": 2}


def read_kernel_loss(instance: Path, *, strict: bool = False
                     ) -> tuple[int, int, int] | None:
    """Sum ``overrun``, ``commit overrun`` and ``dropped events`` over
    every CPU of one trace instance.

    Lenient by default, as the self-provisioning sensor always was: a
    file that cannot be read contributes nothing. ``strict`` is for a
    reader whose answer will be relayed as fact (the broker): there, a
    missing directory, no CPUs, an unreadable file or a counter that is
    absent or not a number returns ``None`` -- unknown -- rather than a
    sum that silently leaves a CPU out.
    """
    totals = [0, 0, 0]
    per_cpu = instance / "per_cpu"
    try:
        cpu_dirs = sorted(per_cpu.iterdir()) if per_cpu.is_dir() else []
    except OSError:
        cpu_dirs = []
    if strict and not cpu_dirs:
        return None
    for cpu_dir in cpu_dirs:
        stats = cpu_dir / "stats"
        try:
            text = stats.read_text()
        except OSError:
            if strict:
                return None
            continue
        seen = set()
        for line in text.splitlines():
            key, _, value = line.partition(":")
            index = _LOSS_KEYS.get(key.strip())
            if index is None:
                continue
            try:
                number = int(value.strip())
            except ValueError:
                if strict:
                    return None
                continue
            if number < 0:
                if strict:
                    return None
                continue
            totals[index] += number
            seen.add(index)
        if strict and len(seen) != len(_LOSS_KEYS):
            return None
    return totals[0], totals[1], totals[2]


@dataclass(frozen=True)
class RawEvent:
    """One parsed trace line, before it becomes a domain observation.

    Deliberately close to the kernel's wording. Normalisation into the
    Annulon contract happens one layer up, so the parser can be tested
    against real trace output without dragging the domain model in.
    """

    kind: str                  # sys_enter_connect | sys_exit_connect | inet_sock_set_state
    comm: str
    pid: int
    cpu: int
    timestamp: float           # seconds since boot, as tracefs reports it
    flags: str                 # e.g. "..s1." -- the 's' means softirq
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def in_softirq(self) -> bool:
        """Whether this ran in interrupt context.

        tracefs writes four latency flags: irqs-off, need-resched,
        hardirq/softirq, preempt-depth. The third is `.` in normal task
        context and `s`, `h` or `H` otherwise.

        When it is not `.`, the process context is whatever task happened to
        be scheduled rather than the one responsible, so `pid` and `comm`
        must not be used for attribution. The measured case is the
        `ESTABLISHED` transition, which runs in softirq when the completing
        ACK arrives.
        """
        return len(self.flags) > 2 and self.flags[2] in "shH"

    @property
    def attributable(self) -> bool:
        """Whether this event's process context can be trusted at all."""
        return not self.in_softirq


#: A tracefs line looks like:
#:     python3-84870   [006] ..s1. 53428.750848: inet_sock_set_state: family=...
#: The comm may itself contain hyphens and spaces, so the PID is anchored from
#: the right of the comm field rather than by splitting on the first hyphen.
_LINE = re.compile(
    r"\A\s*(?P<comm>.+?)-(?P<pid>\d+)\s+"
    r"\[(?P<cpu>\d+)\]\s+(?P<flags>\S+)\s+"
    r"(?P<timestamp>\d+\.\d+):\s+(?P<kind>\w+):?\s*(?P<rest>.*)\Z")
_FIELD = re.compile(r"(\w+)=(\S+)")


def is_ignorable_trace_line(line: str) -> bool:
    """Whether a line is legitimately not an event.

    tracefs interleaves its own header comments and blank lines with events.
    Those are not lost observations, and counting them as such would make
    the completeness attestation permanently false -- which is as useless as
    one that is permanently true. Anything else that fails to parse *is* a
    line that should have been an event and was not.
    """
    if not isinstance(line, str):
        return False
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def parse_trace_line(line: str) -> RawEvent | None:
    """Parse one tracefs line, or return ``None``.

    Returns ``None`` rather than raising for anything unrecognised: tracefs
    interleaves comments, lost-event notices and formats this parser does not
    know, and a sensor that dies on an unexpected line is a sensor that stops
    watching during exactly the noisy moment that matters.
    """
    if not isinstance(line, str):
        return None
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = _LINE.match(stripped)
    if match is None:
        return None
    try:
        pid = int(match.group("pid"))
        cpu = int(match.group("cpu"))
        timestamp = float(match.group("timestamp"))
    except (TypeError, ValueError):
        return None
    rest = match.group("rest")
    kind = match.group("kind")
    fields = dict(_FIELD.findall(rest)) if rest else {}
    if kind.startswith("sys_"):
        # tracefs prints *both* the entry and the exit of a syscall as
        # `sys_connect`; only the shape of the rest of the line distinguishes
        # them. Entry is `sys_connect(fd: 6, ...)`, exit is
        # `sys_connect -> 0x...`. Normalising here means nothing downstream
        # has to know that, and a missed distinction would silently merge an
        # attempt with its result.
        if "->" in rest:
            fields["ret"] = rest.split("->", 1)[1].strip()
            kind = f"sys_exit_{kind[4:]}"
        else:
            kind = f"sys_enter_{kind[4:]}"
    return RawEvent(kind=kind, comm=match.group("comm").strip(),
                    pid=pid, cpu=cpu, timestamp=timestamp,
                    flags=match.group("flags"), fields=fields)


class TracefsNetworkSensor:
    """Owns one tracefs instance and reads it.

    Start-up is deliberately noisy about failure: every required event is
    checked, and a missing one raises rather than leaving the sensor running
    with a silent hole in its coverage.
    """

    sensor_id = "tracefs_network"
    capability = "NETWORK_TELEMETRY_TRACEFS"

    def __init__(self, *, root: Path | None = None,
                 instance: str = INSTANCE_NAME,
                 buffer_kb: int = DEFAULT_BUFFER_KB,
                 queue_limit: int = DEFAULT_QUEUE_LIMIT,
                 descriptor: int | None = None,
                 kernel_loss: Callable[[], tuple[int, int, int] | None]
                 | None = None,
                 enabled_events: tuple[str, ...] = ()) -> None:
        # Two ways to be built (ADR-067). With no descriptor the sensor
        # provisions tracefs itself, which needs root. With one, somebody
        # else did -- the broker -- and this object never touches tracefs:
        # it reads the descriptor and asks ``kernel_loss`` for the
        # counters it can no longer see.
        if isinstance(descriptor, bool) or (
                descriptor is not None and (not isinstance(descriptor, int)
                                            or descriptor < 0)):
            raise ValueError("descriptor must be a non-negative integer")
        if descriptor is not None and kernel_loss is None:
            raise ValueError(
                "a sensor reading a supplied descriptor cannot see the "
                "kernel's loss counters and must be given a way to ask")
        if descriptor is None and (kernel_loss is not None or enabled_events):
            raise ValueError("kernel_loss and enabled_events describe a "
                             "supplied descriptor and none was supplied")
        self._supplied = descriptor
        self._kernel_loss = kernel_loss
        self._supplied_events = tuple(enabled_events)
        self._root = Path(root) if root is not None else None
        self._instance_name = instance
        self._buffer_kb = buffer_kb
        self._queue_limit = queue_limit
        self._instance: Path | None = None
        self._fd: int | None = None
        self._partial = ""
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._queue: deque[RawEvent] = deque()
        self._lock = threading.Lock()
        self._queue_dropped = 0
        self._unparsed = 0
        self._started_at: datetime | None = None
        self._reader_error: str = ""
        self._enabled_events: list[str] = []

    # -- discovery --------------------------------------------------------

    @staticmethod
    def _locate_tracefs() -> Path:
        denied = []
        for candidate in (TRACEFS_ROOT, _DEBUGFS_TRACING):
            try:
                if (candidate / "events").is_dir():
                    return candidate
            except OSError as exc:
                # tracefs is 0700 root. ``is_dir`` raises on EACCES rather
                # than answering, and that used to leave an unprivileged
                # agent dying on a traceback instead of saying what it
                # lacked (KF-140, found by running it unprivileged).
                if exc.errno not in (errno_module.EACCES, errno_module.EPERM):
                    raise TracefsUnavailable(
                        f"cannot inspect {candidate}: {exc}") from exc
                denied.append(str(candidate))
        if denied:
            raise TracefsUnavailable(
                f"tracefs is not accessible as uid {os.geteuid()} "
                f"({', '.join(denied)}): provisioning it needs root")
        raise TracefsUnavailable(
            "tracefs is not mounted; mount -t tracefs none "
            f"{TRACEFS_ROOT} (needs CAP_SYS_ADMIN)")

    @classmethod
    def available(cls) -> bool:
        try:
            root = cls._locate_tracefs()
        except TracefsUnavailable:
            return False
        try:
            return all((root / "events" / event).is_dir()
                       for event in REQUIRED_EVENTS)
        except OSError:
            return False

    @classmethod
    def missing_requirements(cls) -> tuple[str, ...]:
        """What this kernel lacks, named precisely.

        A reader needs to know *which* capability is absent, because the
        answer determines whether the fix is a mount, a kernel config or a
        different machine.
        """
        try:
            root = cls._locate_tracefs()
        except TracefsUnavailable as exc:
            return (str(exc),)
        try:
            return tuple(f"missing tracepoint {event}"
                         for event in REQUIRED_EVENTS
                         if not (root / "events" / event).is_dir())
        except OSError as exc:
            return (f"cannot inspect tracepoints under {root}: {exc}",)

    # -- lifecycle --------------------------------------------------------

    @staticmethod
    def _own_pid_namespace() -> int | None:
        """The inode of this process's PID namespace, or ``None``.

        Not ``NSpid`` from ``/proc/self/status``. That was the first fix
        for KF-145 and it could not work where it mattered: inside a
        container ``/proc`` belongs to the container's namespace, so
        ``NSpid`` shows one pid and the nesting is invisible. Measured --
        the agent started in exactly the configuration it was meant to
        refuse. The namespace inode is the kernel's own answer from any
        vantage point."""
        try:
            return os.stat("/proc/self/ns/pid").st_ino
        except OSError:
            return None

    @property
    def reads_supplied_descriptor(self) -> bool:
        # Not ``_supplied``: that is cleared once the descriptor is in use.
        return self._kernel_loss is not None

    def _start_on_supplied_descriptor(self) -> None:
        fd = self._supplied
        if fd is None:
            # One descriptor, one start: it is taken on the first and
            # closed by ``stop``, so there is nothing to start on again.
            raise TracefsUnavailable("the supplied descriptor is already "
                                     "in use or was closed")
        try:
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        except OSError as exc:
            raise TracefsUnavailable(
                f"the supplied descriptor is not open: {exc}") from exc
        if flags & os.O_ACCMODE != os.O_RDONLY:
            raise TracefsUnavailable(
                "the supplied descriptor is not read-only; refusing to "
                "hold a writable handle on kernel tracing")
        if not flags & os.O_NONBLOCK:
            # The reader relies on it (KF-44). The flag lives on the open
            # file, which this process now holds; setting it grants nothing.
            try:
                fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
            except OSError as exc:
                raise TracefsUnavailable(
                    f"cannot make the descriptor non-blocking: {exc}") from exc
        self._fd = fd
        self._supplied = None
        self._enabled_events = list(self._supplied_events)
        self._started_at = datetime.now(timezone.utc)
        self._stop.clear()
        self._thread = threading.Thread(target=self._read_loop, daemon=True,
                                        name="annulon-network-sensor")
        self._thread.start()

    def start(self) -> None:
        if self._own_pid_namespace() != INITIAL_PID_NAMESPACE_INODE:
            # tracefs writes the pid as the kernel's initial PID namespace
            # numbers it. In a nested namespace every pid in an event names
            # some other process here -- or a different one that happens
            # to share the number -- so attribution would be wrong rather
            # than absent. Measured in a container on Docker Desktop: the
            # core's probes were pids 41-45 to themselves and 24036 and up
            # in the events it read (KF-145).
            raise TracefsUnavailable(
                "this process is not in the kernel's initial PID namespace "
                "(or that could not be established): tracefs reports the "
                "host's pids, which cannot be resolved here, and attributing "
                "them would name the wrong process. Run the agent in the "
                "host's PID namespace.")
        if self._kernel_loss is not None:
            self._start_on_supplied_descriptor()
            return
        root = self._root or self._locate_tracefs()
        missing = self.missing_requirements()
        if missing:
            raise TracefsUnavailable(
                f"this kernel cannot support {self.capability}: {'; '.join(missing)}")
        instance = root / "instances" / self._instance_name
        try:
            instance.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise TracefsUnavailable(
                f"cannot create a private trace instance: {exc}") from exc
        self._instance = instance
        self._write(instance / "buffer_size_kb", str(self._buffer_kb))
        # Start from a clean buffer so a previous run's events cannot be
        # counted as this one's -- the stale-artifact failure from KF-22.
        self._write(instance / "trace", "")
        for event in REQUIRED_EVENTS:
            path = instance / "events" / event / "enable"
            if not path.exists():
                raise TracefsUnavailable(f"cannot enable {event}")
            self._write(path, "1")
            self._enabled_events.append(event)
        try:
            # A raw non-blocking descriptor, not a buffered file object.
            # `trace_pipe` blocks until an event arrives, and closing a
            # buffered reader from another thread while a read is in flight
            # deadlocks in CPython: `close()` waits on the same internal lock
            # the blocked `read()` holds. Observed as a hung sensor with the
            # main thread parked in `futex_wait_queue` (KF-44). With a raw fd
            # and `select`, the reader wakes on its own timeout and shutdown
            # is prompt.
            self._fd = os.open(str(instance / "trace_pipe"),
                               os.O_RDONLY | os.O_NONBLOCK)
        except OSError as exc:
            raise TracefsUnavailable(f"cannot open trace_pipe: {exc}") from exc
        self._started_at = datetime.now(timezone.utc)
        self._stop.clear()
        self._thread = threading.Thread(target=self._read_loop, daemon=True,
                                        name="annulon-network-sensor")
        self._thread.start()

    @staticmethod
    def _write(path: Path, value: str) -> None:
        try:
            with open(path, "w") as handle:
                handle.write(value)
        except OSError as exc:
            raise TracefsUnavailable(f"cannot write {path}: {exc}") from exc

    def _read_loop(self) -> None:
        fd = self._fd
        if fd is None:
            self._reader_error = "no descriptor"
            return
        try:
            while not self._stop.is_set():
                try:
                    ready, _, _ = select.select([fd], [], [], 0.2)
                except (OSError, ValueError):
                    break               # the descriptor went away: shutdown
                if not ready:
                    continue
                try:
                    chunk = os.read(fd, 1 << 16)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    if exc.errno in (errno_module.EBADF, errno_module.EINTR):
                        break
                    raise
                if not chunk:
                    continue
                self._consume(chunk.decode("utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            # The reader dying must be visible in health, not silent.
            self._reader_error = f"{type(exc).__name__}: {exc}"

    def _consume(self, text: str) -> None:
        """Split a chunk into lines, holding any partial tail for the next one.

        A read can land mid-line. Parsing the fragment would discard a real
        event and count it as unparsed, quietly understating what the sensor
        saw.
        """
        self._partial += text
        *lines, self._partial = self._partial.split("\n")
        if len(self._partial) > 1 << 20:
            # A line this long is not a trace line. Drop it rather than grow
            # without bound on malformed input.
            self._partial = ""
            self._unparsed += 1
        for line in lines:
            event = parse_trace_line(line)
            if event is None:
                # A header or a blank line is not a loss; an unrecognised
                # event line is.
                if not is_ignorable_trace_line(line):
                    self._unparsed += 1
                continue
            with self._lock:
                if len(self._queue) >= self._queue_limit:
                    # Bounded, and the drop is counted. Blocking here would
                    # stall the kernel reader and turn a slow consumer into
                    # kernel-side loss instead -- the same data lost, but
                    # invisibly.
                    self._queue_dropped += 1
                    continue
                self._queue.append(event)

    def stop(self) -> None:
        self._stop.set()
        for event in self._enabled_events:
            # ``_instance`` is only ever set by self-provisioning, so a
            # sensor on a supplied descriptor writes nothing here.
            if self._instance is not None:
                try:
                    self._write(self._instance / "events" / event / "enable", "0")
                except TracefsUnavailable:
                    pass
        self._enabled_events.clear()
        # Join first, then close. The reader owns the descriptor while it
        # runs, and closing underneath it is what deadlocked before.
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def remove_instance(self) -> None:
        """Remove Annulon's own trace instance. Never touches another."""
        if self._instance is None:
            return
        try:
            os.rmdir(self._instance)
        except OSError:
            pass
        self._instance = None

    # -- reading ----------------------------------------------------------

    def drain(self, limit: int | None = None) -> list[RawEvent]:
        with self._lock:
            count = len(self._queue) if limit is None else min(limit, len(self._queue))
            return [self._queue.popleft() for _ in range(count)]

    @property
    def pending(self) -> int:
        with self._lock:
            return len(self._queue)

    def loss(self) -> LossCounters:
        """Kernel and userspace loss, read fresh from the ring buffer."""
        overrun = commit = dropped = 0
        known = True
        if self._kernel_loss is not None:
            counted = self._ask_for_kernel_loss()
            if counted is None:
                known = False
            else:
                overrun, commit, dropped = counted
        elif self._instance is not None:
            overrun, commit, dropped = read_kernel_loss(self._instance)
        with self._lock:
            queue_dropped = self._queue_dropped
        return LossCounters(overrun, commit, dropped, queue_dropped, known)

    def _ask_for_kernel_loss(self) -> tuple[int, int, int] | None:
        """The supplier's answer, or ``None`` for anything that is not
        exactly three non-negative integers. The supplier is another
        process's word arriving over a socket; a shape this code did not
        expect is unknown, never zero."""
        try:
            answer = self._kernel_loss()
        except Exception:                           # noqa: BLE001
            return None
        if not isinstance(answer, tuple) or len(answer) != 3:
            return None
        if not all(type(v) is int and v >= 0 for v in answer):
            return None
        return answer

    # -- health -----------------------------------------------------------

    def health(self) -> dict:
        """What this sensor can and cannot currently attest.

        ``attests_completeness`` is false whenever anything was lost, and the
        reasons are listed rather than summarised into a boolean, because an
        operator needs to know whether the blind window was the kernel's ring
        buffer, Annulon's own queue, or a line that could not be parsed.
        """
        loss = self.loss()
        reasons: list[str] = []
        running = self._thread is not None and self._thread.is_alive()
        if not running:
            reasons.append("the reader thread is not running")
        if self._reader_error:
            reasons.append(f"the reader failed: {self._reader_error}")
        if not loss.known:
            reasons.append("the kernel's loss counters could not be obtained "
                           "from the broker, so loss is unknown")
        if loss.overrun or loss.commit_overrun or loss.dropped:
            reasons.append(f"the kernel ring buffer lost {loss.overrun + loss.commit_overrun + loss.dropped} event(s)")
        if loss.queue_dropped:
            reasons.append(f"the userspace queue dropped {loss.queue_dropped} event(s)")
        if self._unparsed:
            reasons.append(f"{self._unparsed} line(s) could not be parsed")
        return {
            "sensor_id": self.sensor_id,
            "capability": self.capability,
            "running": running,
            "started_at": self._started_at.isoformat() if self._started_at else None,
            "enabled_events": list(self._enabled_events),
            "pending": self.pending,
            "unparsed_lines": self._unparsed,
            "loss": loss.to_dict(),
            # Never true merely because a thread is alive. Liveness is proved
            # separately by observing a known action; this only reports what
            # is already known to be wrong.
            # ``_unparsed`` belongs here. It was reported beside this field
            # and excluded from it, so a line that should have been an event
            # and could not be parsed -- or one dropped for exceeding the
            # line cap -- left the sensor attesting a complete observation
            # over a window it knew had a hole in it. Headers and blank
            # lines are not counted, so this stays reachable.
            "attests_completeness": (running and loss.lossless
                                     and not self._reader_error
                                     and not self._unparsed),
            "degraded_reasons": reasons,
            "known_limitations": {
                "pid_namespace": "events carry pids from the kernel's initial "
                                 "PID namespace; the sensor refuses to start "
                                 "anywhere else (KF-145), and a containerised "
                                 "workload's own view of its pid differs",
                "process_start_time": "not available from a tracepoint, so "
                                      "process-instance identity is bound by "
                                      "correlation rather than captured at "
                                      "source",
                "softirq_context": "a socket state transition often runs in "
                                   "softirq, so its process context is "
                                   "whatever task happened to be scheduled "
                                   "rather than the one responsible; these "
                                   "events are marked unattributable",
                "pre_existing_connections": "only activity after start is "
                                            "observed; this is not a "
                                            "connection inventory",
                "udp": "not covered by these probes",
            },
        }
