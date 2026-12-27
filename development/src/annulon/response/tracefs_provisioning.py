"""The broker's telemetry stream on Linux: own the trace instance, hand
out read-only descriptors on its pipe (ADR-067).

tracefs is ``0700 root``. Before this module the core provisioned the
instance itself and so had to be root, which meant no Linux deployment
had an unprivileged core (KF-132). Here the privileged half is the
broker's: create the instance, size and clear its buffer, enable the
required events, and on request open ``trace_pipe`` read-only.

Everything this module does is a file operation under one directory it
names itself. It runs no command and holds no execution primitive.

Measured on Linux 6.8 before this was written (ADR-067's table): an
unprivileged holder of the descriptor can read events and cannot write
to it, ``fchmod`` it, reopen it through ``/proc``, or reach any other
file of the instance.
"""

from __future__ import annotations

import errno
import os
import re
import stat
from pathlib import Path

from annulon.network.tracefs import (
    BROKER_STREAM, DEFAULT_BUFFER_KB, INSTANCE_NAME, REQUIRED_EVENTS,
    TRACEFS_ROOT, read_kernel_loss,
)
from annulon.response.telemetry import TelemetryUnavailable

__all__ = ["TracefsTelemetry", "STREAM_ID", "MAX_BUFFER_KB"]

STREAM_ID = BROKER_STREAM
_DEBUGFS_TRACING = Path("/sys/kernel/debug/tracing")
#: Per CPU. A ceiling so a configuration typo cannot ask the kernel for
#: gigabytes of unswappable ring buffer.
MAX_BUFFER_KB = 1 << 18
_INSTANCE_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_EVENT_NAME = re.compile(r"[a-z0-9_]{1,64}/[a-z0-9_]{1,64}")


def _why(exc: OSError) -> str:
    return errno.errorcode.get(exc.errno or 0, type(exc).__name__)


class TracefsTelemetry:
    """One private trace instance, provisioned and undone by the broker."""

    stream_id = STREAM_ID

    def __init__(self, *, root: Path | None = None,
                 instance: str = INSTANCE_NAME,
                 buffer_kb: int = DEFAULT_BUFFER_KB,
                 events: tuple[str, ...] = REQUIRED_EVENTS) -> None:
        if not isinstance(instance, str) \
                or not _INSTANCE_NAME.fullmatch(instance):
            # The name becomes a path component under a root-owned tree.
            raise ValueError("instance must be a short lower-case name")
        if type(buffer_kb) is not int or not 1 <= buffer_kb <= MAX_BUFFER_KB:
            raise ValueError(f"buffer_kb must be 1..{MAX_BUFFER_KB}")
        if not events or not all(isinstance(e, str)
                                 and _EVENT_NAME.fullmatch(e) for e in events):
            raise ValueError("events must be subsystem/name pairs")
        self._root = Path(root) if root is not None else None
        self._instance_name = instance
        self._buffer_kb = buffer_kb
        self._events = tuple(events)
        self._instance: Path | None = None
        self._active = False
        self._detail = "not started"
        self._adopted = False
        self.descriptors_opened = 0
        self.repairs = 0
        self.not_removed: tuple[str, ...] = ()
        self._exposure = ""

    # -- helpers ----------------------------------------------------------

    def _locate(self) -> Path | None:
        candidates = (self._root,) if self._root is not None \
            else (TRACEFS_ROOT, _DEBUGFS_TRACING)
        for candidate in candidates:
            try:
                if (candidate / "events").is_dir():
                    return candidate
            except OSError:
                continue        # unreadable is unusable, not fatal
        return None

    @staticmethod
    def _write(path: Path, value: str) -> None:
        # No O_CREAT: every file written here must already exist, so a
        # wrong path fails instead of creating something. O_TRUNC is what
        # a shell redirect sends, and for ``trace`` it is the operation:
        # the kernel empties the ring buffer on a truncating open, and a
        # zero-byte write without it clears nothing.
        fd = os.open(str(path), os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW
                     | os.O_CLOEXEC)
        try:
            os.write(fd, value.encode())
        finally:
            os.close(fd)

    def _enable_path(self, event: str) -> Path:
        assert self._instance is not None
        return self._instance / "events" / event / "enable"

    def _disable_all(self) -> list[str]:
        failures = []
        for event in self._events:
            try:
                self._write(self._enable_path(event), "0")
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    failures.append(f"could not disable {event}: {_why(exc)}")
        return failures

    def _remove_instance(self) -> str | None:
        assert self._instance is not None
        try:
            os.rmdir(self._instance)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno == errno.EBUSY:
                return (f"trace instance {self._instance_name} not removed: "
                        f"a reader still holds its pipe (events are "
                        f"disabled; the next start adopts and resets it)")
            return (f"trace instance {self._instance_name} not removed: "
                    f"{_why(exc)}")
        return None

    # -- TelemetrySource ---------------------------------------------------

    def start(self) -> bool:
        if self._active:
            return True
        root = self._locate()
        if root is None:
            self._detail = "tracefs is not mounted"
            return False
        self._exposure = self._exposure_of(root)
        try:
            missing = [e for e in self._events
                       if not (root / "events" / e).is_dir()]
        except OSError as exc:
            self._detail = f"cannot inspect tracepoints: {_why(exc)}"
            return False
        if missing:
            self._detail = f"this kernel lacks tracepoint(s): {missing}"
            return False
        instances = root / "instances"
        instance = instances / self._instance_name
        try:
            # lstat, not exists(): a symlink planted under the name must
            # not be followed into somebody else's instance.
            mode = os.lstat(instance).st_mode
            if not stat.S_ISDIR(mode):
                self._detail = (f"{self._instance_name} exists under "
                                f"instances and is not a directory")
                return False
            self._adopted = True
        except FileNotFoundError:
            self._adopted = False
            try:
                os.mkdir(instance)
            except OSError as exc:
                self._detail = f"cannot create the trace instance: {_why(exc)}"
                return False
        except OSError as exc:
            self._detail = f"cannot inspect the trace instance: {_why(exc)}"
            return False
        self._instance = instance
        try:
            if self._adopted:
                # Left by a broker that was killed, or by a stop that
                # found the pipe still held. Silence it before resizing.
                for failure in self._disable_all():
                    raise OSError(errno.EIO, failure)
            self._write(instance / "buffer_size_kb", str(self._buffer_kb))
            # A previous run's events must not be read as this one's.
            self._write(instance / "trace", "")
            for event in self._events:
                self._write(self._enable_path(event), "1")
            wrong = self._not_enabled()
            if wrong:
                raise OSError(errno.EIO, f"not enabled after writing: {wrong}")
        except OSError as exc:
            undone = self._disable_all()
            leftover = self._remove_instance()
            self._instance = None
            self.not_removed = tuple(undone + ([leftover] if leftover else []))
            self._detail = (f"provisioning failed: "
                            f"{exc.strerror or _why(exc)}")
            if self.not_removed:
                self._detail += "; NOT undone: " + "; ".join(self.not_removed)
            return False
        self._active = True
        self.not_removed = ()
        self._detail = ("trace instance adopted and reset" if self._adopted
                        else "trace instance provisioned")
        return True

    @staticmethod
    def _exposure_of(root: Path) -> str:
        """What the mount lets every user see, said rather than fixed.

        Ubuntu mounts tracefs ``mode=700``. A mount without it is
        listable by anyone: the core's uid could enumerate trace
        instances and events -- names, not contents (KF-144, measured in
        a container where the harness mounted tracefs itself). The
        mount is the host's to configure, so this is reported."""
        try:
            mode = stat.S_IMODE(os.stat(root).st_mode)
        except OSError as exc:
            return f"the tracefs root's mode could not be read: {_why(exc)}"
        if mode & 0o077:
            return (f"tracefs is mounted mode {mode:o}: users other than "
                    f"root can list trace instances and events; mount it "
                    f"with mode=700")
        return ""

    def _not_enabled(self) -> list[str]:
        wrong = []
        for event in self._events:
            try:
                value = self._enable_path(event).read_text().strip()
            except OSError as exc:
                wrong.append(f"{event} ({_why(exc)})")
                continue
            if value != "1":
                wrong.append(event)
        return wrong

    def stop(self) -> tuple[str, ...]:
        if self._instance is None:
            self._active = False
            return ()
        failures = self._disable_all()
        leftover = self._remove_instance()
        if leftover:
            failures.append(leftover)
        self._active = False
        self.not_removed = tuple(failures)
        # ``_instance`` is kept either way, so a stop that found the pipe
        # held can simply be called again once the reader has gone.
        self._detail = ("stopped; NOT undone: " + "; ".join(failures)
                        if failures else "stopped and removed")
        return tuple(failures)

    def open_descriptor(self) -> tuple[int, dict]:
        if not self._active or self._instance is None:
            raise TelemetryUnavailable(self._detail)
        try:
            fd = os.open(str(self._instance / "trace_pipe"),
                         os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                         | os.O_CLOEXEC)
        except OSError as exc:
            raise TelemetryUnavailable(
                f"the trace pipe could not be opened: {_why(exc)}") from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise TelemetryUnavailable("the trace pipe is not a file")
        except BaseException:
            os.close(fd)
            raise
        self.descriptors_opened += 1
        return fd, {"instance": self._instance_name,
                    "events": list(self._events),
                    "buffer_kb": self._buffer_kb}

    def maintain(self) -> tuple[str, ...]:
        """Put back an event something else switched off.

        The instance is private, but root can write to it. An event
        silently disabled is a hole in coverage that no counter shows,
        so it is repaired and said.
        """
        if not self._active:
            return ()
        wrong = self._not_enabled()
        if not wrong:
            return ()
        notes = []
        for event in self._events:
            try:
                self._write(self._enable_path(event), "1")
            except OSError as exc:
                notes.append(f"could not re-enable {event}: {_why(exc)}")
        still = self._not_enabled()
        if still:
            self._active = False
            self._detail = f"events could not be kept enabled: {still}"
            notes.append(self._detail)
        else:
            self.repairs += 1
            notes.append(f"re-enabled event(s) found off: {wrong}")
        return tuple(notes)

    def counters(self) -> dict:
        if not self._active or self._instance is None:
            raise TelemetryUnavailable(self._detail)
        counted = read_kernel_loss(self._instance, strict=True)
        if counted is None:
            raise TelemetryUnavailable(
                "the ring buffer's loss counters could not be read")
        return {"overrun": counted[0], "commit_overrun": counted[1],
                "dropped": counted[2]}

    def status(self) -> dict:
        return {"stream": self.stream_id, "available": self._active,
                "active": self._active, "detail": self._detail,
                "instance": self._instance_name, "adopted": self._adopted,
                "events": len(self._events), "buffer_kb": self._buffer_kb,
                "descriptors_opened": self.descriptors_opened,
                "repairs": self.repairs,
                "not_removed": list(self.not_removed),
                "exposure": self._exposure}
