"""A directory tree that behaves, for the handful of operations the
broker performs, the way tracefs does.

A test double. Its real counterpart is the kernel, exercised as root by
``infra/lab/refvm_separated_chain_verify.py``; nothing is claimed about
Linux on the strength of this file. What it lets the suite do is put
the provisioning *decisions* through cases a real kernel will not
produce on request: an event that will not stay enabled, a pipe that
is a symlink, a directory that cannot be removed.

Two tracefs behaviours an ordinary directory lacks are modelled, and
only these: ``mkdir`` of an instance populates it, and ``rmdir`` of an
instance removes it whole (or fails ``EBUSY`` while a reader holds the
pipe).
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

EVENTS = ("syscalls/sys_enter_connect", "syscalls/sys_exit_connect",
          "sock/inet_sock_set_state")
STATS = ("entries: 0\noverrun: {overrun}\ncommit overrun: {commit}\n"
         "bytes: 0\ndropped events: {dropped}\nread events: 0\n")


class TraceTree:
    def __init__(self, base: Path, *, events=EVENTS, cpus: int = 2) -> None:
        self.root = base / "tracing"
        self.events = tuple(events)
        self.cpus = cpus
        self.busy = False
        self.mkdirs = 0
        self.rmdirs = 0
        for event in self.events:
            (self.root / "events" / event).mkdir(parents=True)
        (self.root / "instances").mkdir()

    def instance(self, name: str = "annulon_net") -> Path:
        return self.root / "instances" / name

    def populate(self, instance: Path) -> None:
        (instance / "buffer_size_kb").write_text("1408\n")
        (instance / "trace").write_text("# tracer: nop\n")
        (instance / "trace_pipe").write_text("")
        for event in self.events:
            (instance / "events" / event).mkdir(parents=True)
            (instance / "events" / event / "enable").write_text("0\n")
        for cpu in range(self.cpus):
            (instance / "per_cpu" / f"cpu{cpu}").mkdir(parents=True)
            self.set_loss(cpu, 0, 0, 0, instance=instance)

    def set_loss(self, cpu: int, overrun: int, commit: int, dropped: int, *,
                 instance: Path | None = None) -> None:
        target = instance or self.instance()
        (target / "per_cpu" / f"cpu{cpu}" / "stats").write_text(
            STATS.format(overrun=overrun, commit=commit, dropped=dropped))

    def enabled(self, name: str = "annulon_net") -> dict[str, str]:
        return {event: (self.instance(name) / "events" / event
                        / "enable").read_text().strip()
                for event in self.events}

    # -- the two kernel behaviours, installed over the module's os -------

    def install(self, monkeypatch, module) -> None:
        real_mkdir, real_rmdir = os.mkdir, os.rmdir
        instances = self.root / "instances"

        def mkdir(path, *args, **kwargs):
            real_mkdir(path, *args, **kwargs)
            if Path(path).parent == instances:
                self.mkdirs += 1
                self.populate(Path(path))

        def rmdir(path, *args, **kwargs):
            target = Path(path)
            if target.parent != instances or target.is_symlink():
                return real_rmdir(path, *args, **kwargs)
            if not target.exists():
                raise FileNotFoundError(errno.ENOENT, "No such file", str(path))
            if self.busy:
                raise OSError(errno.EBUSY, "Device or resource busy", str(path))
            self.rmdirs += 1
            # Not shutil.rmtree: it would call back into this function.
            for directory, _, files in os.walk(target, topdown=False):
                for name in files:
                    os.unlink(os.path.join(directory, name))
                real_rmdir(directory)

        monkeypatch.setattr(module.os, "mkdir", mkdir)
        monkeypatch.setattr(module.os, "rmdir", rmdir)
