"""Scan again and again, and say what changed.

    python -m annulon.discovery.watch --config discovery.json --state DIR \
        --site-report ~/.annulon/site.json --interval 60

``DIR`` holds what is known (``inventory.json``) and every change reported
(``changes.jsonl``). The first scan is accepted as normal. Stopping and starting
continues from the saved inventory; deleting the inventory accepts whatever is
on the network at that moment as normal, so that is left to the operator.
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import json
import os
import signal
import stat
import sys
import threading
import time
from pathlib import Path

from annulon.discovery.changes import Change, Inventory, compare
from annulon.discovery.crawl import _load, _publish, crawl
from annulon.discovery.model import site_report
from annulon.discovery.snmp import SnmpClient, SnmpError

__all__ = ["Watcher", "main"]

MIN_INTERVAL, MAX_INTERVAL = 5, 1200
MAX_JOURNAL = 8 * 1024 * 1024
MAX_INVENTORY = 32 * 1024 * 1024


class Watcher:
    """One scan at a time over one state directory."""

    def __init__(self, directory: Path) -> None:
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError("the state directory must be yours with mode 0700")
        self.inventory_path = directory / "inventory.json"
        self.journal_path = directory / "changes.jsonl"
        # Two watchers would each overwrite what the other had learned.
        self._lock = open(directory / "lock", "w")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._lock.close()
            raise ValueError("another watcher is using this state directory") from exc
        try:
            self.known = self._read()
        except BaseException:
            self._lock.close()
            raise

    def close(self) -> None:
        self._lock.close()

    def _read(self) -> Inventory:
        if not os.path.lexists(self.inventory_path):
            # A journal without an inventory means it was lost, not never written.
            if os.path.lexists(self.journal_path):
                raise ValueError("changes.jsonl exists but inventory.json does not; move the "
                                 "journal away to accept the current network as normal")
            return Inventory()
        with open(os.open(self.inventory_path, os.O_RDONLY | os.O_NOFOLLOW),
                  encoding="utf-8") as f:
            return Inventory.load(f.read(MAX_INVENTORY))

    def scan(self, client, scope, seeds) -> tuple[object, list[Change]]:
        model = crawl(client, scope, seeds, known=self.known.addresses())
        changes = compare(self.known, model)
        # Journal first: a crash in between repeats a change instead of losing it.
        self._append(changes)
        if model.devices:
            _publish(self.inventory_path, self.known.dump())
        return model, changes

    def _append(self, changes: list[Change]) -> None:
        if not changes:
            return
        if (os.path.lexists(self.journal_path)
                and self.journal_path.stat().st_size > MAX_JOURNAL):
            os.replace(self.journal_path, self.journal_path.with_suffix(".jsonl.1"))
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
        with os.fdopen(os.open(self.journal_path, flags, 0o600), "w", encoding="utf-8") as f:
            f.writelines(json.dumps(dataclasses.asdict(c)) + "\n" for c in changes)
            f.flush()
            os.fsync(f.fileno())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--site-report", type=Path)
    parser.add_argument("--interval", type=int, default=60, help="seconds between scan starts")
    parser.add_argument("--count", type=int, default=0, help="stop after this many scans")
    args = parser.parse_args(argv)
    if not MIN_INTERVAL <= args.interval <= MAX_INTERVAL or args.count < 0:
        parser.error(f"--interval must be {MIN_INTERVAL}..{MAX_INTERVAL} and --count not negative")

    stop = threading.Event()
    if threading.current_thread() is threading.main_thread():
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, lambda *_: stop.set())
    watcher, done, answered = None, 0, False
    try:
        scope, seeds, credential, source = _load(args.config)
        watcher = Watcher(args.state)
        with SnmpClient(credential) as client:
            due = time.monotonic()
            while not stop.is_set():
                model, changes = watcher.scan(client, scope, seeds)
                answered = bool(model.devices)
                for c in changes:
                    print(f"{c.at}  {c.kind:22} {c.subject}  {c.detail}", flush=True)
                if model.devices and args.site_report:
                    # Valid across two missed scans, then the console calls it stale.
                    _publish(args.site_report, json.dumps(site_report(
                        model, source, valid_for_s=max(30, 3 * args.interval))))
                done += 1
                if done == args.count:
                    break
                # From the planned start, and never a burst to catch up.
                due = max(due + args.interval, time.monotonic())
                stop.wait(due - time.monotonic())
    except (OSError, ValueError, SnmpError) as exc:
        print(f"discovery: {exc}", file=sys.stderr)
        return 2
    finally:
        if watcher:
            watcher.close()
    return 0 if answered or stop.is_set() else 1


if __name__ == "__main__":
    raise SystemExit(main())
