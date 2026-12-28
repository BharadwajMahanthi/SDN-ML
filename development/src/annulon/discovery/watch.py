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
import re
import signal
import stat
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from annulon.discovery.changes import Change, Inventory, compare
from annulon.discovery.crawl import _load, _publish, crawl
from annulon.discovery.model import NetworkModel, _safe, site_report
from annulon.discovery.snmp import SnmpClient, SnmpError

__all__ = ["Watcher", "live_report", "main"]

MIN_INTERVAL, MAX_INTERVAL = 5, 1200
MAX_JOURNAL = 8 * 1024 * 1024
MAX_INVENTORY = 32 * 1024 * 1024
#: What one report carries. The console refuses more than 1024 devices.
REPORT_DEVICES, REPORT_CHANGES, REPORT_FINDINGS = 1024, 50, 100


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
            self.recent = self._tail()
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

    def _tail(self) -> deque[Change]:
        """The last changes, so a restart does not empty the console's list."""
        recent: deque[Change] = deque(maxlen=REPORT_CHANGES)
        for path in (self.journal_path.with_suffix(".jsonl.1"), self.journal_path):
            if not os.path.lexists(path):
                continue
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
                size = f.seek(0, os.SEEK_END)
                f.seek(max(0, size - 256 * 1024))
                lines = f.read().splitlines()
            for line in lines:
                try:
                    change = Change(**json.loads(line))
                    datetime.fromisoformat(change.at)
                except (ValueError, TypeError):
                    continue            # cut short by a crash, or by the seek above
                recent.append(change)
        return recent

    def scan(self, client, scope, seeds) -> tuple[object, list[Change]]:
        model = crawl(client, scope, seeds, known=self.known.addresses())
        changes = compare(self.known, model)
        self.recent.extend(changes)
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
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
        with os.fdopen(os.open(self.journal_path, flags, 0o600), "r+", encoding="utf-8") as f:
            end = os.fstat(f.fileno()).st_size
            if end and os.pread(f.fileno(), 1, end - 1) != b"\n":
                f.write("\n")           # a crash cut the last line short
            f.writelines(json.dumps(dataclasses.asdict(c)) + "\n" for c in changes)
            f.flush()
            os.fsync(f.fileno())


def live_report(model: NetworkModel, source: str, valid_for_s: int, known: Inventory,
                recent: deque[Change]) -> dict:
    """The version 2 report: version 1, what is wrong now, and what changed.

    A flood of forged addresses must not make the report too large to be shown,
    since that is when it is needed. Hosts beyond the limit are counted instead.
    """
    doc = site_report(model, source, valid_for_s=valid_for_s)
    omitted = {d["id"] for d in doc["devices"][REPORT_DEVICES:]}
    doc["devices"] = doc["devices"][:REPORT_DEVICES]
    doc["neighbors"] = [n for n in doc["neighbors"] if not {n[0], n[2]} & omitted]
    listed = {d["id"] for d in doc["devices"]}
    names = sorted((d.id for d in model.devices), key=len, reverse=True)

    def entry(kind: str, subject: str, detail: str) -> dict:
        row = {"kind": kind, "subject": _printable(subject), "detail": _printable(detail)}
        owner = next((n for n in names if subject == n or subject.startswith(n + " ")), None)
        ident = _safe(owner) if owner else "host-" + subject
        return {**row, "device": ident} if ident in listed else row

    details = {(f.kind, f.subject): f.detail for f in model.findings}
    return {**doc, "version": 2, "hosts_omitted": len(omitted),
            "findings_total": len(known.findings),
            "findings": [entry(kind, subject, details.get((kind, subject), ""))
                         for kind, subject in known.findings[:REPORT_FINDINGS]],
            "changes": [{**entry(c.kind, c.subject, c.detail),
                         "at": int(datetime.fromisoformat(c.at).timestamp())}
                        for c in reversed(recent)]}


def _printable(text: str) -> str:
    """Names come from devices, so nothing in them may reach a page as markup or control."""
    return re.sub(r"[^ -~]", "?", text)[:240]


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
                    _publish(args.site_report, json.dumps(live_report(
                        model, source, max(30, 3 * args.interval), watcher.known,
                        watcher.recent)))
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
