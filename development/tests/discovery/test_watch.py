"""The loop: what it remembers, what it refuses, and what survives a crash."""

import importlib
import json
import os
import sys
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from annulon.discovery import watch as w
from annulon.discovery.changes import Change, Inventory
from annulon.discovery.model import Device, Finding, NetworkModel, Station
from annulon.discovery.scope import Scope

from .test_collect_and_config import GOOD, Client, two, write

SCOPE = Scope.parse(["10.0.0.0/24"])
SEEDS = ["10.0.0.1"]


def watcher(tmp_path):
    return w.Watcher(tmp_path / "state")


def lines(tmp_path):
    path = tmp_path / "state" / "changes.jsonl"
    return [json.loads(x)["kind"] for x in path.read_text().splitlines()]


def test_a_restart_continues_instead_of_accepting_the_network_again(tmp_path):
    first = watcher(tmp_path)
    first.scan(two(), SCOPE, SEEDS)
    first.close()
    count = len(lines(tmp_path))
    second = watcher(tmp_path)
    assert second.scan(two(), SCOPE, SEEDS)[1] == []
    second.close()
    assert len(lines(tmp_path)) == count and lines(tmp_path).count("baseline_recorded") == 1


def test_a_known_device_is_asked_even_when_nothing_announces_it(tmp_path):
    one = watcher(tmp_path)
    one.scan(two(), SCOPE, SEEDS)
    network = two()
    for tables in network.agents.values():
        for table in (w.crawl.__globals__["LLDP_REMOTE"], w.crawl.__globals__["LLDP_REMOTE_ADDR"]):
            tables[table] = {}
    _, changes = one.scan(network, SCOPE, SEEDS)
    assert "10.0.0.2" in network.asked
    assert "device_unreachable" not in [c.kind for c in changes]
    # Narrowing the allowlist stops it: memory is not permission.
    network.asked.clear()
    one.scan(network, Scope.parse(["10.0.0.1/32"]), SEEDS)
    assert set(network.asked) == {"10.0.0.1"}
    one.close()


def test_a_crash_after_the_journal_repeats_a_change_rather_than_losing_it(tmp_path, monkeypatch):
    one = watcher(tmp_path)

    def crash(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(w, "_publish", crash)
    with pytest.raises(KeyboardInterrupt):
        one.scan(two(), SCOPE, SEEDS)
    one.close()
    assert "baseline_recorded" in lines(tmp_path)
    # The journal exists and the inventory does not: a person has to decide.
    with pytest.raises(ValueError, match="inventory.json does not"):
        watcher(tmp_path)


def test_a_failed_first_scan_does_not_become_the_baseline(tmp_path):
    one = watcher(tmp_path)
    assert [c.kind for c in one.scan(Client(), SCOPE, SEEDS)[1]] == ["scan_failed"]
    assert not one.inventory_path.exists()
    assert one.scan(two(), SCOPE, SEEDS)[1][0].kind == "baseline_recorded"
    one.close()


def test_two_watchers_cannot_share_a_directory(tmp_path):
    one = watcher(tmp_path)
    with pytest.raises(ValueError, match="another watcher"):
        watcher(tmp_path)
    one.close()
    watcher(tmp_path).close()


def test_damaged_linked_or_exposed_state_is_refused(tmp_path):
    one = watcher(tmp_path)
    one.scan(two(), SCOPE, SEEDS)
    one.close()
    path = one.inventory_path
    assert path.stat().st_mode & 0o777 == 0o600
    assert one.journal_path.stat().st_mode & 0o777 == 0o600
    good = path.read_text()
    path.write_text(good[:-5])
    with pytest.raises(ValueError, match="damaged"):
        watcher(tmp_path)
    path.rename(tmp_path / "elsewhere")
    (tmp_path / "elsewhere").write_text(good)
    path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError):
        watcher(tmp_path)
    path.unlink()
    path.write_text(good)
    watcher(tmp_path).close()               # refusals released the lock
    (tmp_path / "state").chmod(0o750)
    with pytest.raises(ValueError, match="0700"):
        watcher(tmp_path)


def test_the_state_directory_must_be_ours(tmp_path, monkeypatch):
    watcher(tmp_path).close()
    uid = os.geteuid()
    monkeypatch.setattr(w.os, "geteuid", lambda: uid + 1)
    with pytest.raises(ValueError, match="0700"):
        watcher(tmp_path)


def test_the_journal_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(w, "MAX_JOURNAL", 10)
    one = watcher(tmp_path)
    one.scan(two(), SCOPE, SEEDS)
    one.scan(Client(), SCOPE, SEEDS)
    one.close()
    assert lines(tmp_path) == ["scan_failed"]
    assert "baseline_recorded" in (tmp_path / "state" / "changes.jsonl.1").read_text()


def run(tmp_path, monkeypatch, client, *extra):
    monkeypatch.setattr(w, "SnmpClient", lambda _: client)
    waits = []

    class Clock(w.threading.Event):
        def wait(self, timeout=None):
            waits.append(timeout)
            assert len(waits) < 20, "the watcher does not stop"

    # Only the watcher's own event; worker threads keep the real one.
    monkeypatch.setattr(w, "threading", SimpleNamespace(
        Event=Clock, current_thread=lambda: None, main_thread=lambda: 0))
    code = w.main(["--config", str(write(tmp_path, GOOD)), "--state", str(tmp_path / "state"),
                   "--site-report", str(tmp_path / "site.json"), *extra])
    return code, waits


def test_the_command_repeats_and_publishes(tmp_path, monkeypatch, capsys):
    code, waits = run(tmp_path, monkeypatch, Client(**two().agents), "--count", "3",
                      "--interval", "100")
    assert code == 0 and len(waits) == 2 and 90 < waits[0] <= 100
    assert json.loads((tmp_path / "site.json").read_text())["valid_for_s"] == 300
    assert capsys.readouterr().out.count("baseline_recorded") == 1


def test_a_silent_network_exits_nonzero_and_publishes_nothing(tmp_path, monkeypatch):
    code, _ = run(tmp_path, monkeypatch, Client(), "--count", "1")
    assert code == 1 and not (tmp_path / "site.json").exists()


@pytest.mark.parametrize("extra", [("--interval", "4"), ("--interval", "1201"), ("--count", "-1")])
def test_unusable_schedules_are_refused(tmp_path, monkeypatch, extra):
    with pytest.raises(SystemExit):
        run(tmp_path, monkeypatch, Client(), *extra)
    for edge in ("5", "1200"):
        assert run(tmp_path, monkeypatch, Client(**two().agents), "--count", "1",
                   "--interval", edge)[0] == 0


def test_without_a_count_it_keeps_scanning(tmp_path, monkeypatch):
    with pytest.raises(AssertionError, match="does not stop"):
        run(tmp_path, monkeypatch, Client())


def console():
    """The console's own reader, so the two sides cannot drift apart."""
    folder = str(Path(__file__).resolve().parents[2] / "infra" / "local" / "console")
    sys.path.insert(0, folder)
    try:
        return importlib.import_module("site_report")
    finally:
        sys.path.remove(folder)


def report_of(changes=(), findings=(), stations=(), name="core"):
    at = datetime(2026, 12, 28, tzinfo=timezone.utc)
    model = NetworkModel(at, (Device(name, "10.0.0.1", name, ("bridge",), ()),), (), (),
                         tuple(stations), tuple(findings))
    known = Inventory(findings=[[f.kind, f.subject] for f in findings])
    return w.live_report(model, "office", 30, known, deque(changes, w.REPORT_CHANGES))


AT = "2026-12-28T00:00:00+00:00"


def test_the_console_accepts_what_the_watcher_publishes():
    host = Station("02:00:00:00:00:05", (("core", "p1"),), ())
    doc = report_of([Change(AT, "host_appeared", host.mac, "on core p1"),
                     Change(AT, "address_taken_over", "10.0.0.9", "x")],
                    [Finding("odd", "core p1", "why")], [host])
    view = console().project_site(doc, doc["observed_at"])
    assert [c["kind"] for c in view["changes"]] == ["address_taken_over", "host_appeared"]
    assert "device" not in view["changes"][0]
    assert view["changes"][1]["device"] == "host-" + host.mac
    assert view["changes"][1]["at"] == doc["observed_at"]
    assert view["findings"] == [{"kind": "odd", "subject": "core p1", "detail": "why",
                                 "device": "core"}]


def test_a_flood_or_a_hostile_name_cannot_make_the_report_unreadable():
    evil = "\u202e<img src=x>\n" * 40
    hosts = [Station(f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}", ((evil, "p1"),), ())
             for n in range(3000)]
    doc = report_of([Change(AT, "finding_started", evil, evil)] * 80,
                    [Finding("odd", f"{evil}{n}", evil) for n in range(300)], hosts, name=evil)
    view = console().project_site(doc, doc["observed_at"])
    assert len(view["devices"]) == 1024 and view["hosts_omitted"] == 3001 - 1024
    assert len(view["links"]) == 1023       # only of hosts that are listed
    assert view["findings_total"] == 300 and len(view["changes"]) == 50


def test_recent_changes_survive_a_restart_and_a_line_cut_short(tmp_path):
    first = watcher(tmp_path)
    first.scan(two(), SCOPE, SEEDS)
    before = list(first.recent)
    first.close()
    journal = tmp_path / "state" / "changes.jsonl"
    with open(journal, "a") as f:
        f.write('{"at": "2026')
    again = watcher(tmp_path)
    assert before and list(again.recent) == before
    again.scan(Client(), SCOPE, SEEDS)
    again.close()
    # The new line was not joined to the broken one.
    assert json.loads(journal.read_text().splitlines()[-1])["kind"] == "scan_failed"
    last = watcher(tmp_path)
    assert last.recent[-1].kind == "scan_failed"
    last.close()
