"""Exercise the installed framework in its own process (ADR-028)."""

import json
import os
import socket
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(find_spec("os_ken") is None, reason="requires the optional SDN framework")


def launch(directory):
    development = Path(__file__).resolve().parents[2]
    launcher = development / "infra" / "lab" / "run_controller.py"
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    result = subprocess.run(
        [sys.executable, str(launcher), "--loopback", "--ofp-port", str(port),
         "--evidence", str(directory), "--seconds", "1"],
        env={**os.environ, "SDNGUARD_SRC": str(development / "src")},
        capture_output=True, text=True, timeout=15, check=False,
    )
    return result, port


def test_loopback_controller_drains_timer_and_writes_final_health(tmp_path):
    result, port = launch(tmp_path)
    assert result.returncode == 0, result.stderr[-500:]
    health = json.loads((tmp_path / "health.json").read_text())
    assert health["adapter"]["timer_ticks"] > 0
    assert health["adapter"]["events_seen"] == 0
    assert health["switches_connected"] == health["findings_recorded"] == 0
    entries = (tmp_path / "controller_events.jsonl").read_text().splitlines()
    assert json.loads(entries[0])["kind"] == "controller_started"
    assert json.loads(entries[-1])["kind"] == "controller_stopped"
    assert json.loads(entries[-1])["health"] == health
    with socket.socket() as check:
        check.bind(("127.0.0.1", port))


def test_launcher_exits_and_releases_port_if_initial_journal_write_fails(tmp_path):
    (tmp_path / "controller_events.jsonl").mkdir()
    result, port = launch(tmp_path)
    assert result.returncode == 1
    assert "Controller terminated" in result.stderr
    assert str(tmp_path) not in result.stderr
    assert not (tmp_path / "health.json").exists()
    with socket.socket() as check:
        check.bind(("127.0.0.1", port))
