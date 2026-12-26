"""The shipped service units must run executables the package installs.

KF-133: ``annulon-core.service`` ran ``/opt/annulon/bin/annulon-core``.
The package has never installed an executable of that name, so the
hardened unit could not have started as written and nobody had noticed.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
UNITS = sorted((REPO / "development" / "infra" / "broker").glob("*.service"))


def declared_entry_points() -> set[str]:
    project = tomllib.loads((REPO / "pyproject.toml").read_text())
    return set(project["project"]["scripts"])


def exec_starts(unit: Path) -> list[str]:
    return [line.split("=", 1)[1].strip()
            for line in unit.read_text().splitlines()
            if re.match(r"\s*ExecStart\s*=", line)]


def test_the_units_and_the_entry_points_are_actually_found():
    assert len(UNITS) >= 2, "no units found; the check below would be vacuous"
    assert {"annulon-broker", "annulon-agent"} <= declared_entry_points()


@pytest.mark.parametrize("unit", UNITS, ids=lambda p: p.name)
def test_every_unit_starts_a_declared_entry_point(unit: Path):
    commands = exec_starts(unit)
    assert commands, f"{unit.name} has no ExecStart"
    for command in commands:
        executable = command.lstrip("-@+!:").split()[0]
        assert Path(executable).name in declared_entry_points(), (
            f"{unit.name} runs {executable}, which the package does not "
            f"install; declared: {sorted(declared_entry_points())}")
        assert Path(executable).is_absolute(), (
            f"{unit.name} runs a relative command, which systemd resolves "
            f"against a search path the unit does not control")


def test_the_core_unit_does_not_run_as_root():
    unit = (REPO / "development" / "infra" / "broker"
            / "annulon-core.service").read_text()
    users = re.findall(r"^\s*User\s*=\s*(\S+)", unit, flags=re.M)
    assert users and all(user not in ("root", "0") for user in users)


# --- the example configuration shipped beside the units (KF-132, KF-139) ----

import json  # noqa: E402

EXAMPLES = REPO / "development" / "infra" / "broker"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text())


def test_the_core_unit_is_given_no_capability_and_is_not_told_to_take_one():
    """CAP_NET_ADMIN changes packet filter rules. The unit once carried
    a comment inviting the operator to grant it for the process
    connector, which would have let the core do the broker's job."""
    lines = (EXAMPLES / "annulon-core.service").read_text().splitlines()
    live = [line.strip() for line in lines
            if line.strip() and not line.lstrip().startswith("#")]
    assert "CapabilityBoundingSet=" in live
    assert "AmbientCapabilities=" in live
    assert "NoNewPrivileges=yes" in live
    assert not any(line.startswith(("AmbientCapabilities=CAP",
                                    "CapabilityBoundingSet=CAP"))
                   for line in live)
    assert not any("AmbientCapabilities=CAP" in line for line in lines)
    assert "User=annulon-core" in live and "User=root" not in live


def test_the_example_core_configuration_is_one_the_agent_accepts():
    from annulon.cli.agent import Agent
    config = _example("core.json.example")
    assert config["telemetry_from_broker"] is True
    assert config["propose_containment"] is False       # opt-in, not default
    agent = Agent(dict(config, process_table=False))
    assert agent.telemetry_from_broker is True and agent.sensor is None
    assert agent.propose is False


def test_the_example_broker_configuration_is_one_the_broker_accepts(
        tmp_path, monkeypatch):
    import grp
    import os
    from annulon.cli import broker as broker_cli
    raw = _example("broker.json.example")
    # The placeholder must be refused as shipped: a broker that started
    # on it would authorize nobody, silently. A real policy file stands in
    # for /etc/annulon/policy.json, so the placeholder -- and not the
    # missing file -- is what this proves is refused.
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"max_ttl_seconds": 60,
                                  "permitted_uids": [59002]}))
    path = tmp_path / "broker.json"
    path.write_text(json.dumps(dict(
        raw, policy_file=str(policy),
        journal_path=str(tmp_path / "j" / "a.jsonl"),
        socket_path=str(tmp_path / "b.sock"))))
    with pytest.raises(SystemExit) as caught:
        broker_cli.build_server(path)
    assert "is not a uid" in str(caught.value)

    assert raw["socket_group"] == "annulon-core"
    assert raw["telemetry"]["callers"] == ["annulon-core"]
    assert list(raw["caller_uids"].values()) == ["annulon-core"]
    # Filled in the way the README says, on a host of the right kind.
    filled = dict(raw, caller_uids={"59001": "annulon-core"},
                  socket_group=grp.getgrgid(os.getgid()).gr_name,
                  journal_path=str(tmp_path / "j" / "a.jsonl"),
                  socket_path=str(tmp_path / "b.sock"),
                  backend="unavailable")
    filled["policy_file"] = str(policy)
    path.write_text(json.dumps(filled))
    monkeypatch.setattr(broker_cli.sys, "platform", "linux")
    broker, server = broker_cli.build_server(path)
    assert broker.telemetry_status()["stream"] == "tracefs_network"
    assert server._config.socket_group == os.getgid()
    assert server._config.telemetry_callers == frozenset({"annulon-core"})


def test_the_two_examples_agree_on_the_socket():
    assert _example("core.json.example")["broker_socket"] == \
        _example("broker.json.example")["socket_path"]
