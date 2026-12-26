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
