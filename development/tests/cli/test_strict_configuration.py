"""A configuration value of the wrong type must stop the process.

KF-135. ``bool("false")`` is ``True``, and the entry points coerced:
the *string* ``"false"`` for ``propose_containment`` turned containment
proposals on. The four flags and every number in both entry points are
read strictly now; these tests try to get a wrong type past them.
"""

from __future__ import annotations

import ast
import json
import math
from pathlib import Path

import pytest

from annulon.cli import _config
from annulon.cli.agent import Agent
from annulon.cli.broker import build_server

SRC = Path(__file__).resolve().parents[2] / "src" / "annulon" / "cli"

NOT_BOOLEANS = ["false", "true", "False", "no", "off", "", "0", 0, 1, 0.0,
                None, [], [False], {}, {"value": False}]


class TestFlag:
    @pytest.mark.parametrize("value", NOT_BOOLEANS,
                             ids=lambda v: f"{type(v).__name__}:{v!r}")
    @pytest.mark.parametrize("default", [True, False])
    def test_nothing_but_a_boolean_is_read_as_one(self, value, default):
        with pytest.raises(SystemExit, match="'some_flag' must be true or false"):
            _config.flag({"some_flag": value}, "some_flag", default)

    @pytest.mark.parametrize("value", [True, False])
    @pytest.mark.parametrize("default", [True, False])
    def test_a_boolean_is_returned_whatever_the_default(self, value, default):
        assert _config.flag({"f": value}, "f", default) is value

    @pytest.mark.parametrize("default", [True, False])
    def test_an_absent_key_takes_the_default(self, default):
        assert _config.flag({}, "f", default) is default

    def test_the_refusal_does_not_echo_the_value(self):
        with pytest.raises(SystemExit) as info:
            _config.flag({"f": "s3cret-looking-value"}, "f", False)
        assert "s3cret" not in str(info.value)


class TestNumbers:
    @pytest.mark.parametrize("value", [True, False, "300", "", None, 3.0,
                                       [300], {"n": 300}])
    def test_an_integer_is_only_an_integer(self, value):
        with pytest.raises(SystemExit, match="'n' must be a whole number"):
            _config.integer({"n": value}, "n", 5)

    def test_the_minimum_is_inclusive(self):
        assert _config.integer({"n": 1}, "n", 5, minimum=1) == 1
        with pytest.raises(SystemExit, match="at least 1"):
            _config.integer({"n": 0}, "n", 5, minimum=1)

    @pytest.mark.parametrize("value", [True, "1.5", None, [1.5], math.nan,
                                       math.inf, -math.inf])
    def test_a_number_is_finite_and_not_a_boolean(self, value):
        with pytest.raises(SystemExit, match="'x' must be a finite number"):
            _config.number({"x": value}, "x", 1.0)

    def test_a_number_accepts_integers_and_floats(self):
        assert _config.number({"x": 2}, "x", 1.0) == 2.0
        assert _config.number({"x": 0.5}, "x", 1.0, minimum=0.5) == 0.5
        with pytest.raises(SystemExit, match="at least 0.5"):
            _config.number({"x": 0.49}, "x", 1.0, minimum=0.5)

    def test_absent_takes_the_default(self):
        assert _config.integer({}, "n", 7) == 7
        assert _config.number({}, "x", 1.5) == 1.5


class TestTheAgentEntryPoint:
    """Through the real constructor, with the tier that needs a Linux
    kernel switched off so this runs anywhere."""

    BASE = {"process_table": False}

    def test_control_real_booleans_do_what_they_say(self):
        assert Agent(dict(self.BASE, propose_containment=False)).propose is False
        assert Agent(dict(self.BASE, propose_containment=True)).propose is True
        assert Agent(dict(self.BASE)).propose is False

    @pytest.mark.parametrize("value", NOT_BOOLEANS,
                             ids=lambda v: f"{type(v).__name__}:{v!r}")
    def test_the_string_false_no_longer_enables_proposals(self, value):
        with pytest.raises(SystemExit, match="propose_containment"):
            Agent(dict(self.BASE, propose_containment=value))

    @pytest.mark.parametrize("key", ["liveness_enabled", "process_table"])
    @pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
    def test_the_other_agent_flags(self, key, value):
        with pytest.raises(SystemExit, match=key):
            Agent(dict(self.BASE, **{key: value}))

    @pytest.mark.parametrize("value", [True, "300", 0, -5, 1.5])
    def test_a_containment_duration_that_is_not_a_positive_integer(self, value):
        with pytest.raises(SystemExit, match="containment_seconds"):
            Agent(dict(self.BASE, containment_seconds=value))


class TestTheBrokerEntryPoint:
    def config(self, tmp_path, **extra) -> Path:
        path = tmp_path / "broker.json"
        path.write_text(json.dumps(dict(
            socket_path=str(tmp_path / "b.sock"),
            journal_path=str(tmp_path / "j" / "a.jsonl"),
            backend="unavailable", **extra)))
        return path

    def test_control_a_real_boolean_is_honoured(self, tmp_path):
        _, server = build_server(self.config(tmp_path, require_privilege=False))
        assert server._config.require_privilege is False
        _, server = build_server(self.config(tmp_path))
        assert server._config.require_privilege is True

    @pytest.mark.parametrize("value", ["false", "true", 0, 1, None, []])
    def test_require_privilege_is_not_coerced(self, tmp_path, value):
        """It used to coerce toward 'required', the safe side, by luck.
        A value the broker cannot read is now a refusal to start."""
        with pytest.raises(SystemExit, match="require_privilege"):
            build_server(self.config(tmp_path, require_privilege=value))

    @pytest.mark.parametrize("value", [True, "1.0", 0, -1, None])
    def test_the_sweep_interval(self, tmp_path, value):
        with pytest.raises(SystemExit, match="sweep_seconds"):
            build_server(self.config(tmp_path, sweep_seconds=value))


def test_no_entry_point_coerces_a_configuration_value():
    """The family, not the four instances: no ``bool()``, ``int()`` or
    ``float()`` wrapped around a configuration lookup, in any CLI module,
    including ones added later."""
    offenders = []
    for path in sorted(SRC.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id in {"bool", "int", "float"} and node.args):
                continue
            for inner in ast.walk(node.args[0]):
                if isinstance(inner, ast.Call) \
                        and isinstance(inner.func, ast.Attribute) \
                        and inner.func.attr == "get" \
                        and isinstance(inner.func.value, ast.Name) \
                        and inner.func.value.id in {"config", "raw", "entry"}:
                    offenders.append(f"{path.name}:{node.lineno}")
    assert offenders == [], f"coerced configuration lookups: {offenders}"


class TestTheAgentMainLoop:
    """Survivors on ``cli/agent.py``'s loop: ``--once`` runs exactly one
    turn, and the stop flag ends the loop."""

    def _config(self, tmp_path) -> Path:
        path = tmp_path / "agent.json"
        path.write_text(json.dumps({"process_table": False,
                                    "liveness_enabled": False}))
        return path

    def test_once_runs_exactly_one_turn(self, tmp_path, monkeypatch, capsys):
        from annulon.cli import agent as agent_cli
        turns = {"n": 0}

        def one_turn(self):
            turns["n"] += 1
            return {"observations": turns["n"]}

        monkeypatch.setattr(agent_cli.Agent, "start_sensor", lambda self: None)
        monkeypatch.setattr(agent_cli.Agent, "turn", one_turn)
        monkeypatch.setattr(agent_cli.Agent, "stop", lambda self: None)
        monkeypatch.setattr(agent_cli.Agent, "sensor", None, raising=False)
        monkeypatch.setattr(agent_cli.time, "sleep",
                            lambda *_: pytest.fail("slept despite --once"))
        assert agent_cli.main(["--config", str(self._config(tmp_path)),
                               "--once"]) == 0
        assert turns["n"] == 1
        assert capsys.readouterr().out.strip() != ""

    def test_the_stop_flag_ends_the_loop(self, tmp_path, monkeypatch):
        from annulon.cli import agent as agent_cli
        state = {"stopper": None, "turns": 0}

        def turn(self):
            state["turns"] += 1
            if state["turns"] >= 2:
                state["stopper"]()               # raise the flag mid-run
            return {}

        monkeypatch.setattr(agent_cli.Agent, "start_sensor", lambda self: None)
        monkeypatch.setattr(agent_cli.Agent, "turn", turn)
        monkeypatch.setattr(agent_cli.Agent, "stop", lambda self: None)
        monkeypatch.setattr(agent_cli.Agent, "sensor", None, raising=False)
        monkeypatch.setattr(agent_cli.signal, "signal",
                            lambda sig, handler: state.update(stopper=(
                                lambda: handler(sig, None))
                                if sig == agent_cli.signal.SIGTERM
                                else state["stopper"]))
        monkeypatch.setattr(agent_cli.time, "sleep", lambda *_: None)
        assert agent_cli.main(["--config", str(self._config(tmp_path)),
                               "--interval", "0"]) == 0
        assert state["turns"] == 2               # stopped after the flag, not before
