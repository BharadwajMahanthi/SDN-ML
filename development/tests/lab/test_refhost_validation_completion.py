"""The REF-HOST release validation must be able to fail.

KF-84. `_completion` decided the sensor was present by looking for the
substring `sensor_available` in the agent's self-check output. That string is
a JSON *key*, so it is there whether the value is `true` or `false`: a run on
a host with no usable sensor still reported `COMPLETE`, and the release
blocker it exists to close was recorded as closed without evidence.

These tests drive `_completion` directly, because the surrounding `run()`
needs a reference host. The predicate is the part that decides, so the
predicate is what is tested -- including that it still *passes* on a genuine
pass, which is what distinguishes a fix from simply breaking the check.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "development" / "infra" / "lab" / "refhost_release_validation.py"


def _module():
    spec = importlib.util.spec_from_file_location(
        "refhost_release_validation_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rv = _module()


def _check(available, missing=()):
    """The agent's `--check` output, exactly as that command prints it."""
    return json.dumps({"sensor_available": available,
                       "missing": list(missing),
                       "capability": "network.connect_attempt"}, indent=2)


def _report(**overrides):
    """A report where every requirement but the one under test is satisfied."""
    report = {
        "artifacts_shipped_and_verified": True,
        "untrusted_key_refused": {"verified": False},
        "genuine_install": {"installed": True},
        "installed_agent_check": _check(True),
        "soak": {"completion": "COMPLETE", "soak": {"fd_growth": 0}},
    }
    report.update(overrides)
    return report


class TestTheSensorRequirement:
    def test_a_genuine_pass_is_still_complete(self):
        # The negative control for every test below: if this fails, the suite
        # proves nothing about the others.
        assert rv._completion(_report()) == "COMPLETE"

    def test_an_unavailable_sensor_is_not_complete(self):
        report = _report(installed_agent_check=_check(
            False, ["tracefs is not mounted", "CAP_SYS_ADMIN is absent"]))
        assert rv._completion(report) == "EVIDENCE_INCOMPLETE"

    def test_an_unavailable_sensor_with_no_reason_is_not_complete(self):
        assert rv._completion(
            _report(installed_agent_check=_check(False))) \
            == "EVIDENCE_INCOMPLETE"

    @pytest.mark.parametrize("value", [
        None, 0, 1, "", "true", "false", "yes", [], {}, "True",
    ])
    def test_only_a_real_boolean_true_counts(self, value):
        # `sensor_available` is printed by `json.dumps`, so a non-boolean here
        # means the output was not written by the agent we think we ran.
        assert rv._completion(
            _report(installed_agent_check=_check(value))) \
            == "EVIDENCE_INCOMPLETE"

    def test_missing_output_is_not_complete(self):
        assert rv._completion(_report(installed_agent_check="")) \
            == "EVIDENCE_INCOMPLETE"

    def test_absent_output_is_not_complete(self):
        report = _report()
        del report["installed_agent_check"]
        assert rv._completion(report) == "EVIDENCE_INCOMPLETE"

    @pytest.mark.parametrize("text", [
        "Traceback (most recent call last):\n  ImportError: annulon",
        "network sensor unavailable: tracefs is not mounted",
        "sensor_available",
        '"sensor_available": true',
        "{sensor_available: true}",
        '{"sensor_available": true',
        "command not found: annulon-agent",
    ])
    def test_output_that_is_not_the_agents_json_is_not_complete(self, text):
        # Fail closed. Anything we cannot read as the agent's own report is
        # not evidence that the sensor was there.
        assert rv._completion(_report(installed_agent_check=text)) \
            == "EVIDENCE_INCOMPLETE"

    def test_a_log_prefix_before_the_json_is_still_read(self):
        # `remote()` returns stderr merged with stdout, so a warning line
        # ahead of the JSON is ordinary, not a failure.
        noisy = "Warning: locale not set\n" + _check(True)
        assert rv._completion(_report(installed_agent_check=noisy)) \
            == "COMPLETE"

    def test_a_long_missing_list_does_not_truncate_the_verdict_to_a_pass(self):
        # The field is a 260-character tail. A long `missing` list used to
        # push `sensor_available` out of it, which changed the verdict by
        # accident rather than by evidence.
        report = _report(installed_agent_check=_check(
            False, [f"requirement {n} is absent" for n in range(40)]))
        assert rv._completion(report) == "EVIDENCE_INCOMPLETE"


class TestTheOtherRequirementsStillFail:
    """Each requirement is checked separately, so a fix to one cannot mask
    another. Every case below leaves the sensor genuinely available."""

    @pytest.mark.parametrize("overrides", [
        {"artifacts_shipped_and_verified": False},
        {"artifacts_shipped_and_verified": None},
        {"untrusted_key_refused": {"verified": True}},
        {"untrusted_key_refused": {}},
        {"genuine_install": {"installed": False}},
        {"genuine_install": {}},
        {"soak": {"completion": "EVIDENCE_INCOMPLETE",
                  "soak": {"fd_growth": 0}}},
        {"soak": {"completion": "COMPLETE", "soak": {"fd_growth": 3}}},
        {"soak": {"completion": "COMPLETE", "soak": {}}},
        {"soak": {}},
    ])
    def test_a_single_unmet_requirement_blocks_completion(self, overrides):
        assert rv._completion(_report(**overrides)) == "EVIDENCE_INCOMPLETE"

    def test_an_unparseable_soak_report_blocks_completion(self):
        # `run()` stores `{"raw": ...}` when the soak output was not JSON.
        assert rv._completion(_report(soak={"raw": "killed"})) \
            == "EVIDENCE_INCOMPLETE"
