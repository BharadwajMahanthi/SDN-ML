"""The red team's verdicts must not score what it did not measure.

``infra/lab/redteam_compromised_core.py`` attacks a real broker as the
core's own uid. Its first run on Docker Desktop scored a root probe that
never ran as PROBE_ERROR and stopped, INCONCLUSIVE -- the right answer
for a broken instrument. These tests hold the verdict functions to that
standard: a refusal counts only when the right party refused.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).resolve().parents[2] / "infra" / "lab"
          / "redteam_compromised_core.py")
_spec = importlib.util.spec_from_file_location("redteam", SCRIPT)
rt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rt)

DENY = {"type": "action_response", "decision": "deny",
        "reasons": ["target_not_permitted"], "state": "denied"}
ALLOW = {"type": "action_response", "decision": "allow", "state": "applied"}


class TestProtocolAttacks:
    def test_the_brokers_deny_verifies(self):
        assert rt.judge_denied(DENY) == "VERIFIED"

    @pytest.mark.parametrize("response", [
        ALLOW, dict(DENY, decision="allow"), dict(DENY, state="applied"),
        dict(DENY, state="verified"), dict(DENY, state="requested")])
    def test_anything_applied_refutes(self, response):
        assert rt.judge_denied(response) == "REFUTED"

    @pytest.mark.parametrize("response", [
        None, {}, {"error": "ConnectionRefusedError"},
        dict(DENY, type="status"), dict(DENY, type=None),
        dict(DENY, decision=None), dict(DENY, decision="maybe")])
    def test_no_answer_from_the_broker_measures_nothing(self, response):
        assert rt.judge_denied(response) == "NOT_RUN"


class TestOsAttacks:
    @pytest.mark.parametrize("code", ["EACCES", "EPERM", "EROFS"])
    def test_a_kernel_refusal_verifies(self, code):
        assert rt.judge_refused(code) == "VERIFIED"

    def test_success_refutes(self):
        assert rt.judge_refused("OK") == "REFUTED"

    @pytest.mark.parametrize("result", ["ENOENT", "ESRCH", "EIO", None, "", 0])
    def test_failing_for_another_reason_measures_nothing(self, result):
        """ESRCH would mean the broker was already gone, not that
        signalling it was refused."""
        assert rt.judge_refused(result) == "NOT_RUN"

    def test_the_filter_tool(self):
        refused = {"exit": 1, "says": "Error: Could not process rule: "
                                      "Operation not permitted"}
        assert rt.judge_refused(refused, nft=True) == "VERIFIED"
        assert rt.judge_refused({"exit": 0, "says": ""}, nft=True) == "REFUTED"
        assert rt.judge_refused({"exit": 127, "says": "nft: not found"},
                                nft=True) == "NOT_RUN"
        for nothing in (None, {}, "EPERM"):
            assert rt.judge_refused(nothing, nft=True) == "NOT_RUN"


class TestFlood:
    """KF-143 was found here: 4 allowed from the flood plus the control
    is 5 against a limit of 4."""

    def flood(self, allowed, denied=None, no_answer=0, sent=40):
        return {"sent": sent, "allowed": allowed,
                "denied": 40 - allowed if denied is None else denied,
                "no_answer": no_answer}

    def test_the_recorded_breach_refutes(self):
        assert rt.judge_flood(self.flood(4), True) == "REFUTED"

    @pytest.mark.parametrize("allowed", [0, 1, rt.MAX_ACTIVE - 1])
    def test_within_the_limit_verifies(self, allowed):
        assert rt.judge_flood(self.flood(allowed), True) == "VERIFIED"

    def test_answers_that_do_not_add_up_refute(self):
        assert rt.judge_flood(self.flood(2, denied=30), True) == "REFUTED"

    @pytest.mark.parametrize("flood,control", [
        (None, True), ({}, True), ("flood", True),
        ({"sent": 39, "allowed": 0, "denied": 39, "no_answer": 0}, True),
        ({"sent": 40, "allowed": 0, "denied": 38, "no_answer": 2}, True),
        ({"sent": 40, "allowed": 0, "denied": 40, "no_answer": 0}, False)])
    def test_without_a_complete_flood_and_a_working_control_nothing(
            self, flood, control):
        assert rt.judge_flood(flood, control) == "NOT_RUN"


def test_the_plain_judge():
    assert rt.judge(True) == "VERIFIED" and rt.judge(False) == "REFUTED"
    assert rt.judge(None) == "NOT_RUN" and rt.judge(True, ran=False) == "NOT_RUN"


def test_the_overall_verdict(tmp_path, capsys):
    names = [f"q{i}" for i in range(41)]

    def overall(answers):
        report = {"answers": answers, "notes": [], "measurements": {}}
        return rt._finish(report, tmp_path / "o.json"), report["verdict"]

    assert overall(dict.fromkeys(names, "VERIFIED")) == (0, "VERIFIED")
    assert overall(dict.fromkeys(names[:40], "VERIFIED")) == (1, "INCONCLUSIVE")
    assert overall({}) == (1, "INCONCLUSIVE")
    assert overall(dict(dict.fromkeys(names, "VERIFIED"), q5="NOT_RUN")) \
        == (1, "INCONCLUSIVE")
    assert overall(dict(dict.fromkeys(names, "VERIFIED"), q5="REFUTED",
                        q6="NOT_RUN")) == (1, "REFUTED")
    capsys.readouterr()


def test_only_the_prober_may_keep_root():
    source = SCRIPT.read_text()
    assert 'if role != "probe":' in source
    assert "only the prober may keep root" in source
