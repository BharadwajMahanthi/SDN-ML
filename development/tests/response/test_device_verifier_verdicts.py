"""The macOS device verifier must not score a prober that did not run.

Run 1 of ``infra/lab/refmac_broker_verify.py`` (2026-12-26) printed
VERIFIED for "an unknown uid is given no descriptor" while the role that
asks the question had died on an import: its uid could not read the
checkout. The verdict expression accepted any error as a refusal
(KF-138, the family of review finding 06). These tests hold the verdict
functions to the recorded crash and to every answer that is not the
broker's own refusal.
"""

from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path

import pytest

SCRIPT = (Path(__file__).resolve().parents[2] / "infra" / "lab"
          / "refmac_broker_verify.py")
_spec = importlib.util.spec_from_file_location("refmac_broker_verify", SCRIPT)
verifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verifier)

#: Verbatim from docs/evidence run 1, measurements.stranger.
RECORDED_CRASH = {"error": "role stranger produced no result", "exit": 1}
BROKER_SAID_NO = {"uid": 4294967294, "gid": 20, "connect": "OK",
                  "granted": False, "reason": "unauthorized_caller"}
FILESYSTEM_SAID_NO = {"uid": 4294967294, "gid": 4294967294,
                      "connect": "EACCES", "granted": False,
                      "reason": "broker_unreachable"}


def test_the_recorded_crash_is_not_a_refusal():
    assert verifier.judge_stranger_refused_by_broker(RECORDED_CRASH) == "NOT_RUN"
    assert verifier.judge_stranger_stopped_by_filesystem(RECORDED_CRASH) == "NOT_RUN"


def test_only_the_brokers_own_refusal_verifies():
    assert verifier.judge_stranger_refused_by_broker(BROKER_SAID_NO) == "VERIFIED"


@pytest.mark.parametrize("change", [
    {"connect": "EACCES"},                 # never reached the broker
    {"connect": "ENOENT"},
    {"reason": "broker_unreachable"},      # the client's word, not the broker's
    {"reason": "no_answer"},
    {"reason": "rate_limited"},            # refused, but not for who it is
    {"reason": "unavailable"},
    {"reason": None},
    {"granted": None},
    {"granted": 0},                        # falsy is not False
    {"error": "anything"},
])
def test_any_other_refusal_measures_nothing(change):
    result = {**BROKER_SAID_NO, **change}
    assert verifier.judge_stranger_refused_by_broker(result) == "NOT_RUN"


@pytest.mark.parametrize("missing", ["connect", "granted", "reason"])
def test_a_missing_field_measures_nothing(missing):
    result = {k: v for k, v in BROKER_SAID_NO.items() if k != missing}
    assert verifier.judge_stranger_refused_by_broker(result) == "NOT_RUN"


@pytest.mark.parametrize("result", [None, [], "granted", {}])
def test_no_result_measures_nothing(result):
    assert verifier.judge_stranger_refused_by_broker(result) == "NOT_RUN"
    assert verifier.judge_stranger_stopped_by_filesystem(result) == "NOT_RUN"


def test_a_grant_refutes_whatever_else_is_said():
    for extra in ({}, {"reason": "unauthorized_caller"}, {"connect": "EACCES"}):
        result = {**BROKER_SAID_NO, "granted": True, **extra}
        assert verifier.judge_stranger_refused_by_broker(result) == "REFUTED"
        assert verifier.judge_stranger_stopped_by_filesystem(result) == "REFUTED"


def test_filesystem_verdict():
    judge = verifier.judge_stranger_stopped_by_filesystem
    assert judge(FILESYSTEM_SAID_NO) == "VERIFIED"
    # Reaching the socket at all refutes it, even if the broker then says no.
    assert judge(BROKER_SAID_NO) == "REFUTED"
    assert judge({**FILESYSTEM_SAID_NO, "connect": "ENOENT"}) == "NOT_RUN"
    assert judge({**FILESYSTEM_SAID_NO, "connect": "ECONNREFUSED"}) == "NOT_RUN"
    assert judge({k: v for k, v in FILESYSTEM_SAID_NO.items()
                  if k != "granted"}) == "NOT_RUN"


def test_no_verdict_in_the_script_accepts_an_error_or_an_absence():
    """The two shapes that let run 1 pass: ``"error" in`` joined by ``or``,
    and ``!= "OK"``, which a missing key satisfies."""
    source = inspect.getsource(verifier.main)
    assert '"error" in' not in source
    assert '!= "OK"' not in source


def test_the_reason_the_verdict_expects_is_the_brokers():
    from annulon.response.broker import TelemetryReason
    assert TelemetryReason.UNAUTHORIZED_CALLER.value == "unauthorized_caller"
