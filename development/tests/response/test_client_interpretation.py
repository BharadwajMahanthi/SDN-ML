"""What the core concludes from a broker response it cannot fully trust.

Found by mutation testing the client (2026-12-26): two guards in
``_interpret`` could be deleted without any test failing. Both decide
whether a response is read as *containment happened*, which is the one
conclusion the core must never reach by default.
"""

from __future__ import annotations

import pytest

from annulon.response.client import ResponseOutcome, _interpret


def outcome(body: dict) -> ResponseOutcome:
    return _interpret(body, "req-1").outcome


def test_control_a_well_formed_success_is_read_as_one():
    result = _interpret({"decision": "allow", "state": "effect_verified"},
                        "req-1")
    assert result.outcome is ResponseOutcome.VERIFIED and result.outcome.contained


@pytest.mark.parametrize("state", ["applied", "effect_verified", "released"])
def test_unavailable_enforcement_outranks_everything_else_in_the_response(state):
    """A response saying enforcement is unavailable *and* that the action
    was allowed and applied is self-contradictory. It is not containment."""
    result = _interpret({"enforcement": "unavailable", "decision": "allow",
                         "state": state, "detail": "backend down"}, "req-1")
    assert result.outcome is ResponseOutcome.ENFORCEMENT_UNAVAILABLE
    assert not result.outcome.contained
    assert result.detail == "backend down"


@pytest.mark.parametrize("decision", [None, "", "ALLOW", "maybe", True, 1,
                                      ["allow"], {"decision": "allow"}])
@pytest.mark.parametrize("state", ["applied", "effect_verified", "released"])
def test_only_the_exact_word_allow_can_lead_to_containment(decision, state):
    result = _interpret({"decision": decision, "state": state}, "req-1")
    assert result.outcome is ResponseOutcome.ENFORCEMENT_UNAVAILABLE
    assert not result.outcome.contained
    assert result.detail == "unreadable broker response"
