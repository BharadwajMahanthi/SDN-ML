"""KF-143: a replayed request id erased the record of a live restriction.

Found by the red team (``infra/lab/redteam_compromised_core.py``) on a
real kernel: the compromised core applied one restriction, replayed its
id, and the broker journalled the denial under the same id. The journal
keeps one latest record per id, so the live restriction's record became
"denied". The kernel still held the rule; the broker no longer counted,
expired, reconciled or could release it. Measured: 5 drop rules in the
kernel against a policy limit of 4, broker status reporting 4.

Each test here is the attack, through the broker's own entry point,
with the enforcement backend recording what would reach the kernel.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from annulon.response.broker import Broker, BrokerConfig
from annulon.response.contract import (
    ActionState, ActionType, SCHEMA_VERSION, TargetKind,
)
from annulon.response.enforcement import RecordingEnforcer
from annulon.response.journal import ActionJournal, JournalError
from annulon.response.policy import BrokerPolicy

NOW = datetime(2026, 12, 27, 12, tzinfo=timezone.utc)
WORKLOAD = 1500
LIMIT = 3


def build(tmp_path, enforcer=None):
    config = BrokerConfig(
        host_id="host-alpha", boot_id="boot-7",
        socket_path=str(tmp_path / "s.sock"),
        journal_path=tmp_path / "actions.jsonl",
        caller_uids={999: "annulon-core"})
    policy = BrokerPolicy(
        permitted_uids=frozenset({WORKLOAD}),
        authorized_callers=frozenset({"annulon-core"}),
        max_ttl=timedelta(minutes=10), max_active_actions=LIMIT,
        max_requests_per_minute=1000)
    enforcer = enforcer or RecordingEnforcer()
    return Broker(config, policy, enforcer=enforcer, clock=lambda: NOW), enforcer


_counter = iter(range(1, 10 ** 6))


def request(request_id=None, action=ActionType.TEMPORARY_EGRESS_RESTRICTION,
            finding="finding-00000001", port=None) -> dict:
    body = {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id or f"req-{next(_counter):012d}",
        "action_type": action.value,
        "target": {"kind": TargetKind.SERVICE_UID.value, "host_id": "host-alpha",
                   "boot_id": "boot-7", "identifier": str(WORKLOAD),
                   "service_name": "batch-worker"},
        "duration_seconds": 300, "reason": "red team",
        "finding_id": finding, "requested_at": NOW.isoformat(),
        "requesting_component": "annulon-core", "policy_version": "",
        "destination_cidr": "203.0.113.5/32"}
    if port is not None:
        body["destination_port"] = port
    return body


def send(broker, body) -> dict:
    return broker.handle({"schema_version": SCHEMA_VERSION,
                          "type": "action_request", "request": body},
                         caller="annulon-core")


def test_a_replay_is_denied_and_the_live_record_survives(tmp_path):
    broker, _ = build(tmp_path)
    live = request(port=1)
    assert send(broker, live)["decision"] == "allow"
    replay = send(broker, dict(live))
    assert replay["decision"] == "deny"
    entry = broker.journal.get(live["request_id"])
    assert entry.state.holds_os_state, entry.state
    assert entry.owned_resource is not None
    assert broker.journal.active_count() == 1
    assert broker.status()["active_actions"] == 1


def test_the_denial_is_still_journalled_and_names_the_replayed_id(tmp_path):
    broker, _ = build(tmp_path)
    live = request(port=1)
    send(broker, live)
    send(broker, dict(live))
    send(broker, dict(live))
    denials = [line for line in
               (tmp_path / "actions.jsonl").read_text().splitlines()
               if '"denied"' in line]
    assert len(denials) == 2
    assert all(f"duplicate of {live['request_id']}" in d for d in denials)
    assert all(":dup-" in d for d in denials)


def test_replaying_cannot_lift_the_active_limit(tmp_path):
    """The red team's exact sequence, repeated: fill the limit, replay
    every live id, ask again. Before the fix each replay freed a slot."""
    broker, enforcer = build(tmp_path)
    live = [request(port=p) for p in range(LIMIT)]
    for body in live:
        assert send(broker, body)["decision"] == "allow"
    for _ in range(3):
        for body in live:
            assert send(broker, dict(body))["decision"] == "deny"
        extra = send(broker, request(port=999))
        assert extra["decision"] == "deny"
        assert "too_many_active_actions" in extra["reasons"]
    assert broker.journal.active_count() == LIMIT
    assert len(enforcer.applied) == LIMIT


def test_a_replayed_restriction_still_expires(tmp_path):
    broker, enforcer = build(tmp_path)
    live = request(port=1)
    send(broker, live)
    send(broker, dict(live))
    broker._clock = lambda: NOW + timedelta(minutes=6)
    expired = broker.expire_due()
    assert live["request_id"] in expired
    assert broker.journal.active_count() == 0


def test_a_replayed_restriction_can_still_be_released(tmp_path):
    broker, _ = build(tmp_path)
    live = request(port=1)
    send(broker, live)
    send(broker, dict(live))
    release = send(broker, request(action=ActionType.RELEASE_RESTRICTION,
                                   finding=live["request_id"]))
    assert release["state"] == ActionState.RELEASED.value
    assert "no owned resource" not in release.get("detail", "")
    assert broker.journal.active_count() == 0


def test_a_restarted_broker_still_sees_the_live_restriction(tmp_path):
    broker, _ = build(tmp_path)
    live = request(port=1)
    send(broker, live)
    send(broker, dict(live))
    again, _ = build(tmp_path)
    assert [e.action_id for e in again.journal.unreconciled()] == \
        [live["request_id"]]


def test_a_release_request_reusing_a_live_id_does_not_erase_it(tmp_path):
    """The same family through the other action type: a release whose
    own request id is a live restriction's id."""
    broker, _ = build(tmp_path)
    live = request(port=1)
    send(broker, live)
    hostile = request(request_id=live["request_id"],
                      action=ActionType.RELEASE_RESTRICTION,
                      finding="finding-00000009")
    assert send(broker, hostile)["decision"] == "deny"
    assert broker.journal.get(live["request_id"]).state.holds_os_state


# -- the journal's own rule ---------------------------------------------------

def test_the_journal_refuses_a_second_first_record(tmp_path):
    from annulon.response.contract import Target
    journal = ActionJournal(tmp_path / "j.jsonl")
    target = Target(kind=TargetKind.SERVICE_UID, host_id="h", boot_id="b",
                    identifier=str(WORKLOAD), service_name="w")
    kwargs = dict(action_type=ActionType.TEMPORARY_EGRESS_RESTRICTION,
                  target=target, policy_version="1", requested_by="c",
                  requested_at=NOW)
    journal.record(action_id="action-00000001", state=ActionState.APPLIED,
                   **kwargs)
    for state in (ActionState.DENIED, ActionState.APPLYING, ActionState.FAILED,
                  ActionState.RELEASED):
        with pytest.raises(JournalError):
            journal.record(action_id="action-00000001", state=state, **kwargs)
    assert journal.get("action-00000001").state is ActionState.APPLIED
    # Later states of the same action still go through ``transition``.
    journal.transition("action-00000001", ActionState.RELEASED)
    assert journal.get("action-00000001").state is ActionState.RELEASED


def test_the_derived_id_is_a_valid_unique_id_for_the_longest_caller_id(
        tmp_path):
    from annulon.response.contract import _ID
    broker, _ = build(tmp_path)
    longest = "a" * 64
    send(broker, request(request_id=longest, port=1))
    seen = set()
    for _ in range(3):
        derived = broker._derived_denial_id(longest)
        assert _ID.match(derived) and len(derived) <= 64
        assert derived not in seen
        seen.add(derived)
