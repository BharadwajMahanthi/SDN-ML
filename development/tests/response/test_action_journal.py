"""The action journal: what the broker remembers about restrictions.

Crash recovery, expiry and the active-restriction limit all read it, and
KF-143 lived in it. Its first mutation measurement (2026-12-27) was 13
killed, 14 survived: loading, the record-size cap, transitions and
rotation were reachable through other suites but checked by none. These
tests are for those, plus the load-time half of KF-143.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from annulon.response import journal as module
from annulon.response.contract import (
    ActionState, ActionType, Target, TargetKind,
)
from annulon.response.journal import ActionJournal, JournalError, OwnedResource

NOW = datetime(2026, 12, 27, 12, tzinfo=timezone.utc)
TARGET = Target(kind=TargetKind.SERVICE_UID, host_id="h", boot_id="b",
                identifier="1500", service_name="w")


def record(journal, action_id="action-00000001", state=ActionState.APPLIED,
           **changes):
    kwargs = dict(action_type=ActionType.TEMPORARY_EGRESS_RESTRICTION,
                  target=TARGET, state=state, policy_version="1",
                  requested_by="annulon-core", requested_at=NOW)
    kwargs.update(changes)
    return journal.record(action_id=action_id, **kwargs)


def line_of(entry) -> str:
    return json.dumps(entry.to_dict(), separators=(",", ":"), sort_keys=True)


# -- loading: damage is counted, never fatal, never absence ------------------

def test_blank_lines_are_not_corruption(tmp_path):
    path = tmp_path / "j.jsonl"
    first = ActionJournal(path)
    record(first)
    path.write_text("\n   \n" + path.read_text() + "\n\n")
    again = ActionJournal(path)
    assert again.corrupt_records == 0
    assert again.get("action-00000001").state is ActionState.APPLIED


@pytest.mark.parametrize("bad", [
    "[1, 2]", '"a string"', "42", "null",                 # not an object
    '{"action_id": "x"}',                                 # missing fields
    "{not json", '{"truncated": ',                       # power loss
])
def test_a_damaged_line_is_counted_and_the_rest_still_loads(tmp_path, bad):
    path = tmp_path / "j.jsonl"
    first = ActionJournal(path)
    record(first)
    path.write_text(bad + "\n" + path.read_text())
    again = ActionJournal(path)                # must not raise
    assert again.corrupt_records == 1
    assert again.get("action-00000001") is not None


@pytest.mark.parametrize("resource", ["a string", 5, ["backend"], True])
def test_an_owned_resource_that_is_not_an_object_is_corruption(tmp_path,
                                                               resource):
    path = tmp_path / "j.jsonl"
    first = ActionJournal(path)
    entry = record(first)
    raw = entry.to_dict()
    raw["owned_resource"] = resource
    path.write_text(json.dumps(raw) + "\n")
    again = ActionJournal(path)
    assert again.corrupt_records == 1
    assert again.get("action-00000001") is None


def test_an_owned_resource_round_trips(tmp_path):
    path = tmp_path / "j.jsonl"
    first = ActionJournal(path)
    record(first)
    first.transition("action-00000001", ActionState.APPLIED,
                     owned_resource=OwnedResource("nftables", "handle 7", NOW))
    again = ActionJournal(path).get("action-00000001")
    assert again.owned_resource == OwnedResource("nftables", "handle 7", NOW)


# -- loading a journal written before KF-143 was fixed -----------------------

def test_a_denial_after_a_live_record_does_not_erase_it_on_load(tmp_path):
    """The exact shape the old broker wrote for a replay."""
    path = tmp_path / "j.jsonl"
    live = record(ActionJournal(path))
    denial = live.__class__(**{**live.__dict__, "state": ActionState.DENIED,
                               "sequence": live.sequence + 1,
                               "detail": "duplicate_request"})
    with open(path, "a") as handle:
        handle.write(line_of(denial) + "\n")
    again = ActionJournal(path)
    assert again.get("action-00000001").state is ActionState.APPLIED
    assert again.active_count() == 1
    assert again.denials_after_live_records == 1
    assert again.corrupt_records == 0
    # The sequence still moves past it, so the next record is not
    # numbered behind a line already in the file.
    nxt = record(again, action_id="action-00000002")
    assert nxt.sequence == denial.sequence + 1


def test_a_denial_after_a_finished_action_is_not_special(tmp_path):
    """Only a live record is protected; nothing else changes on load."""
    path = tmp_path / "j.jsonl"
    journal = ActionJournal(path)
    record(journal)
    journal.transition("action-00000001", ActionState.RELEASED)
    released = journal.get("action-00000001")
    denial = released.__class__(**{**released.__dict__,
                                   "state": ActionState.DENIED,
                                   "sequence": released.sequence + 1})
    with open(path, "a") as handle:
        handle.write(line_of(denial) + "\n")
    again = ActionJournal(path)
    assert again.get("action-00000001").state is ActionState.DENIED
    assert again.denials_after_live_records == 0


def test_a_live_record_after_a_live_record_still_updates(tmp_path):
    path = tmp_path / "j.jsonl"
    journal = ActionJournal(path)
    record(journal, state=ActionState.APPLYING)
    journal.transition("action-00000001", ActionState.APPLIED)
    again = ActionJournal(path)
    assert again.get("action-00000001").state is ActionState.APPLIED
    assert again.denials_after_live_records == 0


# -- writing -----------------------------------------------------------------

def _line_length(journal, requested_by: str) -> int:
    entry = module.JournalEntry(
        action_id="action-00000009",
        action_type=ActionType.TEMPORARY_EGRESS_RESTRICTION, target=TARGET,
        state=ActionState.APPLIED, policy_version="1",
        requested_by=requested_by, requested_at=NOW,
        sequence=journal._sequence + 1)
    return len(json.dumps(entry.to_dict(), separators=(",", ":"),
                          sort_keys=True, allow_nan=False))


def test_the_record_size_cap_is_exact(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl")
    base = _line_length(journal, "")
    at_cap = "x" * (16 * 1024 - base)
    assert _line_length(journal, at_cap) == 16 * 1024
    record(journal, action_id="action-00000009", requested_by=at_cap)

    over = ActionJournal(tmp_path / "k.jsonl")
    before = (tmp_path / "k.jsonl").exists()
    with pytest.raises(JournalError):
        record(over, action_id="action-00000009", requested_by=at_cap + "x")
    assert over.get("action-00000009") is None          # not half-recorded
    assert (tmp_path / "k.jsonl").exists() is before


def test_transitioning_an_unknown_action_is_refused(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl")
    with pytest.raises(JournalError):
        journal.transition("action-00000404", ActionState.RELEASED)
    assert journal.get("action-00000404") is None


def test_a_transition_keeps_what_it_does_not_change(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl")
    record(journal, state=ActionState.APPLYING, detail="intent")
    resource = OwnedResource("nftables", "handle 3", NOW)
    journal.transition("action-00000001", ActionState.APPLIED,
                       activated_at=NOW, owned_resource=resource,
                       detail="applied")
    journal.transition("action-00000001", ActionState.EXPIRING)
    entry = journal.get("action-00000001")
    assert entry.activated_at == NOW
    assert entry.owned_resource == resource
    assert entry.detail == "applied"
    later = NOW + timedelta(seconds=5)
    journal.transition("action-00000001", ActionState.RELEASED,
                       activated_at=later, detail="gone")
    entry = journal.get("action-00000001")
    assert entry.activated_at == later and entry.detail == "gone"


# -- rotation ------------------------------------------------------------------

def test_rotation_happens_one_past_each_limit_and_not_at_it(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl", max_records=3)
    for i in range(3):
        record(journal, action_id=f"action-0000000{i}")
    assert not (tmp_path / "j.jsonl.1").exists()      # at the limit
    record(journal, action_id="action-00000003")
    assert (tmp_path / "j.jsonl.1").exists()          # one past it

    sized = ActionJournal(tmp_path / "s.jsonl")
    record(sized)
    size = (tmp_path / "s.jsonl").stat().st_size
    exact = ActionJournal(tmp_path / "s.jsonl", max_bytes=size)
    exact._rotate_if_needed()
    assert not (tmp_path / "s.jsonl.1").exists()
    tight = ActionJournal(tmp_path / "s.jsonl", max_bytes=size - 1)
    tight._rotate_if_needed()
    assert (tmp_path / "s.jsonl.1").exists()


def test_rotation_with_only_one_limit_exceeded_still_rotates(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl", max_records=10 ** 6,
                            max_bytes=1)
    record(journal)
    assert (tmp_path / "j.jsonl.1").exists()


def test_rotation_carries_live_actions_and_drops_finished_ones(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl")
    record(journal, action_id="action-00000001")
    record(journal, action_id="action-00000002")
    journal.transition("action-00000002", ActionState.RELEASED)
    assert journal.rotate() == 1
    again = ActionJournal(tmp_path / "j.jsonl")
    assert [e.action_id for e in again.entries()] == ["action-00000001"]
    assert "action-00000002" in (tmp_path / "j.jsonl.1").read_text()


def test_rotating_a_journal_with_no_file_yet(tmp_path):
    journal = ActionJournal(tmp_path / "j.jsonl")
    assert not (tmp_path / "j.jsonl").exists()
    assert journal.rotate() == 0
    assert (tmp_path / "j.jsonl").exists()
    assert not (tmp_path / "j.jsonl.1").exists()


def test_a_failed_rotation_leaves_no_temporary_file_and_says_so(
        tmp_path, monkeypatch):
    journal = ActionJournal(tmp_path / "j.jsonl")
    record(journal)
    before = (tmp_path / "j.jsonl").read_text()

    def refuse(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(module.os, "replace", refuse)
    with pytest.raises(JournalError) as caught:
        journal.rotate()
    assert "rotation failed" in str(caught.value)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["j.jsonl"]
    assert (tmp_path / "j.jsonl").read_text() == before
    assert journal.get("action-00000001") is not None   # nothing forgotten
