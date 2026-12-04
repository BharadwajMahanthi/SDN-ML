"""KF-74: a valid-JSON non-object in a list-of-objects field bricked the journal.

The shape that mattered: the entry serialised fine, passed the scan, and
then raised AttributeError inside `rebuild_index` -- which runs *after* the
journal append has already committed. So one bad entry was durably written
and every later checkpoint failed, while `validate()` reported no issues.
Since AGENTS.md requires every session to checkpoint, that is a permanent
denial of the governance facility itself.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tools.memory_store import ForbiddenContent, MemoryStore

ROOT = Path(__file__).resolve().parents[2]
FIELDS = ("tests", "decisions", "blockers")
NON_OBJECTS = ["a bare string", 42, 3.5, True, None, ["nested", "list"]]


@pytest.fixture()
def store(tmp_path: Path) -> MemoryStore:
    (tmp_path / "memory").mkdir()
    shutil.copy(ROOT / "memory" / "policy.json",
                tmp_path / "memory" / "policy.json")
    s = MemoryStore(tmp_path)
    s.checkpoint(session_id="s", task_id="T-0", agent="test", next_action="n")
    return s


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", NON_OBJECTS, ids=lambda v: type(v).__name__)
def test_a_non_object_entry_is_refused_before_anything_is_written(
        store, field, value):
    before = store.load_state().last_sequence
    with pytest.raises(ForbiddenContent):
        store.checkpoint(session_id="s", task_id="T-1", agent="test",
                         next_action="n", **{field: [value]})
    assert store.load_state().last_sequence == before, (
        "the refusal must happen before the journal append, not after")


@pytest.mark.parametrize("field", FIELDS)
def test_the_store_still_works_after_a_refusal(store, field):
    """The defect was not the raise -- it was that the raise came too late.
    A refused checkpoint must leave the store exactly as usable as before."""
    with pytest.raises(ForbiddenContent):
        store.checkpoint(session_id="s", task_id="T-1", agent="test",
                         next_action="n", **{field: ["bad"]})
    assert store.validate() == []
    assert store.rebuild_index()["buckets"]
    assert store.checkpoint(session_id="s", task_id="T-2", agent="test",
                            next_action="n").sequence


@pytest.mark.parametrize("field", FIELDS)
def test_well_formed_entries_are_still_accepted(store, field):
    """Negative control. A guard that refused every entry would also pass
    every test above."""
    record = store.checkpoint(
        session_id="s", task_id="T-3", agent="test", next_action="n",
        **{field: [{"id": "x", "what": "a real object"}]})
    assert getattr(record, field) == [{"id": "x", "what": "a real object"}]
    assert store.validate() == []


def _plant_damage(store: MemoryStore, **overrides) -> None:
    """Write the record the pre-fix code would have journalled."""
    bucket = next(iter(store.buckets())).path
    record = json.loads(bucket.read_text().splitlines()[0])
    record.update(record_id="damaged" + "0" * 25, sequence=99, **overrides)
    with bucket.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True,
                            separators=(",", ":")) + "\n")


@pytest.mark.parametrize("field", FIELDS)
def test_an_already_damaged_journal_is_reported_not_silent(store, field):
    """validate() returned [] for a journal that was permanently unusable.
    An integrity check that calls a bricked journal healthy is worse than
    no integrity check."""
    _plant_damage(store, **{field: ["a bare string the old code accepted"]})
    codes = [issue.code for issue in store.validate()]
    assert "MALFORMED_RECORD_FIELD" in codes


@pytest.mark.parametrize("field", FIELDS)
def test_an_already_damaged_journal_stays_usable(store, field):
    """Recovery matters more than the guard: a journal damaged before the
    guard existed must still index, and must still accept new records."""
    _plant_damage(store, **{field: ["a bare string the old code accepted"]})
    assert store.rebuild_index()["buckets"]
    assert store.checkpoint(session_id="s", task_id="T-4", agent="test",
                            next_action="n").sequence


def test_a_malformed_blocker_does_not_count_as_unresolved(store):
    """`unresolved_blockers` is what `rebuild_index` called. It must answer
    rather than raise, and must not invent an unresolved blocker either."""
    _plant_damage(store, blockers=["bare", {"id": "real", "resolved": False}])
    records = [r for b in store.buckets()
               for r in store.scan_bucket(b.path)[0]
               if r.record_id.startswith("damaged")]
    assert len(records) == 1
    assert records[0].unresolved_blockers() == [{"id": "real",
                                                 "resolved": False}]


@pytest.mark.parametrize("flag", ["--blocker", "--decision", "--test"])
def test_the_cli_refuses_a_non_object_with_a_useful_message(flag):
    proc = subprocess.run(
        [sys.executable, "tools/memory.py", "checkpoint", "--session", "probe",
         "--task", "T", "--agent", "test", "--next", "x", flag, '"bare"'],
        cwd=ROOT, capture_output=True, text=True)
    assert proc.returncode != 0
    assert flag in proc.stdout + proc.stderr
    assert "JSON object" in proc.stdout + proc.stderr
