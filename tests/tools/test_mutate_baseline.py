"""The mutation tool must refuse a selection that does not pass.

A mutant counts as killed when the selection fails, so a selection that
fails before any mutation makes every mutant look killed (KF-126). These
tests attack that: each gives the tool a selection that cannot measure
anything and requires a refusal, with a passing selection as the control.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import mutate  # noqa: E402


def _write(tmp_path: Path, name: str, body: str) -> str:
    path = tmp_path / name
    path.write_text(body)
    return str(path)


def test_a_passing_selection_is_accepted(tmp_path):
    passing = _write(tmp_path, "test_ok.py", "def test_ok():\n    assert True\n")
    mutate.check_baseline([passing])


def test_a_failing_selection_is_refused(tmp_path):
    failing = _write(tmp_path, "test_bad.py",
                     "def test_bad():\n    assert False\n")
    with pytest.raises(mutate.BaselineFailed) as caught:
        mutate.check_baseline([failing])
    assert "BASELINE FAILED" in str(caught.value)


def test_a_selection_that_collects_nothing_is_refused(tmp_path):
    empty = _write(tmp_path, "test_empty.py", "X = 1\n")
    with pytest.raises(mutate.BaselineFailed):
        mutate.check_baseline([empty])


def test_several_paths_passed_as_one_argument_are_refused(tmp_path):
    """The exact mistake: a shell that does not split an unquoted
    variable hands the tool one argument containing spaces."""
    a = _write(tmp_path, "test_a.py", "def test_a():\n    assert True\n")
    b = _write(tmp_path, "test_b.py", "def test_b():\n    assert True\n")
    mutate.check_baseline([a, b])                     # the control
    with pytest.raises(mutate.BaselineFailed):
        mutate.check_baseline([f"{a} {b}"])


def test_one_failing_file_among_passing_ones_is_refused(tmp_path):
    good = _write(tmp_path, "test_good.py", "def test_g():\n    assert True\n")
    bad = _write(tmp_path, "test_bad.py", "def test_b():\n    assert 0\n")
    with pytest.raises(mutate.BaselineFailed):
        mutate.check_baseline([good, bad])


def test_run_refuses_before_touching_the_module(tmp_path):
    """The module must be byte-identical and no lock left behind."""
    module = tmp_path / "target.py"
    module.write_text("def f(x):\n    if x > 1:\n        return 1\n    return 0\n")
    before = module.read_bytes()
    failing = _write(tmp_path, "test_bad.py", "def test_b():\n    assert 0\n")
    with pytest.raises(mutate.BaselineFailed):
        mutate.run(module, [failing], quiet=True)
    assert module.read_bytes() == before
    assert not mutate._LOCK.exists()


def test_a_mutant_that_hangs_the_tests_is_recorded_and_the_run_goes_on(
        monkeypatch):
    """KF-130. A mutant that turned a loop's exit condition false made
    the test run never end; the tool raised ``TimeoutExpired`` and
    abandoned every mutant after it. It must record the hang, apart
    from the kills, restore the module, and carry on."""
    import shutil
    import tempfile
    work = Path(tempfile.mkdtemp(prefix="_mutate_hang_", dir=REPO / "tests"
                                 / "tools"))
    try:
        module = work / "target.py"
        module.write_text(
            "def done(n):\n    return n <= 0\n\n\n"
            "def big(n):\n    if n > 10:\n        return True\n"
            "    return False\n")
        before = module.read_bytes()
        test = work / "test_target.py"
        test.write_text(
            "import sys\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).parent))\n"
            "import target\n\n\n"
            "def test_countdown_ends():\n    n = 3\n"
            "    while not target.done(n):\n        n = max(n - 1, 0)\n"
            "    assert n == 0\n\n\n"
            "def test_big():\n    assert target.big(11) and not target.big(10)\n")
        monkeypatch.setattr(mutate, "MUTANT_TIMEOUT_SECONDS", 4.0)
        report = mutate.run(module, [str(test)], quiet=True)
        assert [h["mutation"] for h in report["hung"]] == [
            "L2 comparison: LtE -> Lt"]
        assert report["killed"] >= 2, "the mutants after the hang were dropped"
        assert report["survivors"] == []
        assert report["mutations_applied"] == report["killed"] + 1
        assert module.read_bytes() == before
        assert not mutate._LOCK.exists()
    finally:
        shutil.rmtree(work, ignore_errors=True)
