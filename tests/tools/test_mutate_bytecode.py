"""A mutant must be judged by its own code (KF-162)."""

import importlib.util
import sys
from pathlib import Path

TOOL = Path(__file__).resolve().parents[2] / "tools" / "mutate.py"


def test_mutants_of_equal_size_and_time_are_each_really_run(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("mutate_under_test", TOOL)
    mutate = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, mutate)
    spec.loader.exec_module(mutate)
    monkeypatch.setattr(mutate, "REPO", tmp_path)
    monkeypatch.setattr(mutate, "_LOCK", tmp_path / "mutation.lock")
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE", raising=False)
    monkeypatch.delenv("PYTHONPYCACHEPREFIX", raising=False)

    module = tmp_path / "subject.py"
    module.write_text("def f(a, b):\n    return a < 3 or b\n")
    # Every mutant gets one modification time, as when two are tested within a
    # second. "<=" and "and" each add one character, so their sizes agree too.
    (tmp_path / "conftest.py").write_text(
        "import os, sys\n"
        f"os.utime({str(module)!r}, (1_000_000_000, 1_000_000_000))\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n")
    (tmp_path / "test_subject.py").write_text(
        "from subject import f\n\n\ndef test_f():\n    assert f(9, True) is True\n")

    report = mutate.run(module, ["test_subject.py"], quiet=True)
    assert [s["mutation"].split(": ")[1] for s in report["survivors"]] == ["Lt -> LtE"]
    assert report["killed"] == 1
