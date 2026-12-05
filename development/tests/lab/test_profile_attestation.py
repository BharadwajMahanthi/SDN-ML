"""A run must not be the authority on which platform it ran on.

KF-95. `detect_profile()` built its label from `os.uname().machine`, which
reports the architecture of the calling *userland*, not the kernel's.
Emulation rewrites it: measured on the development machine, an amd64
container on an aarch64 `linuxkit` kernel reports `x86_64` and
`/proc/cpuinfo` is rewritten to x86 fields to match, so nothing in-process
contradicts it. The `linuxkit` branch caught that one case by kernel
release; the branch that interpolated `machine` is the one every other
kernel takes, and REF-VM is one of those.

The fix is not a better in-process source -- there isn't one. It is an
attestation written outside the process, and a refusal to classify when the
two disagree. These tests drive the disagreement directly, because it cannot
be produced by watching a correct run work.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "development" / "infra" / "local" / "fullchain_experiment.py"


def _module():
    # The script locates the package from ANNULON_SRC or a short list of
    # deployment paths, and exits at import time if it finds none. Under
    # pytest neither deployment path exists, so point it at the tree.
    os.environ.setdefault("ANNULON_SRC", str(REPO / "development" / "src"))
    spec = importlib.util.spec_from_file_location(
        "fullchain_experiment_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = _module()


class _Uname:
    """Just the two fields the function reads."""

    def __init__(self, release: str, machine: str) -> None:
        self.release = release
        self.machine = machine
        self.sysname = "Linux"
        self.nodename = "test"
        self.version = "#1"


@pytest.fixture
def uname(monkeypatch):
    def set_to(release: str, machine: str):
        monkeypatch.setattr(MODULE.os, "uname",
                            lambda: _Uname(release, machine))
        # The EC2 fallback also probes the filesystem; keep that out of it.
        monkeypatch.setattr(MODULE.os.path, "exists", lambda p: False)
    return set_to


def _attest(tmp_path: Path, payload) -> Path:
    path = tmp_path / "profile.json"
    path.write_text(payload if isinstance(payload, str)
                    else json.dumps(payload))
    return path


class TestTheAttestationIsBelievedWhenItAgrees:
    """The ordinary case. A fix that only refuses is not a fix."""

    def test_an_agreeing_attestation_names_the_profile(self, tmp_path, uname):
        uname("6.8.0-51-generic", "aarch64")
        path = _attest(tmp_path, {
            "profile": "REF-VM/ubuntu-lima-aarch64",
            "kernel_release": "6.8.0-51-generic",
            "kernel_machine": "aarch64"})
        assert MODULE.detect_profile(path) == "REF-VM/ubuntu-lima-aarch64"

    def test_a_profileless_attestation_falls_back_not_to_empty(
            self, tmp_path, uname):
        """An attestation with no `profile` must not yield "" as the label."""
        uname("6.12.76-linuxkit", "aarch64")
        path = _attest(tmp_path, {"kernel_release": "6.12.76-linuxkit",
                                  "kernel_machine": "aarch64"})
        assert MODULE.detect_profile(path) == "REF-DEV/docker-desktop-linux-vm"


class TestTheEmulationCaseIsRefused:
    """KF-95 itself: userland says one architecture, the kernel another."""

    def test_an_emulated_userland_does_not_get_a_profile(self, tmp_path, uname):
        # What an amd64 container on this Mac's aarch64 kernel reports.
        uname("6.8.0-51-generic", "x86_64")
        path = _attest(tmp_path, {
            "profile": "REF-VM/ubuntu-lima-aarch64",
            "kernel_release": "6.8.0-51-generic",
            "kernel_machine": "aarch64"})
        result = MODULE.detect_profile(path)
        assert result.startswith("unclassified/attestation-disagreement")
        assert "aarch64" in result and "x86_64" in result

    def test_the_refusal_does_not_silently_prefer_the_attestation(
            self, tmp_path, uname):
        uname("6.8.0-51-generic", "x86_64")
        path = _attest(tmp_path, {
            "profile": "REF-VM/ubuntu-lima-aarch64",
            "kernel_release": "6.8.0-51-generic",
            "kernel_machine": "aarch64"})
        assert "REF-VM" not in MODULE.detect_profile(path)

    def test_a_disagreeing_kernel_release_is_also_refused(self, tmp_path, uname):
        """A recycled attestation file from another boot or another image."""
        uname("6.8.0-51-generic", "aarch64")
        path = _attest(tmp_path, {
            "profile": "REF-VM/ubuntu-lima-aarch64",
            "kernel_release": "7.0.0-1012-aws",
            "kernel_machine": "aarch64"})
        result = MODULE.detect_profile(path)
        assert result.startswith("unclassified/attestation-disagreement")
        assert "REF-VM" not in result

    @pytest.mark.parametrize("claimed,seen", [
        ("aarch64", "x86_64"), ("x86_64", "aarch64"),
        ("aarch64", "armv7l"), ("x86_64", "i686"),
    ])
    def test_the_refusal_is_not_direction_specific(self, tmp_path, uname,
                                                   claimed, seen):
        uname("6.8.0-51-generic", seen)
        path = _attest(tmp_path, {"profile": "REF-VM/x",
                                  "kernel_release": "6.8.0-51-generic",
                                  "kernel_machine": claimed})
        assert MODULE.detect_profile(path).startswith(
            "unclassified/attestation-disagreement")


class TestAnUnusableAttestationIsAbsentNotFatal:
    """A missing optional file must not break every experiment."""

    @pytest.mark.parametrize("payload", [
        "not json at all", "", "[]", "null", '"a string"', "42",
    ])
    def test_a_malformed_attestation_falls_back(self, tmp_path, uname, payload):
        uname("6.12.76-linuxkit", "aarch64")
        path = _attest(tmp_path, payload)
        assert MODULE.detect_profile(path) == "REF-DEV/docker-desktop-linux-vm"

    def test_an_absent_attestation_falls_back(self, tmp_path, uname):
        uname("6.12.76-linuxkit", "aarch64")
        assert (MODULE.detect_profile(tmp_path / "nope.json")
                == "REF-DEV/docker-desktop-linux-vm")

    def test_an_unreadable_attestation_falls_back(self, tmp_path, uname):
        """A directory where a file was expected raises OSError, not ValueError."""
        uname("6.12.76-linuxkit", "aarch64")
        directory = tmp_path / "profile.json"
        directory.mkdir()
        assert (MODULE.detect_profile(directory)
                == "REF-DEV/docker-desktop-linux-vm")


class TestTheFallbackStillClassifiesWhatItCan:
    """Negative control for the fallback path itself."""

    def test_linuxkit_is_still_ref_dev(self, tmp_path, uname):
        uname("6.12.76-linuxkit", "aarch64")
        assert MODULE.detect_profile(tmp_path / "none") == \
            "REF-DEV/docker-desktop-linux-vm"

    def test_an_aws_kernel_is_still_ref_host(self, tmp_path, uname):
        uname("7.0.0-1012-aws", "x86_64")
        assert MODULE.detect_profile(tmp_path / "none") == \
            "REF-HOST/ubuntu-ec2-x86_64"

    def test_an_unknown_kernel_claims_no_profile(self, tmp_path, uname):
        uname("6.8.0-51-generic", "aarch64")
        result = MODULE.detect_profile(tmp_path / "none")
        assert result.startswith("unclassified/")
        for profile in ("REF-DEV", "REF-HOST", "REF-VM"):
            assert profile not in result
