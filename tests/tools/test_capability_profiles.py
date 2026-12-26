"""KF-78 and KF-79: a profile claim that no artifact substantiates.

`capabilities.json` assigns reference profiles by hand, and nothing
compared those assignments against what the cited artifacts recorded
having run on. Eight of ten SUPPORTED capabilities failed the check below
the first time it ran, four of them claiming REF-HOST on REF-DEV evidence
-- the promotion ADR-055 exists to forbid.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.verify_all import (
    FAIL, OK, artifact_platform_text, artifact_profiles,
    check_capabilities, check_capability_profiles, evidence_artifacts,
)

ROOT = Path(__file__).resolve().parents[2]
PROFILES = {"REF-DEV": "Docker Desktop Linux VM, linuxkit, aarch64",
            "REF-HOST": "Ubuntu LTS x86_64 on EC2"}

REF_DEV = {"environment": {"kernel": "6.12.76-linuxkit", "machine": "aarch64"}}
REF_HOST = {"environment": {"profile": "REF-HOST/ubuntu-ec2-x86_64",
                            "kernel": "7.0.0-1012-aws", "machine": "x86_64"}}


# --- the reader over the shapes that actually exist -------------------------

@pytest.mark.parametrize("document,expected", [
    (REF_DEV, {"REF-DEV"}),
    (REF_HOST, {"REF-HOST"}),
    # `environment` as a list of strings (v2-rel-03).
    ({"environment": ["Linux 7.0.0-1012-aws x86_64", "Ubuntu 24.04.4 LTS"]},
     {"REF-HOST"}),
    # recorded at the top level with no `environment` (v2-host-04a).
    ({"kernel": "6.12.76-linuxkit", "machine": "aarch64"}, {"REF-DEV"}),
    # a free-text `profiles` map (v2-pkg-01).
    ({"profiles": {"functional_check": "REF-DEV Docker Desktop Linux VM"}},
     {"REF-DEV"}),
    # a nested phase carrying its own environment (v2-rel-03's soak).
    ({"soak": {"environment": {"kernel": "7.0.0-1012-aws",
                               "machine": "x86_64"}}}, {"REF-HOST"}),
    # named at the top level by a device verifier (v2-tel-01).
    ({"profile": "REF-MAC", "kernel": "27.2.0", "machine": "arm64"},
     {"REF-MAC"}),
])
def test_the_reader_handles_every_shape_in_use(document, expected):
    assert artifact_profiles(document) == expected


@pytest.mark.parametrize("document", [
    {}, {"environment": None}, {"environment": {}}, {"attacks": {"a": 1}},
    {"environment": {"note": "ran somewhere"}},
])
def test_an_artifact_recording_no_platform_supports_no_profile(document):
    """The critical direction. An artifact that does not say where it ran
    must not be readable as having run anywhere -- `v2-rel-02` is exactly
    this, and three capabilities leaned on it for a profile claim."""
    assert artifact_profiles(document) == set()


@pytest.mark.parametrize("document", [
    # A Darwin kernel version and machine alone name no profile.
    {"kernel": "27.2.0", "machine": "arm64"},
    # The name has to be the artifact's own statement, not something
    # found inside another field or structure.
    {"profile": {"claimed": "REF-MAC"}}, {"profile": ["REF-MAC"]},
    {"notes": ["compared against REF-MAC"]},
    {"measurements": {"profile": "REF-MAC"}},
])
def test_ref_mac_is_only_read_from_the_artifacts_own_profile(document):
    assert "REF-MAC" not in artifact_profiles(document)


def test_a_mac_artifact_cannot_carry_a_linux_claim(tmp_path):
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-MAC", "REF-VM"],
         "evidence": "docs/evidence/mac.json"}],
        {"mac.json": {"profile": "REF-MAC", "kernel": "27.2.0"}})
    check = check_capability_profiles(root)
    assert check.status == FAIL


def test_the_reader_never_raises_on_odd_shapes():
    for document in ({"environment": 42}, {"profiles": "a string"},
                     {"environment": [1, 2, None]}, {"soak": "not a dict"}):
        assert isinstance(artifact_platform_text(document), str)


# --- evidence token parsing (KF-79) ----------------------------------------

@pytest.mark.parametrize("reference,expected", [
    ("docs/evidence/a.json", ["a.json"]),
    # A bare second item in a comma list -- never validated before.
    ("docs/evidence/a.json, b.json", ["a.json", "b.json"]),
    ("docs/a.json", ["a.json"]),
    ("docs/evidence/a.json; docs/evidence/b.json.", ["a.json", "b.json"]),
    # Prose naming no file at all.
    ("netlink proc connector experiments; 500/500 short-lived execs", []),
    ("", []),
])
def test_evidence_artifacts_finds_every_named_file(reference, expected):
    assert evidence_artifacts(reference) == expected


# --- the checks ------------------------------------------------------------

def _repo(tmp_path: Path, capabilities: list[dict],
          artifacts: dict[str, dict] | None = None) -> Path:
    (tmp_path / "docs" / "evidence").mkdir(parents=True)
    for name, body in (artifacts or {}).items():
        (tmp_path / "docs" / "evidence" / name).write_text(json.dumps(body))
    (tmp_path / "docs" / "capabilities.json").write_text(json.dumps(
        {"profiles": PROFILES, "capabilities": capabilities}))
    return tmp_path


def test_claiming_ref_host_on_ref_dev_evidence_fails(tmp_path):
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-DEV", "REF-HOST"],
         "evidence": "docs/evidence/dev.json"}], {"dev.json": REF_DEV})
    check = check_capability_profiles(root)
    assert check.status == FAIL
    assert "REF-HOST" in check.detail


def test_claiming_ref_dev_on_ref_host_evidence_also_fails(tmp_path):
    """The inverse direction, which EGRESS_POLICY_DETECTION was in. A check
    that only looked for REF-HOST inflation would have missed it."""
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-DEV", "REF-HOST"],
         "evidence": "docs/evidence/host.json"}], {"host.json": REF_HOST})
    check = check_capability_profiles(root)
    assert check.status == FAIL
    assert "REF-DEV" in check.detail


def test_a_matched_claim_passes(tmp_path):
    """Negative control."""
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-DEV", "REF-HOST"],
         "evidence": "docs/evidence/dev.json, host.json"},
    ], {"dev.json": REF_DEV, "host.json": REF_HOST})
    assert check_capability_profiles(root).status == OK


def test_prose_evidence_cannot_support_a_claim(tmp_path):
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-HOST"],
         "evidence": "we ran it and it worked"}])
    assert check_capability_profiles(root).status == FAIL
    assert check_capabilities(root).status == FAIL


def test_a_bare_filename_that_does_not_exist_is_caught(tmp_path):
    """Only tokens beginning with `docs/` were validated, so this passed."""
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-DEV"],
         "evidence": "docs/evidence/dev.json, renamed-away.json"}],
        {"dev.json": REF_DEV})
    assert check_capabilities(root).status == FAIL


def test_an_artifact_with_no_platform_supports_no_claim(tmp_path):
    root = _repo(tmp_path, [
        {"id": "C", "status": "SUPPORTED", "profiles": ["REF-DEV"],
         "evidence": "docs/evidence/nowhere.json"}],
        {"nowhere.json": {"attacks": {"swapped": {"verified": False}}}})
    check = check_capability_profiles(root)
    assert check.status == FAIL
    assert "no platform" in check.detail


# --- the REPORTED status (ADR-060) -----------------------------------------

def test_reported_requires_evidence_and_a_stated_limitation(tmp_path):
    root = _repo(tmp_path, [
        {"id": "C", "status": "REPORTED", "evidence": "", "limitations": []}])
    assert check_capabilities(root).status == FAIL


def test_reported_may_not_claim_a_profile(tmp_path):
    """The whole premise of REPORTED is that the evidence is not here, so a
    profile claim -- a statement about evidence -- cannot stand on it."""
    root = _repo(tmp_path, [
        {"id": "C", "status": "REPORTED", "profiles": ["REF-HOST"],
         "evidence": "500/500 execs", "limitations": ["no artifact retained"]}])
    check = check_capabilities(root)
    assert check.status == FAIL
    assert "claims a profile" in check.detail


def test_a_well_formed_reported_capability_passes(tmp_path):
    """Negative control, and it must not be counted as SUPPORTED."""
    root = _repo(tmp_path, [
        {"id": "C", "status": "REPORTED",
         "claimed_profiles_unevidenced": ["REF-HOST"],
         "evidence": "500/500 execs", "limitations": ["no artifact retained"]}])
    check = check_capabilities(root)
    assert check.status == OK
    assert "reported=1" in check.detail
    assert "supported=1" not in check.detail


# --- the live document -----------------------------------------------------

def test_the_real_capabilities_file_binds_every_claim_to_an_artifact():
    assert check_capability_profiles(ROOT).status == OK


def test_the_real_capabilities_file_passes_the_evidence_check():
    assert check_capabilities(ROOT).status == OK


def test_no_supported_capability_cites_an_artifact_lacking_a_platform():
    """Stronger than the check: every artifact a SUPPORTED capability
    cites must itself record where it ran, so a future citation of an
    unlabelled artifact cannot quietly satisfy a claim via a sibling."""
    document = json.loads((ROOT / "docs" / "capabilities.json").read_text())
    offenders = []
    for entry in document["capabilities"]:
        if entry.get("status") != "SUPPORTED":
            continue
        for name in evidence_artifacts(str(entry.get("evidence", ""))):
            body = json.loads(
                (ROOT / "docs" / "evidence" / name).read_text())
            if not artifact_profiles(body):
                offenders.append(f"{entry['id']} -> {name}")
    assert offenders == ["SIGNED_INSTALL_UPDATE_ROLLBACK -> "
                         "v2-rel-02-signed-install.json"], (
        "the one known exception is v2-rel-02, which records no platform; "
        "its limitation says so and the capability claims only REF-HOST")
