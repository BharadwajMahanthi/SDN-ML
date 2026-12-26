"""Whole-system re-verification.

The premise: nothing stays verified. A guard that passed last week may have
been narrowed, a policy file edited, a package added outside a boundary, an
AWS resource left running, a branch left behind. Each is individually small
and none of them announce themselves.

So this re-checks every standing invariant in one pass, rather than trusting
that a thing verified once is still true.

    python tools/verify_all.py            # local invariants only
    python tools/verify_all.py --cloud    # also query AWS state
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.context_policy import default_policy
from tools.merge_gate import SCHEMA_VERSION as GATE_SCHEMA_VERSION
from tools.merge_gate import Gate

OK, WARN, FAIL = "OK", "WARN", "FAIL"
#: A check whose evidence is unavailable *by construction* here, as
#: opposed to one that ran and was unhappy. Printed distinctly so it
#: can never be read as a pass.
NOT_APPLICABLE = "N/A"


@dataclass
class Check:
    name: str
    status: str
    detail: str


def _run(args: list[str], root: Path, timeout: int = 900) -> tuple[int, str]:
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True,
                          timeout=timeout, check=False)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def _run_env(args: list[str], root: Path, timeout: int = 900,
             env: dict[str, str | None] | None = None) -> tuple[int, str]:
    """``_run`` with the ability to unset an inherited variable.

    A value of ``None`` removes the name rather than setting it empty: an
    empty ``AWS_PROFILE`` is not the same as an absent one, and the cloud
    checks need to ask what the credential chain does with no profile named
    at all.
    """
    if not env:
        return _run(args, root, timeout)
    merged = dict(os.environ)
    for name, value in env.items():
        if value is None:
            merged.pop(name, None)
        else:
            merged[name] = value
    proc = subprocess.run(args, cwd=root, capture_output=True, text=True,
                          timeout=timeout, check=False, env=merged)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def check_tests(root: Path) -> Check:
    code, out = _run([sys.executable, "-m", "pytest", "-q", "--tb=no"], root)
    tail = out.strip().splitlines()[-1] if out.strip() else "no output"
    return Check("full_test_suite", OK if code == 0 else FAIL, tail)


def check_boundaries(root: Path) -> Check:
    """The framework boundary is the invariant most likely to erode quietly,
    because every new package is a chance to widen it by accident."""
    code, out = _run([sys.executable, "-m", "pytest", "-q", "--tb=line",
                      "development/tests/domain/test_no_framework_dependencies.py",
                      "development/tests/integration/test_p4_pipeline.py"], root)
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    return Check("framework_boundaries", OK if code == 0 else FAIL, tail)


def check_firewall(root: Path) -> Check:
    code, out = _run([sys.executable, "-m", "pytest", "-q", "--tb=line",
                      "tests/tools"], root)
    tail = out.strip().splitlines()[-1] if out.strip() else ""
    return Check("context_firewall", OK if code == 0 else FAIL, tail)


def check_memory(root: Path) -> Check:
    code, out = _run([sys.executable, "tools/memory.py", "validate"], root, 120)
    return Check("project_memory", OK if code == 0 else FAIL, out.splitlines()[0]
                 if out else "")


#: Long-lived branches that are never merged and must not be deleted.
#: Exempt from the delete-on-merge rule, with the reason stated here so that
#: neither a human nor an agent tidies one away.
#: The archive is a tag, not a branch. The commit it names is reachable from
#: main's own history, so the branch ref added nothing while still looking
#: like a line of development somebody might commit to (ADR-059).
ARCHIVE_TAGS = {
    "archive/java-topoguard-research":
        "the last commit before the legacy Floodlight/TopoGuard tree was "
        "removed from main (ADR-045)",
}


def check_branches(root: Path) -> Check:
    """`main` is the only branch. Work happens on it and is gated per commit.

    The repository ran a branch-per-task model until ADR-059. It worked, and
    it left a trail of refs that had to be reasoned about every time somebody
    looked at the repository. A single branch removes the question, at the
    cost of moving the gate from "before a merge" to "before a commit is
    accepted" -- which `main_tip_gated` enforces.
    """
    _, out = _run(["git", "branch", "--format=%(refname:short)"], root, 60)
    branches = [b for b in out.splitlines() if b and b != "main"]
    if branches:
        return Check("branch_hygiene", FAIL,
                     f"{len(branches)} branch(es) besides main: {branches[:3]}. "
                     "Work happens on main (ADR-059).")
    _, tags = _run(["git", "tag"], root, 60)
    present = set(tags.split())
    missing = [tag for tag in ARCHIVE_TAGS if tag not in present]
    if missing:
        return Check("branch_hygiene", FAIL,
                     f"archive tag(s) missing: {missing}")
    return Check("branch_hygiene", OK,
                 f"main only, {len(ARCHIVE_TAGS)} archive tag(s) intact")


def check_worktree(root: Path) -> Check:
    _, out = _run(["git", "status", "--porcelain=v1"], root, 60)
    count = len([l for l in out.splitlines() if l])
    return Check("working_tree", OK if count == 0 else WARN,
                 f"{count} uncommitted path(s)")


#: Files that intentionally contain secret-shaped strings, with the reason.
#: Anything outside this set is a FAIL, not a warning -- a scan that always
#: warns is a scan everyone learns to ignore.
EXPECTED_SECRET_SHAPES = {
    "tests/tools/fixtures.py": "fabricated credentials the redactor is tested against",
    "tests/tools/test_redact.py": "the canonical AWS example, asserted to be redacted",
    "development/tests/core/test_events.py": "fuzz alphabet strings",
    "docs/KNOWN_FAILURES.md": "KF-24 documents the AWS example verbatim",
    "docs/AUDIT_BACKLOG.md":
        "closed rows quote the credential shapes they were reproduced with",
    "tests/memory/test_quota_and_concurrency.py":
        "fabricated AWS key id, asserting the memory store refuses it",
    "tools/redact.py": "the redactor's own docstring cites the AWS example",
    "tests/tools/conftest.py":
        "FAKE_PASSWORD written into fixture .env and config.sh trees",
    "tests/tools/test_repo_query.py":
        "FAKE_PASSWORD planted in a fixture note, asserted to be redacted",
    "tests/tools/test_safe_diff_and_test.py":
        "FAKE_PASSWORD planted in a fixture .env, asserted to be redacted",
    "tools/safe_exec.py":
        "the `mysql -pSECRET` example in the command-line redaction comment",
    "tests/tools/test_safe_exec.py":
        "FAKE_PASSWORD echoed by a subprocess, asserted to be redacted",
    "tests/tools/test_screening_and_redaction_gaps.py":
        "fabricated credentials in both directions for KF-69..KF-73",
}

#: Files permitted to contain a private-key *header* because the body is
#: fabricated. Each entry is an allowance somebody has to justify, and a
#: stale one is reported so the list cannot quietly grow.
EXPECTED_KEY_MATERIAL = {
    "tests/tools/fixtures.py":
        "a synthetic PEM body ('NOTAREALKEY') the redactor is tested against",
}


def check_secrets(root: Path) -> Check:
    """Re-scan tracked text for credential shapes. The firewall protects what
    leaves the machine; this asks whether something got committed."""
    from tools.redact import redact

    _, listing = _run(["git", "ls-files"], root, 120)
    findings: list[str] = []
    for name in listing.splitlines():
        path = root / name
        if path.suffix.lower() not in {".py", ".sh", ".yaml", ".yml", ".json",
                                       ".md", ".toml", ".cfg", ".properties"}:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        if len(text) > 400_000:
            continue
        result = redact(text)
        # `assigned_secret` is INCLUDED. Excluding it (KF-72) made this
        # check blind to `API_SECRET = "..."` -- a credential assigned to a
        # secret-named variable, which is the commonest shape a committed
        # credential actually takes, and the only shape this rule detects.
        # It was excluded because the rule over-fired on ordinary prose; the
        # fix was to stop it over-firing (KF-71), not to discard every
        # finding it produces.
        if result.findings:
            findings.append(
                f"{name}: {sorted({f.kind for f in result.findings})}")
    unexpected = [f for f in findings
                  if f.split(":")[0] not in EXPECTED_SECRET_SHAPES]
    if unexpected:
        return Check("committed_secrets", FAIL,
                     f"{len(unexpected)} unexpected file(s): {unexpected[:2]}")
    stale = [p for p in EXPECTED_SECRET_SHAPES
             if not any(f.startswith(p + ":") for f in findings)
             and (root / p).exists()]
    if stale:
        # An entry that no longer matches is an allowance nobody removed.
        return Check("committed_secrets", WARN,
                     f"{len(stale)} allowance(s) no longer needed: {stale[:3]}")
    return Check("committed_secrets", OK,
                 f"{len(findings)} known fixture(s), nothing unexpected")


#: The profile the project's own automation uses. Deliberately an assumed
#: role, so its credentials expire.
CLOUD_PROFILE = "sdnguard"


def _aws_regions(root: Path, runner) -> tuple[list[str], str]:
    """Every region this account can hold a billable resource in.

    Asked rather than hardcoded: a region list baked into a tool goes stale
    silently, and the failure mode is the one this whole check exists to
    prevent -- a running instance nobody is looking at.
    """
    # Not --all-regions. That lists regions the account has not opted into,
    # which cannot hold a billable resource and cannot be reached either:
    # a query against a disabled region blocks until the timeout rather
    # than returning an error. Enabled regions are the whole cost surface.
    code, out = runner(["aws", "--profile", CLOUD_PROFILE, "--region",
                        "ap-south-1", "ec2", "describe-regions",
                        "--query", "Regions[].RegionName",
                        "--output", "text"], root, 120)
    if code != 0:
        return [], out.splitlines()[-1] if out else f"exit {code}"
    names = sorted(out.split())
    if not names:
        return [], "the region list came back empty"
    return names, ""


def _count_everywhere(root: Path, runner, regions: list[str], args: list[str],
                      ) -> tuple[int, list[str], list[str], list[str]]:
    """Run one counting query in every region.

    Returns the total, the regions that held something, the regions that
    could not be reached, and the regions that refused. The last two are why
    this does not return a bare number: a region that errored contributes 0
    to a sum, which is indistinguishable from a region that is genuinely
    empty.
    """
    total = 0
    holding: list[str] = []
    unreachable: list[str] = []
    denied: list[str] = []
    for region in regions:
        try:
            code, out = runner(["aws", "--profile", CLOUD_PROFILE,
                                "--region", region, *args], root, 60)
        except subprocess.TimeoutExpired:
            # Letting this propagate would abort every remaining check in
            # the run, turning one slow region into no verification at all.
            unreachable.append(f"{region} (timed out)")
            continue
        text = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if code != 0:
            # Kept apart from a transport failure because the remedy is
            # different and is not ours: an authorization gap is an IAM
            # change only an account owner can make, and it does not clear
            # up on a retry.
            if "UnauthorizedOperation" in out or "AccessDenied" in out:
                denied.append(region)
            else:
                unreachable.append(region)
            continue
        try:
            count = int(text)
        except ValueError:
            # Exit 0 with something that is not a number means the query
            # changed shape or the output was truncated. Not an answer.
            unreachable.append(region)
            continue
        total += count
        if count:
            holding.append(f"{region}={count}")
    return total, holding, unreachable, denied


def _resource_check(name: str, noun: str, root: Path, runner,
                    regions: list[str], args: list[str]) -> Check:
    total, holding, unreachable, denied = _count_everywhere(
        root, runner, regions, args)
    # Fail rather than warn, in both cases. The purpose of this check is to
    # be the thing that notices spend, and a check that cannot see part of
    # the account has not noticed anything about that part.
    if denied:
        return Check(name, FAIL,
                     f"EXTERNAL_ACTION_REQUIRED: profile {CLOUD_PROFILE!r} is "
                     f"not authorized to list {noun}s in {len(denied)} of "
                     f"{len(regions)} region(s), so no account-wide {noun} "
                     f"count is attestable. Its IAM role needs read-only "
                     f"describe permission in every enabled region; until "
                     f"then this tool cannot see spend outside "
                     f"{', '.join(sorted(set(regions) - set(denied)))}. "
                     f"Denied: {denied[:4]}"
                     + (f" (+{len(denied) - 4} more)" if len(denied) > 4 else ""))
    if unreachable:
        return Check(name, FAIL,
                     f"{len(unreachable)} of {len(regions)} region(s) could "
                     f"not be queried, so no {noun} count is attestable: "
                     f"{unreachable[:4]}")
    if total:
        return Check(name, WARN,
                     f"{total} {noun}(s) across {len(regions)} region(s): "
                     f"{holding}")
    return Check(name, OK,
                 f"no {noun}s in any of {len(regions)} region(s)")


def _identity(root: Path, runner, profile: str | None) -> tuple[int, str]:
    args = ["aws"]
    if profile:
        args += ["--profile", profile]
    args += ["--region", "ap-south-1", "sts", "get-caller-identity",
             "--query", "Arn", "--output", "text"]
    # AWS_PROFILE in the environment would silently answer a different
    # question than the one being asked, which is the whole defect this
    # argument exists to avoid.
    code, out = runner(args, root, 120, {"AWS_PROFILE": None} if not profile
                       else None)
    return code, out.strip().splitlines()[-1].strip() if out.strip() else ""


def check_cloud(root: Path, *, runner=None) -> list[Check]:
    """AWS state that costs money or grants standing access.

    Three things went wrong here before this was tested (KF-66, KF-67,
    KF-68), and they share a shape: the check reported OK for a question it
    had not actually asked. One region was queried out of roughly seventeen;
    a failed query produced no count and was read as a count of zero; and
    only the project's own profile was inspected, so long-lived root keys
    sitting in the machine's default credentials were invisible to the one
    tool whose job is surfacing blockers.
    """
    run = runner if runner is not None else _run_env
    checks: list[Check] = []

    regions, why = _aws_regions(root, run)
    if not regions:
        # Without a region list, nothing below can be scoped honestly.
        return [Check("aws_regions", FAIL,
                      f"could not enumerate regions, so no account-wide "
                      f"statement is possible: {why}"),
                Check("aws_instances", NOT_APPLICABLE,
                      "not attempted: the region list is unavailable"),
                Check("aws_volumes", NOT_APPLICABLE,
                      "not attempted: the region list is unavailable")]
    checks.append(Check("aws_regions", OK, f"{len(regions)} region(s) in scope"))

    checks.append(_resource_check(
        "aws_instances", "instance", root, run, regions,
        ["ec2", "describe-instances", "--filters",
         "Name=instance-state-name,Values=pending,running,stopping,stopped",
         "--query", "length(Reservations[].Instances[])", "--output", "text"]))
    checks.append(_resource_check(
        "aws_volumes", "volume", root, run, regions,
        ["ec2", "describe-volumes", "--query", "length(Volumes)",
         "--output", "text"]))

    code, arn = _identity(root, run, CLOUD_PROFILE)
    if code != 0:
        checks.append(Check("aws_credential_type", FAIL,
                            f"could not determine the identity of profile "
                            f"{CLOUD_PROFILE!r}: {arn or f'exit {code}'}"))
    else:
        temp = "assumed-role" in arn
        checks.append(Check("aws_credential_type", OK if temp else FAIL,
                            f"profile {CLOUD_PROFILE!r} is "
                            f"{'a temporary session' if temp else 'NOT a temporary session'}"))

    # A separate question from the one above, and the one that was missing.
    # `--profile sdnguard` is what this repository's tooling uses; the
    # default credential chain is what everything else on the machine uses,
    # including a stray script or a compromised process.
    code, default_arn = _identity(root, run, None)
    if code != 0:
        checks.append(Check("aws_default_credentials", OK,
                            "the default credential chain resolves to no "
                            "identity, which is the desired state"))
    elif default_arn.endswith(":root"):
        checks.append(Check("aws_default_credentials", FAIL,
                            "the default credential chain resolves to ACCOUNT "
                            "ROOT long-lived keys (KF-19); these grant "
                            "unrestricted, non-expiring access to any process "
                            "on this machine and must be rotated and deleted"))
    elif "assumed-role" in default_arn:
        checks.append(Check("aws_default_credentials", OK,
                            "the default credential chain resolves to a "
                            "temporary session"))
    else:
        checks.append(Check("aws_default_credentials", WARN,
                            "the default credential chain resolves to "
                            "long-lived non-root credentials"))
    return checks


#: Headers that mean the file *is* key material, whatever it is called. The
#: extension allowlist in ``check_secrets`` skips binary and unknown types,
#: which is how three RSA lab CA keys stayed in this repository undetected
#: until they were about to be published (KF-35). This check has no
#: extension filter on purpose.
_KEY_MATERIAL_MARKERS = (
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
)


def check_key_material(root: Path) -> Check:
    """No tracked file may contain a private key, whatever its name.

    Separate from ``check_secrets`` because that check answers "does this
    source file mention a secret" and filters to text extensions to stay
    fast. This one answers "is this file a key", which is a different
    question and cannot afford a filter: the files that matter most are
    exactly the ones an extension allowlist drops.
    """
    _, listing = _run(["git", "ls-files"], root, 120)
    offenders: list[str] = []
    for name in listing.splitlines():
        path = root / name
        try:
            if path.stat().st_size > 4_000_000:
                continue
            with open(path, "rb") as handle:
                head = handle.read(8192)
        except OSError:
            continue
        try:
            text = head.decode("utf-8", errors="replace")
        except ValueError:
            continue
        if any(marker in text for marker in _KEY_MATERIAL_MARKERS):
            offenders.append(name)
    unexpected = [name for name in offenders if name not in EXPECTED_KEY_MATERIAL]
    if unexpected:
        # The location is reported; the key body never is.
        return Check("key_material", FAIL,
                     f"{len(unexpected)} tracked file(s) contain private key "
                     f"material: {unexpected[:3]}")
    stale = [name for name in EXPECTED_KEY_MATERIAL
             if name not in offenders and (root / name).exists()]
    if stale:
        return Check("key_material", WARN,
                     f"{len(stale)} allowance(s) no longer needed: {stale[:3]}")
    return Check("key_material", OK,
                 f"no unexpected key material; {len(offenders)} known fixture(s)")


def check_invariants(root: Path) -> Check:
    """Every declared security invariant must still map to tests that exist.

    `docs/invariants.json` is the list of properties this system claims to
    hold. An invariant whose tests were renamed or deleted is worse than one
    that was never written down: the document asserts coverage that is no
    longer there, and nobody rereads it.

    This checks the mapping, not the outcome -- whether those tests *pass* is
    the full suite's job. What it catches is silent decoupling.
    """
    path = root / "docs" / "invariants.json"
    if not path.is_file():
        return Check("security_invariants", FAIL, "docs/invariants.json is missing")
    try:
        document = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return Check("security_invariants", FAIL, f"unreadable: {exc}")

    invariants = document.get("invariants")
    if not isinstance(invariants, list) or not invariants:
        return Check("security_invariants", FAIL, "no invariants declared")

    problems: list[str] = []
    for entry in invariants:
        identifier = entry.get("id", "<no id>")
        if not entry.get("statement"):
            problems.append(f"{identifier}: no statement")
        tests = entry.get("tests") or []
        if not tests:
            problems.append(f"{identifier}: no tests mapped")
        for relative in tests:
            if not (root / relative).exists():
                problems.append(f"{identifier}: missing {relative}")
    if problems:
        return Check("security_invariants", FAIL,
                     f"{len(problems)} problem(s): {problems[:3]}")
    return Check("security_invariants", OK,
                 f"{len(invariants)} invariant(s), all mapped to existing tests")


#: Strings that identify a reference profile in whatever an artifact
#: actually recorded. The artifacts use five different shapes for this --
#: `environment` as a dict, as a list of strings, absent with top-level
#: `kernel`/`machine`, a free-text `profiles` map, or nothing at all --
#: which is precisely why nothing compared a profile claim against the
#: evidence before now (KF-78).
#:
#: Each marker must be specific to ONE platform. `"ubuntu"` was a REF-HOST
#: marker, and a distribution name is not a platform: measured, an artifact
#: whose only platform text was the note `built on ubuntu` attributed to
#: REF-HOST, and an Ubuntu container on linuxkit attributed to REF-DEV and
#: REF-HOST at once -- so the check written to stop a REF-DEV result
#: claiming REF-HOST could be satisfied by a REF-DEV result (KF-94). A
#: marker now names a kernel flavour or an explicit profile label, both of
#: which belong to one platform, and never a distribution.
_PROFILE_MARKERS = {
    "REF-DEV": ("ref-dev", "linuxkit"),
    "REF-HOST": ("ref-host", "-aws"),
    "REF-VM": ("ref-vm", "ubuntu-lima"),
    # No kernel string is distinctive here (Darwin reports a bare version
    # number), so the artifact has to name the profile itself. The device
    # verifiers that write it refuse to start anywhere but Darwin.
    "REF-MAC": ("ref-mac",),
}


def artifact_platform_text(document: dict) -> str:
    """Everything an evidence artifact says about what it ran on.

    Deliberately a reader over the shapes that exist rather than a
    hand-maintained artifact-to-profile table: a table is the condition
    KF-52 was supposed to remove, and it would drift from the artifacts
    silently. An artifact that records nothing yields "" here, and cannot
    support any profile claim -- which is the correct answer, not a gap to
    paper over.
    """
    parts: list[str] = []
    environment = document.get("environment")
    if isinstance(environment, dict):
        parts += [str(v) for v in environment.values()]
    elif isinstance(environment, list):
        parts += [str(v) for v in environment]
    elif isinstance(environment, str):
        parts.append(environment)
    # Recorded at the top level instead (v2-host-04a).
    for key in ("kernel", "machine", "distribution"):
        if key in document:
            parts.append(str(document[key]))
    # Named at the top level by the device verifiers (v2-tel-01). Only a
    # string counts: a profile is a name, not a structure to search.
    if isinstance(document.get("profile"), str):
        parts.append(document["profile"])
    # A free-text map of what each phase ran on (v2-pkg-01).
    profiles = document.get("profiles")
    if isinstance(profiles, dict):
        parts += [str(v) for v in profiles.values()]
    elif isinstance(profiles, list):
        parts += [str(v) for v in profiles]
    # A nested phase carrying its own environment (v2-rel-03's soak).
    for value in document.values():
        if isinstance(value, dict) and isinstance(value.get("environment"), dict):
            parts += [str(v) for v in value["environment"].values()]
    return " ".join(part for part in parts if part)


def artifact_profiles(document: dict) -> set[str]:
    """Which reference profiles this artifact records having run on."""
    text = artifact_platform_text(document).lower()
    return {name for name, markers in _PROFILE_MARKERS.items()
            if any(marker in text for marker in markers)}


def evidence_artifacts(reference: str) -> list[str]:
    """The artifact filenames an evidence string names.

    Accepts `docs/evidence/x.json`, `docs/x.json` and a bare `x.json`,
    because the file uses all three. The old check validated only tokens
    beginning with `docs/`, so a bare filename -- the second item of every
    comma list -- was never checked at all, and prose naming no file was
    not checked either (KF-79).
    """
    out: list[str] = []
    for token in reference.replace(",", " ").split():
        token = token.strip().rstrip(".;")
        if token.endswith(".json"):
            out.append(Path(token).name)
    return out


def check_capability_profiles(root: Path) -> Check:
    """Every claimed profile must be recorded by a cited artifact.

    `capabilities.json` assigns profiles by hand. Nothing compared those
    assignments against what the cited artifacts say they ran on, so a
    capability measured only on REF-DEV could claim REF-HOST -- the
    promotion ADR-055 forbids -- and a reader had no way to tell. Eight of
    ten SUPPORTED capabilities failed this check when it was first run.
    """
    path = root / "docs" / "capabilities.json"
    if not path.is_file():
        return Check("capability_profiles", FAIL, "docs/capabilities.json missing")
    try:
        document = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return Check("capability_profiles", FAIL, f"unreadable: {exc}")

    recorded: dict[str, set[str]] = {}
    for artifact in (root / "docs" / "evidence").glob("*.json"):
        try:
            recorded[artifact.name] = artifact_profiles(
                json.loads(artifact.read_text()))
        except (OSError, json.JSONDecodeError):
            recorded[artifact.name] = set()

    problems: list[str] = []
    checked = 0
    for entry in document.get("capabilities", []):
        if entry.get("status") != "SUPPORTED":
            continue
        identifier = entry.get("id", "<no id>")
        claimed = set(entry.get("profiles") or [])
        cited = evidence_artifacts(str(entry.get("evidence", "")))
        if not cited:
            problems.append(
                f"{identifier}: SUPPORTED with no evidence artifact, only prose")
            continue
        missing_files = [name for name in cited if name not in recorded]
        if missing_files:
            problems.append(f"{identifier}: cites absent {missing_files}")
            continue
        checked += 1
        evidenced: set[str] = set()
        for name in cited:
            evidenced |= recorded[name]
        for profile in sorted(claimed - evidenced):
            problems.append(
                f"{identifier}: claims {profile}, but none of {cited} "
                f"records it (they record {sorted(evidenced) or 'no platform'})")
    if problems:
        return Check("capability_profiles", FAIL,
                     f"{len(problems)} problem(s): {problems[:2]}")
    return Check("capability_profiles", OK,
                 f"{checked} SUPPORTED capability claim(s) match their "
                 f"artifacts' recorded platforms")


def check_capabilities(root: Path) -> Check:
    """No capability may claim SUPPORTED without evidence that exists.

    `docs/capabilities.json` is the one place that says what this system
    claims. The failure it guards against is the quiet one: a capability
    written down as SUPPORTED because it worked once, whose evidence file was
    renamed, or which was promoted from NOT_RUN by a hopeful edit. Both look
    identical in a document and neither survives this check.
    """
    path = root / "docs" / "capabilities.json"
    if not path.is_file():
        return Check("capability_claims", FAIL, "docs/capabilities.json missing")
    try:
        document = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return Check("capability_claims", FAIL, f"unreadable: {exc}")

    known_profiles = set(document.get("profiles", {}))
    problems: list[str] = []
    counts: dict[str, int] = {}
    for entry in document.get("capabilities", []):
        identifier = entry.get("id", "<no id>")
        status = entry.get("status", "")
        counts[status] = counts.get(status, 0) + 1
        if status == "SUPPORTED":
            if not entry.get("evidence"):
                problems.append(f"{identifier}: SUPPORTED with no evidence")
            if not entry.get("profiles"):
                problems.append(f"{identifier}: SUPPORTED on no profile")
            for name in entry.get("profiles", []):
                if name not in known_profiles:
                    problems.append(f"{identifier}: unknown profile {name}")
            # An evidence value that names a file must name one that is
            # there -- and must name one at all. The old form tested only
            # tokens beginning with `docs/`, so prose evidence and every
            # bare filename in a comma list went unchecked (KF-79).
            reference = str(entry.get("evidence", ""))
            named = evidence_artifacts(reference)
            if not named:
                problems.append(
                    f"{identifier}: evidence names no artifact file")
            for name in named:
                if not (root / "docs" / "evidence" / name).exists():
                    problems.append(f"{identifier}: missing {name}")
        elif status == "REPORTED":
            # An inherited measurement: the work was done and the number
            # written down, but no artifact in this repository
            # substantiates it (AGENTS.md section 4). It must still say
            # what it rests on, and it must NOT claim a profile -- a
            # profile claim is a statement about evidence, and the point of
            # this status is that the evidence is not here (ADR-060).
            if not entry.get("evidence"):
                problems.append(f"{identifier}: REPORTED with no evidence")
            if entry.get("profiles"):
                problems.append(
                    f"{identifier}: REPORTED but claims a profile; use "
                    f"claimed_profiles_unevidenced to record what was "
                    f"originally asserted")
            if not entry.get("limitations"):
                problems.append(
                    f"{identifier}: REPORTED without stating why the "
                    f"evidence is absent")
        elif status in ("NOT_RUN", "NOT_IMPLEMENTED"):
            if entry.get("profiles"):
                problems.append(
                    f"{identifier}: {status} but claims a profile")
        elif status:
            problems.append(f"{identifier}: unknown status {status!r}")
    if problems:
        return Check("capability_claims", FAIL,
                     f"{len(problems)} problem(s): {problems[:3]}")
    summary = ", ".join(f"{k.lower()}={v}" for k, v in sorted(counts.items()))
    return Check("capability_claims", OK, summary)


def check_signature_backend(root: Path) -> Check:
    """The signature backend must be installed, or a whole suite vanishes.

    `development/tests/supply/test_release_manifest.py` carries a
    module-level `skipif(not signing_available())`. Without `cryptography`
    every test in it skips -- 55 of them, covering the entire signed
    install, update, downgrade and rollback path -- and pytest reports the
    run green. CI installed only pytest, so the release-critical suite had
    never run there: NOT_RUN rendered as PASS, which the project's doctrine
    forbids in as many words (KF-61).

    A skip is invisible in an exit code, so the condition that causes it is
    checked directly instead.
    """
    sys.path.insert(0, str(root / "development" / "src"))
    try:
        from annulon.supply.manifest import signing_available
    except ImportError as exc:                       # pragma: no cover
        return Check("signature_backend", FAIL, f"annulon not importable: {exc}")
    if not signing_available():
        return Check("signature_backend", FAIL,
                     "no Ed25519 backend; the 55 signed-release tests would "
                     "skip and the run would still be green. "
                     "pip install -e '.[verify]'")
    return Check("signature_backend", OK,
                 "Ed25519 backend present; the signed-release suite runs")


def check_main_tip_gated(root: Path, *, local_evidence: bool = True) -> Check:
    """Every commit on `main` must have passed the gate.

    Under the branch model the gate ran before a merge, and `main_history`
    caught work that arrived by other means (KF-54). With a single branch
    that check inverts: direct commits are now the only kind there is, so
    what has to be true instead is that the *current tip* has a passing gate
    record naming it.

    This is a weaker guarantee than the old one and it is worth saying so: it
    proves the tip was verified, not that every commit in between was. The
    gate is what makes it meaningful, and running it is a step somebody can
    still skip -- which is why the record names a commit rather than just
    saying "passed".

    Absent and stale are both failures, because both mean the tip has no
    passing record naming it, which is what AGENTS.md and ADR-059 say this
    check enforces. They used to be WARN, and WARN does not affect the exit
    status, so the check could not fail -- the same degenerate-predicate
    family as KF-56, on the one mechanism ADR-059 traded the branch model
    for (KF-61).

    It cannot run everywhere. The record lives under `memory/runtime/`,
    which is gitignored deliberately so a gate result cannot be committed or
    hand-edited into history, so no fresh clone has one and CI can never
    verify this. `local_evidence=False` says that out loud as NOT_APPLICABLE
    instead of quietly warning. The honest consequence is that ADR-059's
    enforcement is local-only; CI cannot substitute for it.
    """
    record = root / "memory" / "runtime" / "gate" / "main.json"
    if not record.is_file():
        if local_evidence:
            return Check("main_tip_gated", FAIL,
                         "no gate record for main; run "
                         "tools/merge_gate.py run --task <ID>")
        return Check("main_tip_gated", NOT_APPLICABLE,
                     "gate records are local-only and gitignored, so this "
                     "cannot be checked away from the machine that ran the "
                     "gate; ADR-059's enforcement is local")
    try:
        gate = json.loads(record.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return Check("main_tip_gated", FAIL, f"gate record unreadable: {exc}")

    if gate.get("schema_version") != GATE_SCHEMA_VERSION:
        return Check("main_tip_gated", FAIL,
                     f"gate record schema {gate.get('schema_version')!r} is not "
                     f"{GATE_SCHEMA_VERSION}; re-run the gate")

    code, head = _run(["git", "rev-parse", "HEAD"], root, 60)
    head = head.strip()
    gated = str(gate.get("head_commit", "")).strip()

    # Re-derive eligibility from the per-check statuses rather than reading
    # the record's own merge_eligible flag.
    #
    # merge_gate.validate() already refuses to trust that flag, because a
    # producer bug or a hand-edited artifact must not be able to assert its
    # own eligibility -- there is a test for exactly that forgery. This
    # check trusted it, which made the repo-wide verifier the weakest reader
    # of the one artifact the single-branch model now rests on: setting
    # "merge_eligible": true by hand was enough to satisfy it. Gate.evaluate
    # is the single place the decision is made, so use it here too.
    blocking = Gate.evaluate(gate.get("checks", []))
    if blocking:
        return Check("main_tip_gated", FAIL,
                     f"the last gate run did not pass: {blocking[:2]}")
    if not gate.get("merge_eligible"):
        return Check("main_tip_gated", FAIL,
                     "gate record disagrees with its own checks")
    if gated != head:
        return Check("main_tip_gated", FAIL,
                     f"the gate last passed at {gated[:8]}, HEAD is "
                     f"{head[:8]}; re-run the gate for the current tip")
    return Check("main_tip_gated", OK,
                 f"tip {head[:8]} has a passing gate record for "
                 f"{gate.get('task_id', '<no task>')}")


def check_assurance_case(root: Path) -> Check:
    """Every artifact the assurance case cites must exist and be readable.

    The case is the document somebody would rely on. A citation that has been
    renamed, or an artifact that was never committed, turns it into an
    argument with a hole in the middle -- and the hole is invisible when
    reading it, because a missing file looks exactly like a present one in
    prose.
    """
    path = root / "docs" / "ASSURANCE_CASE.md"
    if not path.is_file():
        return Check("assurance_case", FAIL, "docs/ASSURANCE_CASE.md missing")
    text = path.read_text()
    cited = sorted(set(re.findall(r"`?(v2-[a-z0-9._-]+\.json)`?", text)))
    if not cited:
        return Check("assurance_case", FAIL, "the case cites no evidence")
    missing = [name for name in cited
               if not (root / "docs" / "evidence" / name).is_file()]
    if missing:
        return Check("assurance_case", FAIL,
                     f"{len(missing)} cited artifact(s) absent: {missing[:3]}")
    unreadable = []
    for name in cited:
        try:
            json.loads((root / "docs" / "evidence" / name).read_text())
        except (OSError, json.JSONDecodeError):
            unreadable.append(name)
    if unreadable:
        return Check("assurance_case", FAIL,
                     f"{len(unreadable)} cited artifact(s) unparseable: "
                     f"{unreadable[:3]}")
    # The scope statement is the part that keeps the case honest.
    for required in ("does **not** claim", "Not claimed",
                     "What would falsify"):
        if required not in text:
            return Check("assurance_case", FAIL,
                         f"the case no longer contains {required!r}")
    return Check("assurance_case", OK,
                 f"{len(cited)} cited artifact(s), all present and parseable")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify_all", description=__doc__)
    parser.add_argument("--cloud", action="store_true")
    parser.add_argument("--no-local-evidence", action="store_true",
                        help="this machine is not the one that ran the gate "
                             "(CI, a fresh clone); checks that depend on "
                             "gitignored local evidence report N/A instead "
                             "of pretending to have run")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    root = default_policy().root

    checks = [check_worktree(root), check_branches(root), check_memory(root),
              check_firewall(root), check_boundaries(root), check_secrets(root),
              check_key_material(root), check_invariants(root),
              check_capabilities(root), check_capability_profiles(root),
              check_signature_backend(root),
              check_main_tip_gated(
                  root, local_evidence=not args.no_local_evidence),
              check_assurance_case(root),
              check_tests(root)]
    if args.cloud:
        checks.extend(check_cloud(root))

    failed = [c for c in checks if c.status == FAIL]
    warned = [c for c in checks if c.status == WARN]
    payload = {"checked_utc": datetime.now(timezone.utc).isoformat(),
               "checks": [c.__dict__ for c in checks],
               "failed": len(failed), "warned": len(warned)}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print("WHOLE-SYSTEM VERIFICATION")
        for c in checks:
            print(f"  {c.status:<5} {c.name:<24} {c.detail}")
        skipped = [c for c in checks if c.status == NOT_APPLICABLE]
        tail = (f"\n{len(checks)} checks, {len(failed)} failed, "
                f"{len(warned)} warned")
        if skipped:
            # Named individually: "3 not applicable" is how a missing check
            # becomes invisible.
            tail += (f", {len(skipped)} not applicable "
                     f"({', '.join(c.name for c in skipped)})")
        print(tail)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
