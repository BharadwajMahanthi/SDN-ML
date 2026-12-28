"""Read-only projections of the device verifiers and agent stdout."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass(frozen=True)
class Recording:
    title: str
    platform: str | None
    schema: str
    boolean_answers: bool = False


# The keys describe recorded verifier versions, including early runs with
# different questions. Never infer completeness from the number of successes.
RUNS = {
    "kf-132-refvm-separated-chain": Recording(
        "Privilege separation", "REF-VM", "separation"
    ),
    "kf-132-refvm-separated-chain-run1-refuted": Recording(
        "Privilege separation · first run", "REF-VM", "separation-first"
    ),
    "kf-132-refvm-separated-chain-control": Recording(
        "Socket group control", "REF-VM", "group-control"
    ),
    "kf-141-refvm-stale-buffer-control": Recording(
        "Stale buffer control", "REF-VM", "separation"
    ),
    "v2-tel-01-refmac-broker-verify": Recording(
        "Kernel telemetry", "REF-MAC", "telemetry"
    ),
    "v2-tel-01-refmac-broker-verify-run1": Recording(
        "Kernel telemetry · first run", "REF-MAC", "telemetry-first"
    ),
    "v2-exp-01-refvm-expiry-outage": Recording(
        "Broker outage and expiry", None, "expiry", True
    ),
    "kf-127-descriptor-transport-linux-refvm": Recording(
        "Linux descriptor transport", "linux", "transport", True
    ),
    "kf-127-descriptor-transport-darwin": Recording(
        "Darwin descriptor transport", "darwin", "transport", True
    ),
}
CHECKS = {"VERIFIED", "REFUTED", "NOT_RUN", "INCONCLUSIVE"}
STATES = {"SUPPORTED", "REPORTED", "NOT_RUN", "NOT_IMPLEMENTED"}
MAX_FILE = 2 * 1024 * 1024
MAX_TAIL = 256 * 1024
MAX_TURNS = 60


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _decode(data: bytes) -> dict:
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
    if not isinstance(value, dict):
        raise TypeError("Expected an object")
    return value


def read_artifact(path: Path) -> tuple[dict, str]:
    """Read one bounded regular file, rejecting replacement between checks."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("Missing regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        current = os.fstat(handle.fileno())
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(before, current):
            raise ValueError("Artifact replaced during open")
        raw = handle.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("Artifact too large")
    return _decode(raw), hashlib.sha256(raw).hexdigest()


def _count(value) -> int:
    if type(value) is not int or not 0 <= value < 2**53:
        raise ValueError("Expected nonnegative integer")
    return value


def _label(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[\w.: /+-]{1,160}", value):
        raise ValueError("Invalid label")
    return value


def _checks(key: str, data: dict) -> tuple[dict, str, str]:
    raw = data["answers"]
    if not isinstance(raw, dict) or not raw:
        raise ValueError("Missing checks")
    spec = RUNS[key]
    if set(raw) != set(QUESTIONS[spec.schema]):
        raise ValueError("Recording does not match the reviewed question set")
    answers = {}
    for name, value in raw.items():
        if spec.boolean_answers:
            if type(value) is not bool:
                raise ValueError("Expected boolean result")
            value = "VERIFIED" if value else "REFUTED"
        if value not in CHECKS:
            raise ValueError("Unknown check result")
        answers[_label(name)] = value
    note = ""
    if "$correction" in data or key == "v2-tel-01-refmac-broker-verify-run1":
        # KF-138. The original score counted a crashed helper as a refusal.
        field = "an_unknown_uid_is_given_no_descriptor"
        if (
            key != "v2-tel-01-refmac-broker-verify-run1"
            or field not in answers
            or field not in data.get("$correction", "")
        ):
            raise ValueError("Unreviewed correction")
        answers[field] = "NOT_RUN"
        note = "KF-138 · The unknown-UID helper crashed. The original refusal score was invalid."
    results = set(answers.values())
    verdict = data.get("verdict")
    if verdict is None and key.startswith("v2-tel-01-"):
        verdict = (
            "VERIFIED"
            if _count(data["exit_status"]) == 0 and results == {"VERIFIED"}
            else "INCONCLUSIVE"
        )
    if verdict not in CHECKS or (verdict == "VERIFIED" and results != {"VERIFIED"}):
        raise ValueError("Invalid or contradictory verdict")
    return answers, verdict, note


def _check_measurements(data: dict, answers: dict) -> None:
    """Reject contradictory summaries. Never upgrade a verifier's result."""
    if answers.get("every_short_lived_process_was_attributed") == "VERIFIED":
        stats = data["measurements"]["attribution"]
        trials = _count(stats["trials"])
        if not (
            trials > 0
            and trials
            == _count(stats["children_that_connected"])
            == _count(stats["attributed"])
            and _count(stats["missed"]) == 0
        ):
            raise ValueError("Incomplete process attribution")
    if (
        answers.get("no_connection_was_attributed_to_the_wrong_destination")
        == "VERIFIED"
    ) and _count(
        data["measurements"]["attribution"]["attributed_to_a_different_destination"]
    ):
        raise ValueError("Wrong destination recorded")
    if answers.get("the_workload_was_contained_and_released") == "VERIFIED":
        expected = {
            "baseline_workload": "OPEN",
            "baseline_bystander": "OPEN",
            "contained_workload": "TIMEOUT",
            "contained_bystander": "OPEN",
            "recovered_workload": "OPEN",
        }
        if any(
            data["traffic"].get(field) != state for field, state in expected.items()
        ):
            raise ValueError("Inconsistent traffic results")
    if (
        answers.get("the_agent_runs_with_no_privilege") == "VERIFIED"
        and data.get("privilege_separation_exercised") is not True
    ):
        raise ValueError("No privilege separation recorded")


def run_view(path: Path, key: str) -> dict:
    data, digest = read_artifact(path)
    answers, verdict, note = _checks(key, data)
    _check_measurements(data, answers)
    env = data.get("environment", data)
    declared = env.get("profile", data.get("platform"))
    profile = _label(declared).split("/")[0] if declared is not None else None
    if profile != RUNS[key].platform:
        raise ValueError("Platform mismatch")
    started = datetime.fromisoformat(data["started_at"])
    if started.tzinfo is None:
        raise ValueError("Run timestamp needs a time zone")
    traffic = {}
    for field in (
        "baseline_workload",
        "baseline_bystander",
        "contained_workload",
        "contained_bystander",
        "recovered_workload",
        "recovered_bystander",
    ):
        status = data.get("traffic", {}).get(field)
        if status is not None:
            traffic[field] = _label(status)
    measurements = data.get("measurements", {})
    metrics = {}
    for group, fields in (
        ("agent", ("turns", "supported_findings", "broker_applied")),
        ("attribution", ("attributed", "trials", "missed")),
        ("early_connections", ("connected",)),
    ):
        source = measurements.get(group, {})
        if isinstance(source, dict):
            for field in fields:
                if field in source:
                    metrics[field] = _count(source[field])
    if type(data.get("privilege_separation_exercised")) is bool:
        metrics["separation_exercised"] = data["privilege_separation_exercised"]
    if isinstance(measurements.get("agent"), dict):
        last = measurements["agent"].get("trustworthy_absence_last")
        if type(last) is bool:
            metrics["trustworthy_absence_last"] = last
    return {
        "key": key,
        "title": RUNS[key].title,
        "started": started.isoformat(),
        "profile": profile or "Unspecified",
        "kernel": _label(env.get("kernel", "Unspecified")),
        "machine": _label(env.get("machine", "Unspecified")),
        "verdict": verdict,
        "answers": answers,
        "note": note,
        "traffic": traffic,
        "metrics": metrics,
        "file": path.name,
        "sha256": digest,
        "verified": list(answers.values()).count("VERIFIED"),
    }


def capabilities(path: Path) -> list[dict]:
    data, _ = read_artifact(path)
    rows = []
    if data.get("schema_version") != 1:
        raise ValueError("Unsupported capability format")
    for item in data["capabilities"]:
        profiles = item.get("profiles", [])
        if item["status"] not in STATES or not isinstance(profiles, list):
            raise ValueError("Invalid capability")
        if any(p not in data["profiles"] for p in profiles):
            raise ValueError("Unknown profile")
        rows.append(
            {
                "id": _label(item["id"]),
                "pack": _label(item["pack"]),
                "status": item["status"],
                "profiles": [_label(p) for p in profiles],
            }
        )
    if not rows or len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Missing or repeated capabilities")
    return rows


def _turn(obj: dict) -> dict:
    live = obj["liveness"]
    absence = obj["trustworthy_absence"]
    if (
        live not in {"NEVER_PROBED", "FAILED", "DEGRADED", "HEALTHY"}
        or type(absence) is not bool
    ):
        raise ValueError("Invalid sensor status")
    if not isinstance(obj["outcomes"], list):
        raise TypeError("Expected an outcome list")
    actions = Counter()
    for row in obj["outcomes"]:
        action = row["action"]
        if not isinstance(action, str) or not re.fullmatch(r"[a-zA-Z_]{1,48}", action):
            raise ValueError("Invalid action label")
        actions[action] += 1
    return {
        "observations": _count(obj["observations"]),
        "findings": _count(obj["findings"]),
        "liveness": live,
        "trustworthy_absence": absence,
        "actions": dict(actions),
        "dropped": _count(obj["normalization"]["dropped"]),
    }


def agent_tail(path: Path) -> list[dict]:
    """Limit memory and never expose raw observations or process identifiers."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular report file")
    with path.open("rb") as f:
        offset = max(0, f.seek(0, 2) - MAX_TAIL)
        f.seek(max(0, offset - 1))
        chunk = f.read(MAX_TAIL + 1)
    if offset:
        chunk = chunk.partition(b"\n")[2]
    # Ignore a final line while the producer is still appending it.
    lines = chunk.split(b"\n")[:-1][-MAX_TURNS:]
    if not lines:
        raise ValueError("No complete turns")
    return [_turn(_decode(line)) for line in lines]


INVALID = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,
    OverflowError,
)

# An explicit data contract for the finite set of historical recordings.
# Updating this list is a review step, never a side effect of loading a run.
QUESTIONS = read_artifact(Path(__file__).with_name("questions.json"))[0]


def snapshot(root: Path, report: Path | None = None) -> dict:
    docs = root / "docs"
    rows, issues = [], []
    for key in RUNS:
        path = docs / "evidence" / (key + ".json")
        try:
            rows.append(run_view(path, key))
        except INVALID:
            issues.append(f"{path.name} is missing or invalid")
    try:
        claims = capabilities(docs / "capabilities.json")
    except INVALID:
        claims = []
        issues.append("Capability registry unavailable or invalid")
    turns = None
    if report is not None:
        try:
            turns = agent_tail(report)
        except INVALID:
            issues.append("Agent report missing, incomplete or invalid")
            turns = []
    return {
        "runs": sorted(
            rows, key=lambda r: datetime.fromisoformat(r["started"]), reverse=True
        ),
        "capabilities": claims,
        "issues": issues,
        "turns": turns,
    }
