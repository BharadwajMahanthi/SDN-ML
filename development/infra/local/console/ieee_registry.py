"""Explicit public registry update. Observations only look up prefixes offline."""

import csv
import io
import json
import re
import stat
from datetime import UTC, datetime
from functools import lru_cache
from http.client import HTTPException, HTTPSConnection
from pathlib import Path

# IEEE MA-L/M/S assignments cover 24, 28 and 36 bits, respectively.
TABLES = {
    "MA-L": (6, "/oui/oui.csv"),
    "MA-M": (7, "/oui28/mam.csv"),
    "MA-S": (9, "/oui36/oui36.csv"),
}
MAX_BYTES = 16 * 1024 * 1024


def registry_path() -> Path:
    return Path.home() / ".annulon" / "ieee-prefixes.json"


def _fetch(path: str) -> bytes:
    connection = HTTPSConnection("standards-oui.ieee.org", timeout=15)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("IEEE download failed")
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or response.length not in (None, 0):
            raise ValueError("Incomplete or oversized registry")
        return data
    finally:
        connection.close()


def _assignments(table: str, data: bytes) -> dict:
    width, _ = TABLES[table]
    rows = csv.DictReader(
        io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True
    )
    if rows.fieldnames != [
        "Registry",
        "Assignment",
        "Organization Name",
        "Organization Address",
    ]:
        raise ValueError("Unexpected IEEE columns")
    names = {}
    for row in rows:
        key = row["Assignment"] or ""
        if (
            row["Registry"] != table
            or len(key) != width
            or None in row
            or not re.fullmatch("[0-9A-F]+", key)
            or row["Organization Address"] is None
        ):
            raise ValueError("Invalid IEEE assignment")
        name = " ".join((row["Organization Name"] or "").split())
        # Suppress ambiguous or unpublished registrations, even if a less
        # specific public prefix exists in the same block.
        if (
            not name.isprintable()
            or len(name) > 160
            or name.lower() == "private"
            or key in names
        ):
            name = ""
        names[key] = name
    if not names:
        raise ValueError("Empty registry")
    return names


def update() -> dict:
    from annulon.discovery.crawl import _publish

    from local_inventory import _private_directory

    names = {}
    for table, (_, path) in TABLES.items():
        names.update(_assignments(table, _fetch(path)))
    summary = {
        "downloaded": datetime.now(UTC).date().isoformat(),
        "prefixes": len(names),
    }
    text = json.dumps({**summary, "names": names}, ensure_ascii=False)
    if len(text.encode()) > MAX_BYTES:
        raise ValueError("Registry too large")
    target = registry_path()
    _private_directory(target.parent)
    if target.is_symlink():
        raise ValueError("Unexpected registry path")
    _publish(target, text)
    return summary


@lru_cache(maxsize=1)
def _load(path: Path, version: tuple) -> dict:
    # The key tracks only a public file revision. Never cache a device lookup.
    with path.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized registry")
    doc = json.loads(raw)
    if (
        not isinstance(doc, dict)
        or not isinstance(doc.get("names"), dict)
        or doc.get("prefixes") != len(doc["names"])
        or not isinstance(doc.get("downloaded"), str)
    ):
        raise ValueError("Malformed registry")
    datetime.strptime(doc["downloaded"], "%Y-%m-%d")
    return doc


def lookup(prefix: str) -> dict:
    try:
        path = registry_path()
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError("Invalid registry file")
        doc = _load(path, (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size))
        for width, _ in reversed(TABLES.values()):
            if prefix[:width] in doc["names"]:
                name = doc["names"][prefix[:width]]
                if (
                    isinstance(name, str)
                    and name.isprintable()
                    and 0 < len(name) <= 160
                ):
                    return {
                        "registry": "matched",
                        "organization": name,
                        "downloaded": doc["downloaded"],
                    }
                break
        return {"registry": "unknown"}
    except FileNotFoundError:
        return {"registry": "missing"}
    except (OSError, ValueError, RecursionError):
        return {"registry": "invalid"}


def run_update() -> tuple[dict, int]:
    try:
        return update(), 0
    except (ImportError, ValueError, OSError, HTTPException, csv.Error):
        return {
            "error": "Registry unchanged. Check IEEE availability, the Annulon installation and private directory."
        }, 1
