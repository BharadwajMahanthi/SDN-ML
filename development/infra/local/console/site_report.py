"""Read a collector's site report. Claims stay separate from host and lab state."""

import ipaddress
import re
import time
from collections import defaultdict
from pathlib import Path

from evidence import read_artifact

# Independent of the simulated datapath. Bound per-refresh rendering and processing.
MAX_DEVICES = 1024
MAX_REPORTS = 4096
MAX_AGE_S = 3600
MAX_CHANGES = 50
MAX_FINDINGS = 100
MAX_COUNT = 2**32
ROLES = {
    "bridge": "switch",
    "router": "router",
    "wlan": "access point",
    "firewall": "firewall",
    "station": "host",
    "server": "server",
    "gpu": "GPU",
    "bridge+router": "routing switch",
}
Endpoint = tuple[str, str]
LOCAL_SOURCE = "Annulon workstation"
LOCAL_HOST = "This workstation"


def local_path() -> Path:
    return Path.home() / ".annulon" / "local" / "site.json"


def read_local_site() -> dict:
    report = read_site(local_path())
    if "devices" not in report:
        return report
    host, *peers = report["devices"]
    if (
        report["source"] != LOCAL_SOURCE
        or report["links"]
        or host["id"] != LOCAL_HOST
        or host["capabilities"] != ["station"]
    ):
        return {"status": "invalid"}
    for row in peers:
        name, _, address = row["id"].rpartition(" / ")
        if not name or row["capabilities"] not in ([], ["router"]):
            return {"status": "invalid"}
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return {"status": "invalid"}
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or str(ip) != address:
            return {"status": "invalid"}
        row.update(interface=name, address=address)
    return report


def _fields(value, required, optional=()):
    if (
        not isinstance(value, dict)
        or set(value).difference(required, optional)
        or not set(required) <= value.keys()
    ):
        raise ValueError("Invalid report fields")


def _number(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Invalid count or timestamp")
    return value


def _label(value):
    if (
        not isinstance(value, str)
        or value.strip() != value
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,63}", value)
    ):
        raise ValueError("Invalid label")
    return value


def _device(row):
    _fields(row, ("id", "capabilities"), ("floor", "rack", "service"))
    caps = row["capabilities"]
    if (
        not isinstance(caps, list)
        or len(caps) > len(ROLES)
        or any(not isinstance(c, str) or c not in ROLES or "+" in c for c in caps)
        or len(caps) != len(set(caps))
    ):
        raise ValueError("Invalid device capabilities")
    # A collector's description is evidence of a role, never proof of identity.
    roles = set(caps)
    if {"bridge", "router"} <= roles:
        roles.difference_update(("bridge", "router"))
        roles.add("bridge+router")
    result = {
        "id": _label(row["id"]),
        "capabilities": sorted(caps),
        "role": " / ".join(ROLES[k] for k in sorted(roles)) or "unknown",
    }
    for name in ("floor", "rack"):
        if name in row:
            result[name] = _label(row[name])
    if "service" in row:
        service = row["service"]
        _fields(service, ("model", "ready", "desired"))
        ready = _number(service["ready"], 0, 65535)
        desired = _number(service["desired"], 1, 65535)
        result["service"] = {
            "model": _label(service["model"]),
            "ready": ready,
            "desired": desired,
            "shortfall": max(0, desired - ready),
        }
    return result


def _links(rows, devices):
    if not isinstance(rows, list) or len(rows) > MAX_REPORTS:
        raise ValueError("Invalid neighbor reports")
    # Preserve parallel links. Contradictions taint every edge sharing either port.
    claims: set[tuple[Endpoint, Endpoint]] = set()
    peers: dict[Endpoint, set[Endpoint]] = defaultdict(set)
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("Expected device and port at each end")
        a, p, b, q = map(_label, row)
        if a not in devices or a == b:
            raise ValueError("Invalid reporting endpoint")
        left, right = (a, p), (b, q)
        peers[left].add(right)
        peers[right].add(left)
        claims.add((left, right))
    links = []
    for a, b in sorted(claims):
        paired = (b, a) in claims
        if paired and b < a:
            continue
        if len(peers[a]) > 1 or len(peers[b]) > 1:
            state = "conflict"
        elif b[0] not in devices:
            state = "unlisted peer"
        else:
            state = "reciprocal" if paired else "one-sided"
        links.append(
            {"a": a[0], "port_a": a[1], "b": b[0], "port_b": b[1], "state": state}
        )
    return links


def _entries(rows, limit, devices, extra=()):
    """What a watcher says is wrong or has changed. Attributed text, never markup."""
    if not isinstance(rows, list) or len(rows) > limit:
        raise ValueError("Invalid entries")
    for row in rows:
        _fields(row, ("kind", "subject", "detail", *extra), ("device",))
        if not isinstance(row["kind"], str) or not re.fullmatch(
            r"[a-z][a-z_]{0,63}", row["kind"]
        ):
            raise ValueError("Invalid kind")
        for name in ("subject", "detail"):
            if not isinstance(row[name], str) or not re.fullmatch(
                r"[ -~]{0,240}", row[name]
            ):
                raise ValueError("Invalid text")
        if "device" in row and _label(row["device"]) not in devices:
            raise ValueError("Unlisted device")
        for name in extra:
            _number(row[name], 0, MAX_COUNT)
    return [dict(row) for row in rows]


WATCHED = ("changes", "findings", "findings_total", "hosts_omitted")


def project_site(doc: dict, now: int) -> dict:
    # Version 2 is version 1 from a collector that keeps scanning and remembers.
    watched = isinstance(doc, dict) and doc.get("version") == 2
    _fields(
        doc,
        (
            "version",
            "source",
            "observed_at",
            "valid_for_s",
            "devices",
            "neighbors",
            *(WATCHED if watched else ()),
        ),
    )
    version = _number(doc["version"], 1, 2)
    source = _label(doc["source"])
    timestamp = _number(doc["observed_at"], 0, now)
    ttl = _number(doc["valid_for_s"], 1, MAX_AGE_S)
    rows = doc["devices"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_DEVICES:
        raise ValueError("Invalid inventory")
    devices = {}
    for row in rows:
        device = _device(row)
        if device["id"] in devices:
            raise ValueError("Duplicate identity")
        devices[device["id"]] = device
    links = _links(doc["neighbors"], devices)
    endpoints = {
        link[key]
        for link in links
        if link["state"] == "reciprocal"
        for key in ("a", "b")
    }
    extra = {}
    if watched:
        findings = _entries(doc["findings"], MAX_FINDINGS, devices)
        extra = {
            "findings": findings,
            "findings_total": _number(doc["findings_total"], len(findings), MAX_COUNT),
            "changes": _entries(doc["changes"], MAX_CHANGES, devices, ("at",)),
            "hosts_omitted": _number(doc["hosts_omitted"], 0, MAX_COUNT),
        }
    return {
        **extra,
        "version": version,
        "source": source,
        "observed_at": timestamp,
        "status": "stale" if now >= timestamp + ttl else "reported",
        "expires_at": timestamp + ttl,
        "devices": list(devices.values()),
        "links": links,
        "without_reciprocal": sorted(devices.keys() - endpoints),
    }


def read_site(path: Path) -> dict:
    """Never display raw exceptions, file paths, or partial failed snapshots."""
    try:
        doc, digest = read_artifact(path)
        return {**project_site(doc, int(time.time())), "sha256": digest}
    except OSError:
        return {"status": "unavailable"}
    except (ValueError, TypeError, RecursionError):
        return {"status": "invalid"}
