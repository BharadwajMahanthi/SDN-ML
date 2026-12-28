"""Opt-in workstation publisher. No traffic generation or device queries."""

import ipaddress
import json
import os
import re
import stat
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from network_view import _address, _read, network_snapshot
from site_report import (
    LOCAL_HOST,
    LOCAL_SOURCE,
    local_path,
    project_site,
    read_local_site,
)

# A slow read can miss a tick. Retire the previous observation after three.
PERIOD_S = 5
VALID_S = 3 * PERIOD_S


def _lease_router(name: str, address: str) -> bool:
    """Read the installed DHCP router option only, never request a lease."""
    if (
        sys.platform != "darwin"
        or not re.fullmatch(r"en[0-9]+", name)
        or ":" in address
    ):
        return False
    try:
        raw = _read("/usr/sbin/ipconfig", "getoption", name, "router")
        return address in {str(ipaddress.IPv4Address(v)) for v in raw.split()}
    except (OSError, ValueError):
        # An optional lease may be missing on a statically configured adapter.
        return False


def _bindings(snapshot: dict):
    cache = {(n["interface"], n["address"]) for n in snapshot["neighbors"]}
    routes = {(n["interface"], n["address"]) for n in snapshot["gateways"]}
    # An installed route alone can be a virtual endpoint. Require a binding
    # or the same next hop in the local DHCP lease before including it here.
    for name, address in sorted(routes | cache):
        pair = (name, address)
        if pair in cache or _lease_router(name, address):
            yield pair, pair in routes, "cache" if pair in cache else "lease"


def observations(snapshot: dict):
    if not snapshot["interfaces"] or snapshot["issues"]:
        raise ValueError("Incomplete host snapshot")
    yield LOCAL_HOST, ("station",)
    for (name, address), router, _ in _bindings(snapshot):
        label = f"{name} / {address}"
        if len(label) > 64:
            raise ValueError("Interface label exceeds report limits")
        yield label, ("router",) if router else ()


def _prefixes(interfaces: list) -> dict:
    """Match only the socket's own interface and bound local address."""
    networks = {}
    for name, raw, length in interfaces:
        if type(length) is not int or length <= 0 or not isinstance(name, str):
            continue
        try:
            address = _address(raw)
            network = ipaddress.ip_network((address, length), strict=False)
        except (ValueError, AttributeError):
            continue
        key = name, address
        if key in networks and networks[key] != network:
            networks[key] = None
        else:
            networks[key] = network
    return networks


def workstation_view(snapshot: dict, interfaces: list, *, partial: bool) -> dict:
    """Summarize OS observations without turning peers into device identities."""
    networks = _prefixes(interfaces)
    peers = {
        (name, address): {
            "interface": name,
            "address": address,
            "role": "router" if router else "neighbor",
            "source": source,
            "sockets": 0,
        }
        for (name, address), router, source in _bindings(snapshot)
    }
    for flow in snapshot["connections"]:
        name, address = flow["interface"], flow["peer"]
        pair = name, address
        if pair not in peers:
            network = networks.get((name, flow["local"]))
            ip = ipaddress.ip_address(address)
            if not network or ip not in network:
                continue
            if (
                ip.version == 4
                and network.prefixlen < 31
                and ip in (network.network_address, network.broadcast_address)
            ):
                continue
            peers[pair] = {
                "interface": name,
                "address": address,
                "role": "peer",
                "source": "prefix",
                "sockets": 0,
            }
        peers[pair]["sockets"] += 1
    observed = int(datetime.fromisoformat(snapshot["observed_at"]).timestamp())
    return {
        "status": "partial" if partial else "observed",
        "observed_at": observed,
        "expires_at": observed + VALID_S,
        "peers": sorted(
            peers.values(),
            key=lambda p: (p["role"] != "router", p["interface"], p["address"]),
        ),
    }


def report_for(snapshot: dict) -> dict:
    from annulon.discovery.model import Device, NetworkModel, site_report

    when = datetime.fromisoformat(snapshot["observed_at"])
    devices = tuple(
        Device(id=label, address="", name="", roles=roles, evidence=())
        for label, roles in observations(snapshot)
    )
    model = NetworkModel(when, devices, links=(), claims=(), stations=(), findings=())
    report = site_report(model, LOCAL_SOURCE, valid_for_s=VALID_S)
    now = int(time.time())
    if project_site(report, now)["status"] != "reported":
        raise ValueError("Outdated host observation")
    return report


def _private_directory(path: Path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(path, "is_junction", lambda: False)():
        raise ValueError("Expected private directory")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("Expected owner-only directory")


@contextmanager
def _writer():
    path = local_path()
    for directory in (path.parent.parent, path.parent):
        _private_directory(directory)
    # Lock separately from the file that is atomically replaced. OS locks
    # are released on process death and never require deleting a stale PID.
    if os.name == "posix":
        import fcntl

        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield path
        finally:
            os.close(fd)
    elif os.name == "nt":
        import msvcrt

        lock = path.with_suffix(".lock")
        if lock.is_symlink():
            raise ValueError("Invalid lock")
        with lock.open("a+b") as handle:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            yield path
    else:
        raise OSError("Writer lock unavailable")


def _replace(snapshot: dict, path: Path) -> int:
    from annulon.discovery.crawl import _publish

    report = report_for(snapshot)
    if path.is_symlink() or path.exists():
        previous = read_local_site()
        if (
            previous["status"] not in {"reported", "stale"}
            or previous["observed_at"] >= report["observed_at"]
        ):
            raise ValueError("Unrelated or newer report")
    _publish(path, json.dumps(report))
    return len(report["devices"])


def publish(*, once: bool) -> int:
    try:
        with _writer() as path:
            last = None
            while True:
                try:
                    count = _replace(network_snapshot(include_sockets=False), path)
                    message = f"Published {count} workstation inventory rows including this host."
                    success = True
                except (ValueError, OSError):
                    message = "Local inventory not updated. Check source availability, clock and report ownership."
                    success = False
                if message != last:
                    print(message, file=sys.stderr, flush=True)
                    last = message
                if once:
                    return 0 if success else 1
                time.sleep(PERIOD_S)
    except KeyboardInterrupt:
        return 0
    except ImportError:
        print("Install Annulon or put development/src on PYTHONPATH.", file=sys.stderr)
    except (OSError, ValueError):
        print(
            "Local inventory needs a private directory and a single writer.",
            file=sys.stderr,
        )
    return 1
