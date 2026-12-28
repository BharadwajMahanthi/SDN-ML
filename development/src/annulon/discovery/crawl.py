"""Walk outward from the operator's seeds, never past the operator's scope.

    python -m annulon.discovery.crawl --config discovery.json --out model.json

The configuration file holds a secret, so it must not be readable by others.
"""

from __future__ import annotations

import argparse
import dataclasses
import ipaddress
import json
import os
import stat
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from annulon.discovery.model import (
    UNNAMED_PORT, DeviceFacts, Neighbour, NetworkModel, build_model, site_report,
)
from annulon.discovery.scope import Scope, ScopeError
from annulon.discovery.snmp import (
    Credential, SnmpClient, SnmpError, Table, Unanswered,
)

__all__ = ["collect", "crawl", "main", "MAX_DEVICES"]

MAX_DEVICES = 1024
WORKERS = 8                     # devices in flight; each sees one walk at a time

SYS_NAME = "1.3.6.1.2.1.1.5"
IP_FORWARDING = "1.3.6.1.2.1.4.1"
IP_ADDR_IFINDEX = "1.3.6.1.2.1.4.20.1.2"
IP_ADDR_MASK = "1.3.6.1.2.1.4.20.1.3"
ARP_MAC = "1.3.6.1.2.1.4.22.1.2"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_MAC = "1.3.6.1.2.1.2.2.1.6"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
BRIDGE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
LLDP_LOCAL = "1.0.8802.1.1.2.1.3"
LLDP_REMOTE = "1.0.8802.1.1.2.1.4.1.1"
LLDP_REMOTE_ADDR = "1.0.8802.1.1.2.1.4.2.1.3"

#: down, notPresent, lowerLayerDown. "Unknown" is not evidence that a port is down.
_IF_DOWN = (2, 6, 7)
_FDB_LEARNED = 3
_CAPABILITIES = ("other", "repeater", "bridge", "wlan", "router", "telephone",
                 "docsis", "station")


class Walker(Protocol):
    def walk(self, address: str, base: str) -> Table: ...


def _mac(value: object) -> str:
    return value.hex(":") if isinstance(value, bytes) and len(value) == 6 else ""


def _text(value: object) -> str:
    return value.decode("utf-8", "replace")[:255] if isinstance(value, bytes) else ""


def _identifier(subtype: object, mac_subtype: int, value: object) -> str:
    """Subtype-qualified, so an id of one kind can never equal another kind."""
    raw = value if isinstance(value, bytes) else b""
    return _mac(raw) if subtype == mac_subtype and len(raw) == 6 else f"{subtype}:{raw.hex()}"


def _caps(value: object) -> tuple[str, ...]:
    raw = value if isinstance(value, bytes) else b""
    return tuple(name for i, name in enumerate(_CAPABILITIES)
                 if raw and raw[0] & (0x80 >> i))


def _unicast(mac: str) -> bool:
    return bool(mac) and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00"


def collect(client: Walker, address: str) -> DeviceFacts:
    """Every table from one device, or an error. Never a partial device."""
    def walk(base: str) -> Table:
        return client.walk(address, base)

    name = _text(walk(SYS_NAME).get((0,)))
    if_names = {i[0]: _text(v) for i, v in walk(IF_NAME).items() if len(i) == 1}
    if_macs = {i[0]: _mac(v) for i, v in walk(IF_MAC).items() if len(i) == 1}
    # Duplicate interface names would merge two ports into one.
    if len(set(if_names.values())) != len(if_names):
        if_names = {i: f"if{i}" for i in if_names}

    down = {i[0] for i, v in walk(IF_OPER_STATUS).items() if len(i) == 1 and v in _IF_DOWN}

    masks = walk(IP_ADDR_MASK)
    networks = []
    for index in walk(IP_ADDR_IFINDEX):
        mask = masks.get(index)
        if len(index) != 4 or not isinstance(mask, str):
            continue
        try:
            interface = ipaddress.IPv4Interface(f"{'.'.join(map(str, index))}/{mask}")
        except ValueError:
            continue
        if not interface.is_loopback:
            networks.append(str(interface))

    arp = []
    for index, value in walk(ARP_MAC).items():
        mac = _mac(value)
        if len(index) == 5 and max(index[1:]) <= 255 and _unicast(mac):
            arp.append((".".join(map(str, index[1:])), mac,
                        if_names.get(index[0], f"if{index[0]}")))

    port_if = {i[0]: v for i, v in walk(BRIDGE_PORT_IFINDEX).items() if len(i) == 1}

    def bridge_port(number: object) -> str:
        # Agents cache the interface table, so a port plugged in seconds ago can
        # have learned addresses and no name yet. Dropping it would hide exactly
        # the newest device on the network.
        return if_names.get(port_if.get(number)) or f"{UNNAMED_PORT}{number}"

    status = walk(FDB_STATUS)
    learned = []
    for index, number in walk(FDB_PORT).items():
        if len(index) != 6 or max(index) > 255 or status.get(index) != _FDB_LEARNED:
            continue
        mac, port = bytes(index).hex(":"), bridge_port(number)
        if _unicast(mac):
            learned.append((mac, port))

    local = walk(LLDP_LOCAL)
    chassis = _identifier(local.get((1, 0)), 4, local.get((2, 0)))
    # lldpLocPortNum is not defined to be an ifIndex. Join on what the port
    # announces (its MAC or its name) instead of assuming the numbers agree.
    lldp_ports: dict[int, str] = {}
    port_ids: dict[str, str] = {}
    macs_to_if: dict[str, list[int]] = {}
    for i, mac in if_macs.items():
        macs_to_if.setdefault(mac, []).append(i)
    names_to_if = {n: i for i, n in if_names.items()}
    for index, subtype in local.items():
        if len(index) != 4 or index[:3] != (7, 1, 2):
            continue
        number = index[3]
        raw = local.get((7, 1, 3, number))
        ident = _identifier(subtype, 3, raw)
        owners = macs_to_if.get(_mac(raw), []) if subtype == 3 else []
        described = names_to_if.get(_text(local.get((7, 1, 4, number))))
        found = owners[0] if len(owners) == 1 else names_to_if.get(_text(raw), described)
        port = if_names.get(found) or f"lldp{number}"
        lldp_ports[number] = port
        port_ids[port] = ident

    remote = walk(LLDP_REMOTE)
    managed: dict[tuple[int, ...], list[str]] = {}
    for index in walk(LLDP_REMOTE_ADDR):
        # timeMark, port, remIndex, subtype (1 = IPv4), length, octets
        if len(index) == 9 and index[3:5] == (1, 4) and max(index[5:]) <= 255:
            managed.setdefault(index[:3], []).append(".".join(map(str, index[5:])))
    neighbours = []
    for index, subtype in remote.items():
        if len(index) != 4 or index[0] != 4:
            continue
        key = index[1:]

        def column(number: int, key=key) -> object:
            return remote.get((number, *key))

        neighbours.append(Neighbour(
            lldp_ports.get(key[1], f"lldp{key[1]}"),
            _identifier(subtype, 4, column(5)), _identifier(column(6), 3, column(7)),
            _text(column(9)), _caps(column(12)), tuple(managed.get(key, ()))))

    return DeviceFacts(
        address=address, name=name, chassis=chassis,
        forwards_ip=walk(IP_FORWARDING).get((0,)) == 1, port_ids=port_ids,
        macs=frozenset(m for m in if_macs.values() if _unicast(m)),
        networks=tuple(networks),
        bridge_ports=frozenset(map(bridge_port, port_if)),
        down_ports=frozenset(n for i, n in if_names.items() if i in down),
        learned=tuple(learned), arp=tuple(arp), neighbours=tuple(neighbours))


def crawl(client: Walker, scope: Scope, seeds: list[str],
          now: datetime | None = None, *, known: tuple[str, ...] = ()) -> NetworkModel:
    """Breadth-first from the seeds. Every address passes the scope first.

    ``known`` are devices seen before. They are asked directly, so losing one
    neighbour announcement does not make everything behind it look gone.
    """
    for seed in seeds:
        if not scope.permits(seed):
            raise ScopeError(f"seed {seed!r} is outside the allowlist")
    answers: list[DeviceFacts] = []
    unanswered, unusable, refused = [], [], []
    wave = list(dict.fromkeys([*seeds, *filter(scope.permits, known)]))[:MAX_DEVICES]
    seen = set(wave)

    def attempt(address: str) -> DeviceFacts | list[str]:
        """The device, or the list its address belongs in."""
        try:
            return collect(client, address)
        except Unanswered:
            return unanswered
        except SnmpError:               # it is there, and it is not readable
            return unusable

    with ThreadPoolExecutor(WORKERS) as pool:
        while wave:
            following = []
            for address, facts in zip(wave, pool.map(attempt, wave)):
                if not isinstance(facts, DeviceFacts):
                    facts.append(address)
                    continue
                answers.append(facts)
                for candidate in (a for n in facts.neighbours for a in n.addresses):
                    if candidate in seen or len(seen) >= MAX_DEVICES:
                        continue
                    seen.add(candidate)
                    (following if scope.permits(candidate) else refused).append(candidate)
            wave = following
    return build_model(answers, now or datetime.now(timezone.utc),
                       unanswered=tuple(unanswered), unusable=tuple(unusable),
                       out_of_scope=tuple(refused))


def _load(path: Path) -> tuple[Scope, list[str], Credential, str]:
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), encoding="utf-8") as f:
        info = os.fstat(f.fileno())
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("the configuration must be owned by you with mode 0600")
        doc = json.loads(f.read(65536))
    if not isinstance(doc, dict) or doc.keys() != {
            "source", "scope", "seeds", "user", "auth_secret", "priv_secret"}:
        raise ValueError("unexpected configuration fields")
    if not isinstance(doc["seeds"], list) or not 1 <= len(doc["seeds"]) <= MAX_DEVICES:
        raise ValueError("expected a list of seed addresses")
    return (Scope.parse(doc["scope"]), doc["seeds"],
            Credential(doc["user"], doc["auth_secret"], doc["priv_secret"]),
            str(doc["source"]))


def _publish(path: Path, text: str) -> None:
    """Replace in one step, readable by its owner only: it is a network map."""
    handle, partial = tempfile.mkstemp(dir=path.parent, prefix=path.name)   # 0600
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(partial, path)
    except BaseException:
        os.unlink(partial)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="full model as JSON (default: stdout)")
    parser.add_argument("--site-report", type=Path, help="report for the Netlab console")
    args = parser.parse_args(argv)
    try:
        scope, seeds, credential, source = _load(args.config)
        with SnmpClient(credential) as client:
            model = crawl(client, scope, seeds)
    except (OSError, ValueError, SnmpError) as exc:
        print(f"discovery: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(dataclasses.asdict(model), indent=2, default=str) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if not model.devices:
        # Keep the last report: it expires by its own clock, and an empty one
        # would say the network is gone when only the scan failed.
        print("discovery: no device gave an authenticated answer; "
              "the site report was not replaced", file=sys.stderr)
        return 1
    if args.site_report:
        _publish(args.site_report, json.dumps(site_report(model, source)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
