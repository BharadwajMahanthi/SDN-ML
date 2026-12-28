"""What changed since the network was last understood.

Comparing two scans row by row is wrong in a specific way: a switch that does
not answer takes every host behind it off the list, and a naive comparison
reports a floor of computers leaving and then moving. The rule here is

    absence is reported only by something that could have seen it.

So a scan is compared with an :class:`Inventory` of what is known, not with the
previous scan. A host behind a silent switch keeps its place, and a port that
normally carries another switch never becomes a host's new location.

Nor is a host reported for merely missing from the tables. Switches forget any
quiet host within minutes, so overnight that is every host. It is reported when
the port it was on has gone down. And a router remembers addresses long after
the switches have forgotten the host, so a router's word neither moves a host
that a switch has placed nor shows that it is still plugged in. For the same
reason a finding that several machines share a port ends when the port goes
down, not when one of them falls quiet.

The first scan is accepted as normal, whatever it contains. This module can say
that something changed; it cannot say that the starting point was clean.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from annulon.discovery.model import UNNAMED_PORT, NetworkModel, Port

__all__ = ["Change", "Inventory", "InventoryError", "compare",
           "UNPLUGGED_AFTER", "IDLE_AFTER", "LINK_LOST_AFTER", "MAX_STATIONS", "BURST"]

SCHEMA = 1
#: Consecutive scans the port must be down. A computer restarting is shorter.
UNPLUGGED_AFTER = 2
#: Unseen for this many scans, a host may be forgotten if room runs out.
IDLE_AFTER = 3
#: LLDP is announced every 30 s, so one scan may fall between announcements.
LINK_LOST_AFTER = 2
#: A host can invent source addresses. Memory and output are both bounded.
MAX_STATIONS = 8192
BURST = 8
MAX_ADDRESSES = 256


class InventoryError(ValueError):
    """The saved inventory is not usable."""


@dataclass(frozen=True)
class Change:
    at: str
    kind: str
    subject: str
    detail: str


@dataclass
class KnownDevice:
    address: str
    macs: list[str]
    answering: bool = True


@dataclass
class KnownStation:
    port: list[str] | None
    addresses: list[str]
    learned: bool                           # placed by a switch, not by a router
    missed: int = 0
    unplugged: int = 0
    last_seen: str = ""


@dataclass
class Inventory:
    devices: dict[str, KnownDevice] = field(default_factory=dict)
    links: dict[str, int] = field(default_factory=dict)         # JSON of ends -> missed
    stations: dict[str, KnownStation] = field(default_factory=dict)
    findings: list[list[str]] = field(default_factory=list)
    full: bool = False

    @property
    def is_new(self) -> bool:
        return not self.devices

    def addresses(self) -> tuple[str, ...]:
        return tuple(d.address for d in self.devices.values())

    def dump(self) -> str:
        return json.dumps({"schema": SCHEMA, **asdict(self)})

    @classmethod
    def load(cls, text: str) -> "Inventory":
        """Refuse anything unexpected. Starting afresh would accept whatever
        is on the network now as normal, which is not a safe default."""
        try:
            doc = json.loads(text)
            if doc.pop("schema") != SCHEMA:
                raise ValueError("schema")
            inventory = cls(
                {k: KnownDevice(**v) for k, v in doc.pop("devices").items()},
                {str(k): int(v) for k, v in doc.pop("links").items()},
                {k: KnownStation(**v) for k, v in doc.pop("stations").items()},
                [[str(a), str(b)] for a, b in doc.pop("findings")], doc.pop("full"))
            for key in inventory.links:
                (a, b), (c, d) = json.loads(key)
            homes = {s.port[0] for s in inventory.stations.values() if s.port}
            if doc or not inventory.devices or homes - inventory.devices.keys():
                raise ValueError("fields")
            return inventory
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            raise InventoryError("the saved inventory is damaged") from exc


def _where(port: list[str] | Port | None) -> str:
    return f"{port[0]} {port[1]}" if port else "an unknown port"


def compare(known: Inventory, scan: NetworkModel) -> list[Change]:
    """Changes since ``known``, which is updated in place."""
    at = scan.observed_at.isoformat(timespec="seconds")
    changes: list[Change] = []

    def report(kind: str, subject: str, detail: str = "") -> None:
        changes.append(Change(at, kind, subject, detail))

    if not scan.devices:
        # Nothing was observed, so nothing is known to have changed.
        report("scan_failed", "network", "no device gave an authenticated answer")
        return changes

    first = known.is_new
    answered = {d.id: d for d in scan.devices}
    _devices(known, answered, scan, first, report)
    trunks = _links(known, answered, scan, first, report)
    _stations(known, answered, scan, trunks, first, at, report)

    current = [[f.kind, f.subject] for f in scan.findings]
    details = {(f.kind, f.subject): f.detail for f in scan.findings}
    for key in current:
        if key not in known.findings:
            report("finding_started", key[1], f"{key[0]}: {details[tuple(key)]}")
    if all(d.answering for d in known.devices.values()):
        down = {f"{d.id} {p}" for d in scan.devices for p in d.down_ports}
        held = []
        for kind, subject in known.findings:
            if [kind, subject] in current:
                continue
            if kind == "several_stations_on_one_port" and subject not in down:
                held.append([kind, subject])        # one of them is only quiet
            else:
                report("finding_cleared", subject, kind)
        known.findings = current + held
    else:
        # A silent device may be the one that supported the finding.
        known.findings += [k for k in current if k not in known.findings]

    if first:
        started = [c for c in changes if c.kind == "finding_started"]
        changes[:] = [Change(at, "baseline_recorded", "network",
                             f"{len(known.devices)} devices, {len(known.links)} cables, "
                             f"{len(known.stations)} hosts accepted as the starting point"),
                      *started]
    return changes


def _devices(known: Inventory, answered: dict, scan: NetworkModel, first: bool, report) -> None:
    for ident, device in answered.items():
        before = known.devices.get(ident)
        if before is None:
            if not first:
                report("device_appeared", ident, f"{'+'.join(device.roles) or 'unknown role'} "
                                                 f"at {device.address}")
        elif not before.answering:
            report("device_returned", ident, f"answers at {device.address}")
        known.devices[ident] = KnownDevice(device.address, list(device.macs))
    for ident, device in known.devices.items():
        if ident not in answered and device.answering:
            device.answering = False
            why = "answers unreadably" if device.address in scan.unusable else "does not answer"
            report("device_unreachable", ident, f"{device.address} {why}; hosts behind "
                                                "it cannot be observed")


def _links(known: Inventory, answered: dict, scan: NetworkModel, first: bool, report) -> set:
    """Returns every port that is, or is remembered as, a cable between devices."""
    current = {json.dumps([link.a, link.b]) for link in scan.links}

    def name(key: str) -> str:
        a, b = json.loads(key)
        return f"{_where(a)} -- {_where(b)}"

    for key in sorted(current):
        if key not in known.links:
            if not first:
                report("cable_appeared", name(key))
        elif known.links[key] >= LINK_LOST_AFTER:
            report("cable_returned", name(key))
        known.links[key] = 0
    trunks = set()
    for key in sorted(known.links):
        a, b = (tuple(end) for end in json.loads(key))
        if key not in current and a[0] in answered and b[0] in answered:
            known.links[key] = min(known.links[key] + 1, LINK_LOST_AFTER + 1)
            if known.links[key] == LINK_LOST_AFTER:
                report("cable_lost", name(key), "both devices answer and neither or only "
                                                "one still reports the other")
        # Once a cable is known to be lost, its ports are ordinary ports again.
        if known.links[key] < LINK_LOST_AFTER:
            trunks |= {a, b}
    return trunks


def _stations(known: Inventory, answered: dict, scan: NetworkModel, trunks: set,
              first: bool, at: str, report) -> None:
    infrastructure = {m: i for i, d in known.devices.items() for m in d.macs}
    owners = {ip: mac for mac, s in known.stations.items() for ip in s.addresses}
    owners |= {d.address: ident for ident, d in known.devices.items()}
    holders: dict[str, set[str]] = defaultdict(set)
    for s in scan.stations:
        for ip in s.addresses:
            holders[ip].add(s.mac)
    # (kind, place) -> (mac, detail). One place can produce thousands at once.
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    seen, sighted = set(), set()

    for station in scan.stations:
        mac = station.mac
        if mac in infrastructure:
            continue                        # a silent switch, not a new host
        seen.add(mac)
        ports = [p for p in station.ports if p not in trunks]
        here = list(ports[0]) if len(ports) == 1 else None
        record = known.stations.get(mac)
        if record is None:
            if len(known.stations) >= MAX_STATIONS and not _forget_one(known, seen):
                if not known.full:
                    known.full = True
                    report("inventory_full", "network", f"more than {MAX_STATIONS} addresses; "
                                                        "new ones are not being tracked")
                continue
            record = known.stations[mac] = KnownStation(here, [], station.learned)
            if not first:
                grouped["appeared", _where(here)].append((mac, ""))
        if station.learned or not record.learned:
            sighted.add(mac)
            if record.unplugged >= UNPLUGGED_AFTER:
                grouped["returned", _where(here)].append((mac, ""))
            came_from = _relocate(record, here, station.learned, answered, trunks)
            if came_from:
                grouped["moved", _where(here)].append((mac, f"from {_where(came_from)} to "))
            record.missed, record.unplugged, record.last_seen = 0, 0, at

        for ip in station.addresses:
            owner = owners.get(ip)
            # Two holders at once is a standing disagreement between tables; the
            # model reports it as a finding, and it is not a handover.
            if ip in record.addresses or owner in holders[ip] - {mac}:
                continue
            if owner is not None and owner != mac and not first:
                present = "still answering" if owner in answered else "no longer holds it"
                report("address_taken_over", ip, f"was {owner} ({present}), now {mac} "
                                                 f"on {_where(record.port)}")
            previous = known.stations.get(owner)
            if previous and ip in previous.addresses:
                previous.addresses.remove(ip)
            owners[ip] = mac
            # Bounded: one host can answer for a whole subnet.
            record.addresses = [*record.addresses, ip][-MAX_ADDRESSES:]

    for mac, record in known.stations.items():
        if mac in sighted or (record.port and record.port[0] not in answered):
            continue                        # present, or nobody was able to look
        record.missed = min(record.missed + 1, IDLE_AFTER)
        if not (record.learned and record.port
                and record.port[1] in answered[record.port[0]].down_ports):
            if record.unplugged < UNPLUGGED_AFTER:
                record.unplugged = 0
            continue
        record.unplugged = min(record.unplugged + 1, UNPLUGGED_AFTER + 1)
        if record.unplugged == UNPLUGGED_AFTER:
            grouped["disconnected", _where(record.port)].append(
                (mac, f"last seen {record.last_seen}; port down: "))

    for (what, where), rows in sorted(grouped.items()):
        if len(rows) > BURST:
            why = (": a switch was added, or addresses are being forged"
                   if what == "appeared" else "")
            report(f"many_hosts_{what}", where, f"{len(rows)} addresses in one scan{why}")
            continue
        for mac, detail in rows:
            text = (detail or "on ") + where
            if what == "appeared" and known.stations[mac].addresses:
                text += " as " + ", ".join(known.stations[mac].addresses)
            report(f"host_{what}", mac, text)


def _relocate(record: KnownStation, here: list[str] | None, learned: bool,
              answered: dict, trunks: set) -> list[str] | None:
    """Update where a host is. Returns its old port if that is a move."""
    old = record.port
    if here is None or here == old:
        return None
    if old and old[0] == here[0] and here[1].startswith(UNNAMED_PORT):
        return None                         # wait for the name before calling it a move
    if old is None or tuple(old) in trunks or not (record.learned and learned) or (
            old[0] == here[0] and old[1].startswith(UNNAMED_PORT)):
        record.port, record.learned = here, learned     # known better now, not moved
        return None
    if old[0] not in answered:
        return None
    record.port = here
    return old


def _forget_one(known: Inventory, seen: set[str]) -> bool:
    """Make room by dropping the host that has been quiet longest, if any."""
    quiet = [(s.last_seen, mac) for mac, s in known.stations.items()
             if s.missed >= IDLE_AFTER and mac not in seen]
    if not quiet:
        return False
    del known.stations[min(quiet)[1]]
    return True
