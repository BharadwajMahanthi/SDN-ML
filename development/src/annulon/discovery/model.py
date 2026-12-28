"""What the answers support, and what they only claim.

The rule everything here follows:

    a device is infrastructure only if it authenticated to us and its own
    tables show it doing the job.

LLDP is unauthenticated: any host can announce that it is a switch, or that
it is *the* core switch. So an announcement seen on a port is a
:class:`Claim` about that port. It becomes a link only when the device it
names also authenticated and reports the same cable from its own side. A
claim that does not get that far stays visible, and never moves a host,
changes a role, or turns an access port into a trunk.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

__all__ = ["DeviceFacts", "Neighbour", "Device", "Link", "Claim", "Station",
           "Finding", "NetworkModel", "build_model", "site_report"]

Port = tuple[str, str]                      # (device id, port name)
#: Names a bridge port whose real name the agent has not given yet.
UNNAMED_PORT = "bridge-port-"


@dataclass(frozen=True)
class Neighbour:
    """One LLDP announcement as the receiving device recorded it. Untrusted."""

    local_port: str
    chassis: str
    port_id: str
    name: str = ""
    capabilities: tuple[str, ...] = ()
    addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeviceFacts:
    """What one device said about itself over an authenticated channel."""

    address: str
    name: str
    chassis: str
    forwards_ip: bool = False
    #: port name -> the LLDP port id this device announces from it
    port_ids: dict[str, str] = field(default_factory=dict)
    macs: frozenset[str] = frozenset()
    networks: tuple[str, ...] = ()          # "10.0.0.1/24"
    bridge_ports: frozenset[str] = frozenset()
    down_ports: frozenset[str] = frozenset()
    learned: tuple[tuple[str, str], ...] = ()   # (mac, port name)
    arp: tuple[tuple[str, str, str], ...] = ()  # (ip, mac, port name)
    neighbours: tuple[Neighbour, ...] = ()


@dataclass(frozen=True)
class Device:
    id: str
    address: str
    name: str
    roles: tuple[str, ...]                  # subset of bridge, router; () = unknown
    evidence: tuple[str, ...]
    also_at: tuple[str, ...] = ()
    macs: tuple[str, ...] = ()
    down_ports: tuple[str, ...] = ()


@dataclass(frozen=True)
class Link:
    """Both ends authenticated and each reported the other's port."""

    a: Port
    b: Port


@dataclass(frozen=True)
class Claim:
    port: Port
    chassis: str
    port_id: str
    name: str
    capabilities: tuple[str, ...]
    names_known_device: str | None


@dataclass(frozen=True)
class Station:
    """A MAC address that is not a known device's.

    ``ports`` are the unconfirmed ports a bridge learned it on or, when no
    bridge knows it, the router port that resolved it. Empty means it exists
    and nothing observed says where. ``learned`` tells the two apart: a router
    remembers an address long after the switches have forgotten its host.
    """

    mac: str
    ports: tuple[Port, ...]
    addresses: tuple[str, ...]
    learned: bool = True

    @property
    def located(self) -> bool:
        return len(self.ports) == 1


@dataclass(frozen=True)
class Finding:
    kind: str
    subject: str
    detail: str


@dataclass(frozen=True)
class NetworkModel:
    observed_at: datetime
    devices: tuple[Device, ...]
    links: tuple[Link, ...]
    claims: tuple[Claim, ...]
    stations: tuple[Station, ...]
    findings: tuple[Finding, ...]
    unanswered: tuple[str, ...] = ()        # no authenticated answer
    unusable: tuple[str, ...] = ()          # authenticated, then unreadable
    out_of_scope: tuple[str, ...] = ()


_LABEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,47}\Z")


def _roles(facts: DeviceFacts) -> tuple[tuple[str, ...], tuple[str, ...]]:
    roles, why = [], []
    if len(facts.bridge_ports) >= 2 and facts.learned:
        roles.append("bridge")
        why.append(f"learned {len(facts.learned)} addresses across "
                   f"{len(facts.bridge_ports)} bridge ports")
    subnets = {ipaddress.IPv4Interface(n).network for n in facts.networks}
    if facts.forwards_ip and len(subnets) >= 2:
        roles.append("router")
        why.append(f"forwards IPv4 between {len(subnets)} attached networks")
    return tuple(roles), tuple(why) or ("no forwarding evidence",)


def _merge(answers: list[DeviceFacts], findings: list[Finding]):
    """One entry per device, however many of its addresses answered."""
    groups: dict[frozenset[str], list[DeviceFacts]] = {}
    for facts in sorted(answers, key=lambda f: ipaddress.IPv4Address(f.address)):
        groups.setdefault(facts.macs or frozenset({facts.address}), []).append(facts)
    names = defaultdict(int)
    for group in groups.values():
        names[group[0].name] += 1
    merged: dict[str, tuple[DeviceFacts, tuple[str, ...]]] = {}
    for group in groups.values():
        facts = group[0]
        unique = names[facts.name] == 1 and _LABEL.match(facts.name)
        ident = facts.name if unique else f"device-{facts.address}"
        if ident in merged:                 # a device named like another's fallback
            ident = f"device-{facts.address}-{len(merged)}"
        also = tuple(f.address for f in group[1:])
        own = {str(ipaddress.IPv4Interface(n).ip) for n in facts.networks}
        for address in also:
            if address not in own:
                # A relay: something at this address passes our queries on.
                findings.append(Finding("address_answers_as_another_device", ident,
                                        f"{address} answered as {ident}, which "
                                        "does not own that address"))
        merged[ident] = (facts, also)
    return merged


def build_model(answers: list[DeviceFacts], observed_at: datetime, *,
                unanswered: tuple[str, ...] = (), unusable: tuple[str, ...] = (),
                out_of_scope: tuple[str, ...] = ()) -> NetworkModel:
    findings: list[Finding] = []
    merged = _merge(answers, findings)
    facts = {ident: f for ident, (f, _) in merged.items()}

    devices = []
    for ident, (f, also) in merged.items():
        roles, why = _roles(f)
        devices.append(Device(ident, f.address, f.name, roles, why, also,
                              tuple(sorted(f.macs)), tuple(sorted(f.down_ports))))

    by_chassis: dict[str, set[str]] = defaultdict(set)
    for ident, f in facts.items():
        by_chassis[f.chassis].add(ident)
    for chassis, owners in by_chassis.items():
        if len(owners) > 1:
            findings.append(Finding("duplicate_chassis_id", chassis,
                                    "announced by " + ", ".join(sorted(owners))))

    def resolve(n: Neighbour) -> Port | None:
        owners = by_chassis.get(n.chassis, set())
        if len(owners) != 1:
            return None
        owner = next(iter(owners))
        ports = [p for p, pid in facts[owner].port_ids.items() if pid == n.port_id]
        return (owner, ports[0]) if len(ports) == 1 else None

    # Directed statements by authenticated devices: "on my port P I hear Q".
    heard: dict[Port, set[Port | None]] = defaultdict(set)
    rows: list[tuple[Port, Neighbour, Port | None]] = []
    for ident, f in facts.items():
        for n in f.neighbours:
            here, far = (ident, n.local_port), resolve(n)
            heard[here].add(far)
            rows.append((here, n, far))

    links: set[tuple[Port, Port]] = set()
    claims: list[Claim] = []
    for here, n, far in rows:
        if far is not None and far[0] != here[0] and here in heard.get(far, ()):
            links.add((min(here, far), max(here, far)))
            continue
        owners = by_chassis.get(n.chassis, set())
        known = next(iter(owners)) if len(owners) == 1 else None
        claims.append(Claim(here, n.chassis, n.port_id, n.name, n.capabilities, known))
        where = f"{here[0]} {here[1]}"
        if owners:
            findings.append(Finding(
                "neighbour_claim_contradicted", where,
                f"announces itself as {', '.join(sorted(owners))}, which does "
                "not report this cable"))
        elif {"bridge", "router"} & set(n.capabilities):
            findings.append(Finding(
                "unverified_infrastructure_claim", where,
                f"announces {'+'.join(n.capabilities)} as {n.chassis} but has "
                "not authenticated"))

    # A port with a confirmed link that also hears someone else has a second
    # speaker on the cable. It stays a link; the extra voice is a claim above.
    trunk_ports = {end for link in links for end in link}
    own_macs = {m for f in facts.values() for m in f.macs}

    seen: dict[str, set[Port]] = defaultdict(set)
    behind: dict[Port, set[str]] = defaultdict(set)
    for ident, f in facts.items():
        for mac, port in f.learned:
            here = (ident, port)
            if here in trunk_ports:
                continue
            if mac in own_macs:
                # Either this cable is an unconfirmed link, or a host is using
                # the switch's or gateway's address as its own.
                if mac not in f.macs:
                    findings.append(Finding(
                        "infrastructure_mac_on_unconfirmed_port",
                        f"{ident} {port}", f"{mac} belongs to a known device"))
                continue
            seen[mac].add(here)
            behind[here].add(mac)
    # The owner of a forged address may be knocked off the network by the
    # forgery and never answer, so own_macs alone cannot catch this. What its
    # neighbour still hears it announce can.
    for c in claims:
        for mac in sorted({c.chassis, c.port_id}):
            for port in sorted(seen.get(mac, set()) - {c.port}):
                findings.append(Finding(
                    "announced_address_learned_elsewhere", f"{port[0]} {port[1]}",
                    f"{mac} is announced on {c.port[0]} {c.port[1]}: forged on one "
                    "of the two ports, or an unconfirmed link between them"))
    for port, macs in sorted(behind.items()):
        if len(macs) > 1:
            findings.append(Finding("several_stations_on_one_port", f"{port[0]} {port[1]}",
                                    f"{len(macs)} addresses: an unmanaged switch, a "
                                    "hypervisor, or forged source addresses"))

    ips: dict[str, set[str]] = defaultdict(set)
    holders: dict[str, set[str]] = defaultdict(set)
    resolved: dict[str, set[Port]] = defaultdict(set)
    for ident, f in facts.items():
        for ip, mac, port in f.arp:
            ips[mac].add(ip)
            holders[ip].add(mac)
            if mac not in own_macs:
                here = (ident, port)
                resolved[mac].update({here} - trunk_ports)
    learned = set(seen)
    # A bridge's learned port is closer than the router that resolved the
    # address, so ARP places a host only when no bridge has seen it.
    for mac, ports in resolved.items():
        if mac not in seen:
            seen[mac] = ports
    for ip, macs in sorted(holders.items()):
        if len(macs) > 1:
            findings.append(Finding("address_held_by_several_macs", ip,
                                    ", ".join(sorted(macs))))

    stations = []
    for mac, ports in sorted(seen.items()):
        if len(ports) > 1:
            findings.append(Finding(
                "station_seen_on_several_ports", mac,
                ", ".join(f"{d} {p}" for d, p in sorted(ports))
                + ": moved, forged, or an unconfirmed link in between"))
        stations.append(Station(mac, tuple(sorted(ports)),
                                tuple(sorted(ips[mac], key=ipaddress.IPv4Address)),
                                mac in learned))

    return NetworkModel(
        observed_at, tuple(sorted(devices, key=lambda d: d.id)),
        tuple(Link(a, b) for a, b in sorted(links)),
        tuple(sorted(claims, key=lambda c: (c.port, c.chassis, c.port_id))),
        tuple(stations), tuple(findings),
        tuple(sorted(set(unanswered))), tuple(sorted(set(unusable))),
        tuple(sorted(set(out_of_scope))))


def _safe(label: str) -> str:
    """Port and host labels in the console's report alphabet."""
    text = re.sub(r"[^A-Za-z0-9 ._:/-]", "_", label).strip()[:64].strip()
    return text if text and text[0].isalnum() else "p" + text[:63]


def site_report(model: NetworkModel, source: str, *, valid_for_s: int = 300) -> dict:
    """The version 1 report the Netlab console reads (ADR-073).

    Only supported facts are exported. The format has no field for findings or
    unverified claims, so those stay in the model; exporting a claim as a
    capability would launder it into a role.
    """
    devices = [{"id": _safe(d.id), "capabilities": list(d.roles)} for d in model.devices]
    neighbours = []
    for link in model.links:
        a, b = (tuple(map(_safe, end)) for end in (link.a, link.b))
        neighbours += [[*a, *b], [*b, *a]]
    for s in model.stations:
        ident = "host-" + s.mac
        devices.append({"id": ident, "capabilities": ["station"]})
        if s.located:
            neighbours.append([*map(_safe, s.ports[0]), ident, "nic"])
    return {"version": 1, "source": source,
            "observed_at": int(model.observed_at.timestamp()),
            "valid_for_s": valid_for_s, "devices": devices, "neighbors": neighbours}
