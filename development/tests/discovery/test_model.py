"""An unauthenticated announcement must not be able to change the map."""

from datetime import datetime, timezone

import pytest

from annulon.discovery.crawl import (
    BRIDGE_PORT_IFINDEX, FDB_PORT, FDB_STATUS, IF_NAME, collect, crawl,
)
from annulon.discovery.model import DeviceFacts, Neighbour, build_model, site_report
from annulon.discovery.scope import Scope, ScopeError
from annulon.discovery.snmp import SnmpError, Unanswered

NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)


def mac(n):
    return f"02:00:00:00:00:{n:02x}"


def hears(port, who, their_port, **kw):
    return Neighbour(port, f"chassis-{who}", f"{who}/{their_port}", **kw)


def switch(name, n, learned=(), neighbours=(), ports=("up", "p1", "p2"), **kw):
    return DeviceFacts(
        address=f"10.0.0.{n}", name=name, chassis=f"chassis-{name}",
        port_ids={p: f"{name}/{p}" for p in ports}, macs=frozenset({mac(n)}),
        networks=(f"10.0.0.{n}/24",), bridge_ports=frozenset(ports),
        learned=tuple(learned), neighbours=tuple(neighbours), **kw)


def pair(a_extra=(), b_extra=(), a_learned=(), b_learned=()):
    """core p1 -- up floor, each reporting the other, one PC behind floor p1."""
    return [
        switch("core", 1, [(mac(50), "p1"), *a_learned],
               [hears("p1", "floor", "up"), *a_extra]),
        switch("floor", 2, [(mac(50), "p1"), *b_learned],
               [hears("up", "core", "p1"), *b_extra]),
    ]


def kinds(model):
    return {f.kind for f in model.findings}


def test_reciprocal_reports_make_one_link_and_locate_the_host():
    model = build_model(pair(), NOW)
    assert [(k.a, k.b) for k in model.links] == [(("core", "p1"), ("floor", "up"))]
    (pc,) = model.stations
    assert pc.ports == (("floor", "p1"),) and not model.findings
    assert {d.id: d.roles for d in model.devices} == {"core": ("bridge",), "floor": ("bridge",)}


def test_one_sided_report_is_not_a_link():
    core, floor = pair()
    floor = switch("floor", 2, floor.learned)
    model = build_model([core, floor], NOW)
    assert not model.links and "neighbour_claim_contradicted" in kinds(model)


def test_a_host_claiming_to_be_a_switch_stays_a_claim():
    liar = Neighbour("p2", mac(66), mac(66), "core-2", ("bridge", "router"))
    model = build_model(pair(b_extra=[liar], b_learned=[(mac(66), "p2")]), NOW)
    assert {d.id for d in model.devices} == {"core", "floor"}
    assert len(model.links) == 1
    assert "unverified_infrastructure_claim" in kinds(model)
    assert (("floor", "p2"),) in [s.ports for s in model.stations]
    exported = site_report(model, "t")
    assert {"id": "host-" + mac(66), "capabilities": ["station"]} in exported["devices"]
    assert "core-2" not in str(exported)


@pytest.mark.parametrize("their_port", ["p1", "p2"])
def test_impersonating_the_core_neither_adds_nor_breaks_a_link(their_port):
    liar = hears("p2", "core", their_port)
    honest = build_model(pair(), NOW)
    model = build_model(pair(b_extra=[liar], b_learned=[(mac(66), "p2")]), NOW)
    assert model.links == honest.links
    assert "neighbour_claim_contradicted" in kinds(model)
    assert (("floor", "p2"),) in [s.ports for s in model.stations]


def test_two_colluding_hosts_cannot_fabricate_a_link_through_reports():
    # Each impersonates the port the other sits on, so both reports agree.
    # Only LLDP relayed between two access ports does this, and it does
    # produce a link: the limit of what reciprocity proves (docs/DISCOVERY.md).
    core, floor = pair(a_extra=[hears("p2", "floor", "p2")],
                       b_extra=[hears("p2", "core", "p2")])
    assert len(build_model([core, floor], NOW).links) == 2


def test_a_host_using_infrastructure_or_duplicate_addresses_is_reported():
    model = build_model(pair(b_learned=[(mac(1), "p2")]), NOW)
    assert "infrastructure_mac_on_unconfirmed_port" in kinds(model)
    model = build_model(pair(a_learned=[(mac(50), "p2")]), NOW)
    assert "station_seen_on_several_ports" in kinds(model)
    assert not model.stations[0].located
    router = DeviceFacts("10.0.0.9", "gw", "chassis-gw", macs=frozenset({mac(9)}),
                         arp=(("10.0.0.5", mac(5), "e0"), ("10.0.0.5", mac(6), "e0")))
    assert "address_held_by_several_macs" in kinds(build_model([router], NOW))


def test_forging_a_device_that_the_forgery_silenced_is_still_reported():
    # Found on REF-VM: the gateway stopped answering, so its address was not
    # known to be infrastructure. The core still hears it announce.
    gateway = Neighbour("p2", mac(9), mac(10), "gw", ("router",))
    def subjects(a_learned, b_learned):
        model = build_model(pair(a_extra=[gateway], a_learned=a_learned,
                                 b_learned=b_learned), NOW)
        return [f.subject for f in model.findings
                if f.kind == "announced_address_learned_elsewhere"]
    assert subjects([(mac(10), "p1")], [(mac(10), "p2")]) == ["floor p2"]
    assert subjects([(mac(10), "p2")], []) == []          # honest: same port


def test_arp_places_a_host_only_when_no_bridge_has_learned_it():
    router = DeviceFacts("10.0.0.9", "gw", "chassis-gw", macs=frozenset({mac(9)}),
                         arp=(("10.0.0.50", mac(50), "e0"), ("10.0.1.7", mac(7), "e1")))
    found = {s.mac: s for s in build_model([*pair(), router], NOW).stations}
    assert found[mac(50)].ports == (("floor", "p1"),)
    assert found[mac(50)].addresses == ("10.0.0.50",)
    assert found[mac(7)].ports == (("gw", "e1"),)


@pytest.mark.parametrize("forwards,networks,roles", [
    (True, ("10.0.0.1/24", "10.0.1.1/24"), ("router",)),
    (False, ("10.0.0.1/24", "10.0.1.1/24"), ()),     # merely multihomed
    (True, ("10.0.0.1/24", "10.0.0.2/24"), ()),      # one network, two addresses
    (True, ("10.0.0.1/24",), ()),
])
def test_a_router_must_forward_between_networks(forwards, networks, roles):
    f = DeviceFacts("10.0.0.1", "x", "c", forwards_ip=forwards, networks=networks,
                    macs=frozenset({mac(1)}))
    assert build_model([f], NOW).devices[0].roles == roles


def test_a_bridge_that_has_learned_nothing_is_unknown():
    assert build_model([switch("idle", 1)], NOW).devices[0].roles == ()


def test_a_relayed_answer_and_shared_names_are_not_new_devices():
    core = switch("core", 1)
    relayed = DeviceFacts(**{**core.__dict__, "address": "10.0.0.77"})
    model = build_model([core, relayed], NOW)
    assert len(model.devices) == 1 and "address_answers_as_another_device" in kinds(model)
    twins = build_model([switch("core", 1), switch("core", 2)], NOW)
    assert {d.id for d in twins.devices} == {"device-10.0.0.1", "device-10.0.0.2"}
    assert "duplicate_chassis_id" in kinds(twins)


def test_only_permitted_addresses_are_ever_walked():
    asked = []

    class Recorder:
        def walk(self, address, base):
            asked.append(address)
            if address != "10.0.0.1":
                raise Unanswered
            # One neighbour advertising one address inside and one outside.
            if base.endswith("4.1.1"):
                return {(4, 0, 1, 1): 4, (5, 0, 1, 1): bytes(6)}
            if base.endswith("4.2.1.3"):
                return {(0, 1, 1, 1, 4, 10, 0, 0, 9): 2, (0, 1, 1, 1, 4, 10, 0, 9, 9): 2}
            return {}

    scope = Scope.parse(["10.0.0.0/24"])
    model = crawl(Recorder(), scope, ["10.0.0.1"], NOW)
    assert set(asked) == {"10.0.0.1", "10.0.0.9"}
    assert model.out_of_scope == ("10.0.9.9",) and model.unanswered == ("10.0.0.9",)
    asked.clear()
    with pytest.raises(ScopeError):
        crawl(Recorder(), scope, ["10.0.0.1", "10.0.9.9"], NOW)
    assert not asked


def test_an_address_on_a_port_without_a_name_yet_is_kept():
    # Found on REF-VM: snmpd's interface table lagged a newly attached port,
    # and the host that had just plugged in was dropped from the map.
    known, fresh, own = ((2, 0, 0, 0, 0, n) for n in (1, 2, 3))
    tables = {
        IF_NAME: {(7,): b"p1"}, BRIDGE_PORT_IFINDEX: {(1,): 7, (2,): 8},
        FDB_PORT: {known: 1, fresh: 2, own: 1},
        FDB_STATUS: {known: 3, fresh: 3, own: 4},          # 4 = the bridge itself
    }

    class Agent:
        def walk(self, address, base):
            return tables.get(base, {})

    facts = collect(Agent(), "10.0.0.1")
    assert dict(facts.learned) == {mac(1): "p1", mac(2): "bridge-port-2"}
    assert facts.bridge_ports == {"p1", "bridge-port-2"}


@pytest.mark.parametrize("error,field", [(Unanswered, "unanswered"), (SnmpError, "unusable")])
def test_silence_and_an_unreadable_answer_are_different_facts(error, field):
    class Failing:
        def walk(self, address, base):
            raise error("x")

    model = crawl(Failing(), Scope.parse(["10.0.0.0/24"]), ["10.0.0.1"], NOW)
    assert getattr(model, field) == ("10.0.0.1",) and not model.devices
    assert {len(model.unanswered), len(model.unusable)} == {0, 1}


def test_a_station_says_whether_a_switch_learned_it_or_a_router_resolved_it():
    sw = DeviceFacts("10.0.0.1", "sw", "02:00:00:00:01:00", bridge_ports=frozenset({"p1"}),
                     down_ports=frozenset({"p9"}), learned=(("02:00:00:00:00:05", "p1"),),
                     arp=(("10.0.0.5", "02:00:00:00:00:05", "vlan10"),
                          ("10.0.0.6", "02:00:00:00:00:06", "vlan10")))
    model = build_model([sw], datetime(2026, 12, 28, tzinfo=timezone.utc))
    assert [(s.ports, s.learned) for s in model.stations] == [
        ((("sw", "p1"),), True), ((("sw", "vlan10"),), False)]
    assert model.devices[0].down_ports == ("p9",)
