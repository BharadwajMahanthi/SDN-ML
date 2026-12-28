"""Try to make it cry wolf, and try to change the network without a word."""

import copy
import json
import random
from datetime import datetime, timedelta, timezone

import pytest

from annulon.discovery import changes as ch
from annulon.discovery.changes import Inventory, InventoryError, compare
from annulon.discovery.model import Device, Finding, Link, NetworkModel, Station

T0 = datetime(2026, 12, 28, tzinfo=timezone.utc)
SWITCHES = ("core", "f1", "f2")


def mac(n):
    return f"02:00:00:00:{n >> 8:02x}:{n & 255:02x}"


def device(name, down=()):
    n = 200 + SWITCHES.index(name)
    return Device(name, f"10.0.0.{n}", name, ("bridge",), (), (), (mac(n),),
                  tuple(p for d, p in down if d == name))


CABLES = {"f1": Link(("core", "p1"), ("f1", "up")), "f2": Link(("core", "p2"), ("f2", "up"))}
HOSTS = {1: ("f1", "a"), 2: ("f1", "b"), 3: ("f2", "a"), 4: ("core", "x")}

ROUTED = ("srv", "vlan10")                  # router ports: resolved, not learned


def scan(hosts=HOSTS, up=SWITCHES, cables=("f1", "f2"), findings=(), ips=None, extra=(),
         down=()):
    ips = {n: (f"10.0.0.{n}",) for n in hosts} if ips is None else ips
    stations = [Station(mac(n), (where,) if where else (), ips.get(n, ()),
                        bool(where) and where[1] not in ROUTED)
                for n, where in hosts.items()]
    return NetworkModel(
        T0, tuple(device(n, down) for n in up),
        tuple(CABLES[c] for c in cables if c in up and "core" in up), (),
        tuple(sorted([*stations, *extra], key=lambda s: s.mac)), tuple(findings),
        tuple(device(n).address for n in SWITCHES if n not in up))


def without(*gone, down=()):
    return scan({n: p for n, p in HOSTS.items() if n not in gone}, down=down)


def known():
    inventory = Inventory()
    compare(inventory, scan())
    return inventory


def kinds(changes):
    return [c.kind for c in changes]


def test_the_first_scan_is_one_statement_plus_its_findings():
    inventory = Inventory()
    changes = compare(inventory, scan(findings=[Finding("odd", "f1 b", "x")]))
    assert kinds(changes) == ["baseline_recorded", "finding_started"]
    assert "3 devices, 2 cables, 4 hosts" in changes[0].detail


def test_the_same_network_is_silence_however_often():
    inventory = known()
    assert [compare(inventory, scan()) for _ in range(10)] == [[]] * 10


def test_a_new_host_is_reported_once_with_its_place():
    inventory, now = known(), {**HOSTS, 9: ("f2", "b")}
    (change,) = compare(inventory, scan(now))
    assert (change.kind, change.subject) == ("host_appeared", mac(9))
    assert "f2 b" in change.detail and "10.0.0.9" in change.detail
    assert compare(inventory, scan(now)) == []


def test_a_host_that_moves_is_reported_once():
    inventory, now = known(), {**HOSTS, 1: ("f2", "b")}
    (change,) = compare(inventory, scan(now))
    assert change.kind == "host_moved" and change.detail == "from f1 a to f2 b"
    assert compare(inventory, scan(now)) == []


def test_a_silent_switch_is_one_change_not_one_per_host():
    inventory = known()
    # Its hosts, and it, are now seen where the core's cable to it was.
    behind = {**HOSTS, 1: ("core", "p1"), 2: ("core", "p1")}
    itself = Station(mac(201), (("core", "p1"),), ("10.0.0.201",))
    outage = scan(behind, up=("core", "f2"), extra=[itself])
    assert kinds(compare(inventory, outage)) == ["device_unreachable"]
    assert all(compare(inventory, outage) == [] for _ in range(6))
    assert kinds(compare(inventory, scan())) == ["device_returned"]


def test_a_switch_that_returns_before_its_cable_is_reported_moves_nobody():
    inventory = known()
    compare(inventory, scan({3: HOSTS[3], 4: HOSTS[4]}, up=("core", "f2")))
    # Rebooted: it answers, has learned nothing, and has not announced itself.
    behind = {**HOSTS, 1: ("core", "p1"), 2: ("core", "p1")}
    assert kinds(compare(inventory, scan(behind, cables=("f2",)))) == ["device_returned"]
    assert compare(inventory, scan()) == []


def test_a_cable_must_stay_missing_between_two_answering_devices():
    inventory, without = known(), scan(cables=("f2",))
    assert compare(inventory, without) == []
    (lost,) = compare(inventory, without)
    assert lost.kind == "cable_lost" and "core p1 -- f1 up" in lost.subject
    assert compare(inventory, without) == [] and compare(inventory, without) == []
    assert kinds(compare(inventory, scan())) == ["cable_returned"]


def test_a_host_on_a_port_whose_cable_is_lost_is_seen():
    inventory = known()
    now = {**HOSTS, 9: ("core", "p1")}
    # While it may still be a cable, a newcomer there is reported without a place.
    assert "unknown port" in compare(inventory, scan(now, cables=("f2",)))[0].detail
    inventory = known()
    moved = {**HOSTS, 4: ("core", "p1")}
    assert compare(inventory, scan(moved, cables=("f2",))) == []
    assert kinds(compare(inventory, scan(moved, cables=("f2",)))) == ["cable_lost", "host_moved"]


def test_a_quiet_network_is_not_news():
    # A switch forgets an idle host in minutes. Overnight that is every host.
    inventory = known()
    assert all(compare(inventory, without(*HOSTS)) == [] for _ in range(10))
    assert compare(inventory, scan()) == []


def test_a_host_is_disconnected_when_its_port_stays_down():
    inventory, dead = known(), without(1, down=[("f1", "a")])
    reported = [compare(inventory, dead) for _ in range(5)]
    assert [kinds(r) for r in reported] == [[], ["host_disconnected"], [], [], []]
    assert reported[1][0].subject == mac(1) and "port down: f1 a" in reported[1][0].detail
    # The port coming up without the host is not its return, nor a second loss.
    assert compare(inventory, without(1)) == []
    assert compare(inventory, dead) == [] and compare(inventory, dead) == []
    (back,) = compare(inventory, scan())
    assert back.kind == "host_returned" and back.detail == "on f1 a"


def test_a_restart_or_somebody_elses_dead_port_is_not_a_disconnection():
    inventory, dead = known(), without(1, down=[("f1", "a")])
    for _ in range(4):
        assert compare(inventory, dead) == [] and compare(inventory, without(1)) == []
    for _ in range(4):
        assert compare(inventory, without(1, down=[("f1", "b"), ("f2", "a")])) == []


def test_a_routers_memory_neither_moves_a_host_nor_keeps_it_plugged_in():
    # The switch has forgotten host 1; a routed interface still lists it.
    inventory, stale = known(), {**HOSTS, 1: ("core", "vlan10")}
    assert all(compare(inventory, scan(stale)) == [] for _ in range(5))
    assert inventory.stations[mac(1)].port == ["f1", "a"]
    assert compare(inventory, scan(stale, down=[("f1", "a")])) == []
    (gone,) = compare(inventory, scan(stale, down=[("f1", "a")]))
    assert gone.kind == "host_disconnected"
    assert compare(inventory, scan(stale)) == []
    assert kinds(compare(inventory, scan())) == ["host_returned"]


def test_a_host_first_known_from_a_router_is_placed_by_the_switch_without_a_move():
    inventory = Inventory()
    compare(inventory, scan({**HOSTS, 1: ("core", "vlan10")}))
    assert compare(inventory, scan({**HOSTS, 1: ("core", "srv")})) == []
    assert compare(inventory, scan()) == []
    assert kinds(compare(inventory, scan({**HOSTS, 1: ("f2", "b")}))) == ["host_moved"]


def test_only_a_switch_can_miss_a_host():
    # Found on REF-VM. A router forgets whom it has not spoken to, and a host that
    # was never placed has no switch that could notice its absence.
    extra, inventory = {**HOSTS, 7: ("core", "srv"), 8: None}, Inventory()
    compare(inventory, scan(extra))
    for _ in range(5):
        assert compare(inventory, scan(down=[("core", "srv")])) == []
    assert compare(inventory, scan(extra)) == []


def test_returning_at_exactly_the_threshold_is_reported():
    inventory = known()
    for _ in range(ch.UNPLUGGED_AFTER):
        compare(inventory, without(1, down=[("f1", "a")]))
    assert kinds(compare(inventory, scan())) == ["host_returned"]
    inventory = known()
    for _ in range(ch.LINK_LOST_AFTER):
        compare(inventory, scan(cables=("f2",)))
    assert kinds(compare(inventory, scan())) == ["cable_returned"]


def test_a_crowd_on_one_port_is_one_line_whatever_it_does():
    crowd = {n: ("f1", "b") for n in range(1000, 1009)}
    inventory = known()
    compare(inventory, scan({**HOSTS, **crowd}, ips={}))
    dead = scan({n: p for n, p in HOSTS.items() if n != 2}, ips={}, down=[("f1", "b")])
    moved = {n: ("f2", "b") for n in crowd}
    assert compare(inventory, dead) == []
    (gone,) = compare(inventory, dead)
    assert gone.kind == "many_hosts_disconnected" and "forged" not in gone.detail
    assert sorted(kinds(compare(inventory, scan({**HOSTS, **moved}, ips={})))) == [
        "host_returned", "many_hosts_moved", "many_hosts_returned"]


def test_a_finding_that_starts_during_an_outage_is_reported_once():
    inventory, bad = known(), [Finding("odd", "f2 a", "x")]
    dark = {"hosts": {3: HOSTS[3], 4: HOSTS[4]}, "up": ("core", "f2")}
    compare(inventory, scan(**dark))
    assert kinds(compare(inventory, scan(**dark, findings=bad))) == ["finding_started"]
    assert compare(inventory, scan(**dark, findings=bad)) == []


def test_an_unreadable_switch_is_described_as_such():
    s = scan({3: HOSTS[3], 4: HOSTS[4]}, up=("core", "f2"))
    unreadable = NetworkModel(T0, s.devices, s.links, (), s.stations, (), (), s.unanswered)
    assert "does not answer" in compare(known(), s)[0].detail
    assert "unreadably" in compare(known(), unreadable)[0].detail


def test_a_failed_scan_changes_nothing():
    inventory = known()
    before = copy.deepcopy(inventory)
    assert kinds(compare(inventory, NetworkModel(T0, (), (), (), (), ()))) == ["scan_failed"]
    assert inventory == before
    fresh = Inventory()
    compare(fresh, NetworkModel(T0, (), (), (), (), ()))
    assert kinds(compare(fresh, scan())) == ["baseline_recorded"]


def test_a_port_that_gets_its_name_later_is_not_a_move():
    inventory = known()
    compare(inventory, scan({**HOSTS, 9: ("f2", "bridge-port-4")}))
    assert compare(inventory, scan({**HOSTS, 9: ("f2", "p4")})) == []
    # A move onto an unnamed port is reported once the name is known.
    assert compare(inventory, scan({**HOSTS, 9: ("f2", "bridge-port-5")})) == []
    assert kinds(compare(inventory, scan({**HOSTS, 9: ("f2", "p5")}))) == ["host_moved"]
    # Another switch's unnamed port is another place whatever it is called.
    assert kinds(compare(inventory, scan({**HOSTS, 9: ("f1", "bridge-port-5")}))) == ["host_moved"]


def test_taking_an_address_is_reported_once():
    inventory = known()
    ips = {2: ("10.0.0.2",), 3: ("10.0.0.3", "10.0.0.1"), 4: ("10.0.0.4",)}
    (change,) = compare(inventory, scan(ips=ips))
    assert (change.kind, change.subject) == ("address_taken_over", "10.0.0.1")
    assert mac(1) in change.detail and "f2 a" in change.detail
    assert compare(inventory, scan(ips=ips)) == []


def test_taking_an_address_back_is_also_reported():
    inventory = known()
    compare(inventory, scan(ips={3: ("10.0.0.3", "10.0.0.1")}))
    (change,) = compare(inventory, scan(ips={1: ("10.0.0.1",), 3: ("10.0.0.3",)}))
    assert change.kind == "address_taken_over" and f"was {mac(3)}" in change.detail


def test_taking_a_switchs_address_is_reported_once():
    inventory = known()
    ips = {3: ("10.0.0.3", "10.0.0.200")}
    (change,) = compare(inventory, scan(ips=ips))
    assert change.kind == "address_taken_over" and "core (still answering)" in change.detail
    assert compare(inventory, scan(ips=ips)) == []


def test_two_tables_that_disagree_do_not_alternate_forever():
    inventory = known()
    ips = {1: ("10.0.0.1",), 3: ("10.0.0.3", "10.0.0.1")}
    assert all(compare(inventory, scan(ips=ips)) == [] for _ in range(4))


def test_findings_start_once_and_clear_only_when_everyone_answers():
    inventory, bad = known(), [Finding("odd", "f1 b", "x")]
    assert kinds(compare(inventory, scan(findings=bad))) == ["finding_started"]
    assert compare(inventory, scan(findings=bad)) == []
    dark = scan({3: HOSTS[3], 4: HOSTS[4]}, up=("core", "f2"))
    assert kinds(compare(inventory, dark)) == ["device_unreachable"]
    assert kinds(compare(inventory, scan(findings=bad))) == ["device_returned"]
    assert kinds(compare(inventory, scan())) == ["finding_cleared"]


def test_a_shared_port_is_not_cleared_because_one_machine_is_quiet():
    # Found on REF-VM: it cleared when a quiet address was forgotten, and would
    # have started again each time that machine spoke.
    inventory = known()
    crowd = [Finding("several_stations_on_one_port", "f1 b", "2 addresses")]
    assert kinds(compare(inventory, scan(findings=crowd))) == ["finding_started"]
    for _ in range(3):
        assert compare(inventory, scan(down=[("f2", "b")])) == []
        assert compare(inventory, scan(findings=crowd)) == []
    assert kinds(compare(inventory, scan(down=[("f1", "b")]))) == ["finding_cleared"]
    assert compare(inventory, scan()) == []
    assert kinds(compare(inventory, scan(findings=crowd))) == ["finding_started"]


def test_a_new_switch_and_its_cable_are_reported():
    inventory = Inventory()
    compare(inventory, scan({4: HOSTS[4]}, up=("core", "f1"), cables=("f1",)))
    changes = compare(inventory, scan({4: HOSTS[4]}))
    assert kinds(changes) == ["device_appeared", "cable_appeared"]
    assert changes[0].detail == "bridge at 10.0.0.202"


def test_a_host_first_seen_behind_an_unknown_switch_is_placed_without_a_move():
    inventory = Inventory()
    compare(inventory, scan({1: ("core", "p1")}, up=("core", "f2"), cables=("f2",)))
    changes = compare(inventory, scan({1: HOSTS[1]}))
    assert "host_moved" not in kinds(changes)
    assert inventory.stations[mac(1)].port == ["f1", "a"]


def test_forged_addresses_are_one_line_and_bounded_memory(monkeypatch):
    monkeypatch.setattr(ch, "MAX_STATIONS", 50)
    inventory = known()
    flood = {**HOSTS, **{n: ("f1", "b") for n in range(1000, 1300)}}
    changes = compare(inventory, scan(flood, ips={}))
    assert sorted(kinds(changes)) == ["inventory_full", "many_hosts_appeared"]
    assert len(inventory.stations) == 50
    assert compare(inventory, scan(flood, ips={})) == []
    # Real hosts keep their places, and silent forgeries make room again.
    for _ in range(3):
        compare(inventory, scan())
    assert kinds(compare(inventory, scan({**HOSTS, 9: ("f2", "b")}))) == ["host_appeared"]
    assert {mac(n) for n in HOSTS} <= set(inventory.stations)


def test_a_host_missing_only_briefly_is_not_forgotten_to_make_room(monkeypatch):
    monkeypatch.setattr(ch, "MAX_STATIONS", len(HOSTS))
    inventory = known()
    now = {9: ("f2", "b"), **{n: p for n, p in HOSTS.items() if n != 1}}
    assert kinds(compare(inventory, scan(now))) == ["inventory_full"]
    assert mac(1) in inventory.stations


@pytest.mark.parametrize("count,kind", [(8, "host_appeared"), (9, "many_hosts_appeared")])
def test_the_burst_boundary(count, kind):
    new = {n: ("f1", "b") for n in range(1000, 1000 + count)}
    assert set(kinds(compare(known(), scan({**HOSTS, **new}, ips={})))) == {kind}


def test_the_inventory_survives_being_saved():
    inventory = known()
    compare(inventory, scan({n: p for n, p in HOSTS.items() if n != 1}, cables=("f2",)))
    again = Inventory.load(inventory.dump())
    assert again == inventory
    for later in (scan(cables=("f2",)), scan({3: ("f1", "a")}), scan()):
        assert compare(again, later) == compare(inventory, later)


@pytest.mark.parametrize("damage", [
    lambda d: d.update(schema=2), lambda d: d.pop("links"), lambda d: d.update(more=1),
    lambda d: d.update(devices={}), lambda d: d.update(devices=[]),
    lambda d: d["stations"].update(x={}), lambda d: d["devices"].pop("f1"),
    lambda d: d["links"].update({"not json": 0}),
    lambda d: d.update(findings=[1]),
])
def test_a_damaged_inventory_is_refused(damage):
    doc = json.loads(known().dump())
    damage(doc)
    with pytest.raises(InventoryError):
        Inventory.load(json.dumps(doc))
    for text in ("", "[]", "null", known().dump()[:-9]):
        with pytest.raises(InventoryError):
            Inventory.load(text)


def test_random_outages_of_a_still_network_never_invent_a_host_change():
    """Nothing moves. Switches and announcements come and go at random."""
    rng = random.Random(72)
    for _ in range(200):
        inventory = known()
        for _ in range(12):
            up = ("core", *(s for s in ("f1", "f2") if rng.random() < 0.6))
            cables = tuple(c for c in ("f1", "f2") if rng.random() < 0.9)
            hosts = {n: (w if w[0] in up else ("core", "p" + w[0][1])) for n, w in HOSTS.items()}
            changes = compare(inventory, scan(hosts, up=up, cables=cables))
            allowed = {"device_unreachable", "device_returned", "cable_lost", "cable_returned"}
            assert set(kinds(changes)) <= allowed, (up, cables, changes)


def test_time_is_the_scans_own():
    later = NetworkModel(T0 + timedelta(hours=1), scan().devices, (), (),
                         (Station(mac(77), (("f1", "z"),), ()),), ())
    assert compare(known(), later)[0].at == "2026-12-28T01:00:00+00:00"
