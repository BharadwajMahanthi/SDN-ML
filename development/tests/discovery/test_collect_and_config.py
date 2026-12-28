"""Decode two complete agents, with hostile rows mixed into every table."""

import json
import os

import pytest

from annulon.discovery import crawl as c
from annulon.discovery.model import DeviceFacts, build_model, site_report
from annulon.discovery.scope import Scope, ScopeError
from annulon.discovery.snmp import SnmpClient, SnmpError, Unanswered, parse_walk

SCOPE = Scope.parse(["10.0.0.0/24"])


def raw(n):
    return bytes((2, 0, 0, 0, 0, n))


def text(n):
    return raw(n).hex(":")


def agent(name, n, ip, peer, peer_ip, forwarding=2):
    """if 5 (lldp port 1, id = MAC) goes to the peer; if 6 (id = name) has a PC."""
    a, b = raw(n), raw(n + 1)
    address = tuple(map(int, ip.split(".")))
    host = raw(90 + n)
    return {
        c.SYS_NAME: {(0,): name.encode()},
        c.IF_NAME: {(5,): b"e5", (6,): b"e6", (6, 1): b"nested"},
        c.IF_MAC: {(5,): a, (6,): b, (7,): b"", (6, 1): raw(77)},
        c.IF_OPER_STATUS: {(5,): 1, (6,): 2, (7,): 4, (5, 1): 2},
        c.IP_ADDR_IFINDEX: {address: 5, (127, 0, 0, 1): 1, (10, 9): 5, (10, 8, 0, 1): 5,
                            (10, 7, 0, 1): 5},
        c.IP_ADDR_MASK: {address: "255.255.255.0", (127, 0, 0, 1): "255.0.0.0",
                         (10, 9): "255.255.255.0", (10, 8, 0, 1): 24,
                         (10, 7, 0, 1): "255.0.255.0"},
        c.IP_FORWARDING: {(0,): forwarding},
        c.ARP_MAC: {(5, 10, 0, 0, 255): host, (9, 10, 0, 0, 60): host,
                    (5, 10, 0, 0, 256): host, (5, 10, 0, 0): host,
                    (5, 10, 0, 0, 61): b"\xff" * 6, (5, 10, 0, 0, 62): bytes(6),
                    (5, 10, 0, 0, 63): b"short"},
        c.BRIDGE_PORT_IFINDEX: {(1,): 5, (2,): 6, (2, 2): 6},
        c.FDB_PORT: {tuple(host): 2, tuple(raw(255)): 2, (256, 0, 0, 0, 0, 1): 2,
                     (1, 0, 0, 0, 0, 1): 2, tuple(raw(80)): 2, tuple(raw(81)): 2,
                     (2, 0, 0, 0, 1): 2},
        c.FDB_STATUS: {tuple(host): 3, tuple(raw(255)): 3, (256, 0, 0, 0, 0, 1): 3,
                       (1, 0, 0, 0, 0, 1): 3, tuple(raw(80)): 4, (2, 0, 0, 0, 1): 3},
        c.LLDP_LOCAL: {(1, 0): 4, (2, 0): a, (3, 0): name.encode(),
                       (7, 1, 2, 1): 3, (7, 1, 3, 1): a, (7, 1, 4, 1): b"text",
                       (7, 1, 2, 2): 5, (7, 1, 3, 2): b"e6", (7, 1, 4, 2): b"text",
                       (7, 1, 2, 3): 7, (7, 1, 3, 3): b"x", (7, 1, 4, 3): b"nowhere",
                       (7, 1, 2): 9, (8, 1, 2, 4): 9},
        c.LLDP_REMOTE: {(4, 0, 1, 1): 4, (5, 0, 1, 1): raw(peer), (6, 0, 1, 1): 3,
                        (7, 0, 1, 1): raw(peer), (9, 0, 1, 1): b"peer",
                        (12, 0, 1, 1): b"\x28", (4, 0, 1): 4},
        c.LLDP_REMOTE_ADDR: {(0, 1, 1, 1, 4, *map(int, peer_ip.split("."))): 2,
                             (0, 1, 1, 1, 4, 10, 0, 0, 256): 2,
                             (0, 1, 1, 2, 4, 10, 0, 0, 40): 2,
                             (0, 1, 1, 1, 4, 10, 0, 0): 2},
    }


class Network:
    def __init__(self, **agents):
        self.agents, self.asked = {k: v for k, v in agents.items()}, []

    def walk(self, address, base):
        self.asked.append(address)
        assert len(self.asked) < 200, "the crawl does not terminate"
        if address not in self.agents:
            raise Unanswered
        return self.agents[address].get(base, {})


def two():
    return Network(**{"10.0.0.1": agent("core", 1, "10.0.0.1", 11, "10.0.0.2"),
                      "10.0.0.2": agent("floor", 11, "10.0.0.2", 1, "10.0.0.1")})


def test_every_field_of_one_agent():
    f = c.collect(two(), "10.0.0.1")
    assert (f.name, f.chassis, f.forwards_ip) == ("core", text(1), False)
    assert f.networks == ("10.0.0.1/24",)
    assert f.macs == {text(1), text(2)}
    assert f.arp == (("10.0.0.255", text(91), "e5"), ("10.0.0.60", text(91), "if9"))
    assert f.bridge_ports == {"e5", "e6"} and f.down_ports == {"e6"}
    assert f.learned == ((text(91), "e6"), (text(255), "e6"))
    assert f.port_ids == {"e5": text(1), "e6": "5:" + b"e6".hex(), "lldp3": "7:78"}
    (n,) = f.neighbours
    assert (n.local_port, n.chassis, n.port_id, n.name) == ("e5", text(11), text(11), "peer")
    assert n.capabilities == ("bridge", "router") and n.addresses == ("10.0.0.2",)


def test_two_agents_found_from_one_seed_and_linked():
    network = two()
    model = c.crawl(network, SCOPE, ["10.0.0.1"])
    assert [(k.a, k.b) for k in model.links] == [(("core", "e5"), ("floor", "e5"))]
    assert set(network.asked) == {"10.0.0.1", "10.0.0.2"}
    assert model.observed_at.tzinfo is not None


def test_repeated_interface_names_do_not_merge_ports():
    tables = agent("x", 1, "10.0.0.1", 11, "10.0.0.2")
    tables[c.IF_NAME] = {(5,): b"same", (6,): b"same"}
    f = c.collect(Network(**{"10.0.0.1": tables}), "10.0.0.1")
    assert f.bridge_ports == {"if5", "if6"}


def test_an_id_of_another_kind_never_equals_a_mac():
    assert c._identifier(4, 4, raw(1)) == text(1)
    assert c._identifier(7, 4, raw(1)) == "7:" + raw(1).hex()
    assert c._identifier(4, 4, b"abc") == "4:616263"


def test_a_mac_is_exactly_six_octets_and_addresses_reach_255():
    assert c._mac(b"\x02abc") == "" and c._mac("abcdef") == ""
    tables = agent("x", 1, "10.0.0.1", 11, "10.0.0.255")
    (n,) = c.collect(Network(**{"10.0.0.1": tables}), "10.0.0.1").neighbours
    assert n.addresses == ("10.0.0.255",)


def test_only_forwarding_value_one_means_forwarding():
    for value, expected in ((1, True), (2, False), (b"\x01", False)):
        tables = agent("x", 1, "10.0.0.1", 11, "10.0.0.2", forwarding=value)
        assert c.collect(Network(**{"10.0.0.1": tables}), "10.0.0.1").forwards_ip is expected


def test_the_crawl_is_bounded(monkeypatch):
    monkeypatch.setattr(c, "MAX_DEVICES", 1)
    network = two()
    c.crawl(network, SCOPE, ["10.0.0.1"])
    assert set(network.asked) == {"10.0.0.1"}


GOOD = {"source": "lab", "scope": ["10.0.0.0/24"], "seeds": ["10.0.0.1"], "user": "reader",
        "auth_secret": "a" * 20, "priv_secret": "b" * 20}


def write(tmp_path, doc, mode=0o600):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(doc))
    path.chmod(mode)
    return path


def test_a_good_configuration_loads(tmp_path):
    scope, seeds, credential, source = c._load(write(tmp_path, GOOD))
    assert (scope, seeds, credential.user, source) == (SCOPE, ["10.0.0.1"], "reader", "lab")


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o644])
def test_a_configuration_others_can_touch_is_refused(tmp_path, mode):
    with pytest.raises(ValueError, match="0600"):
        c._load(write(tmp_path, GOOD, mode))


def test_a_configuration_owned_by_someone_else_or_linked_is_refused(tmp_path, monkeypatch):
    path = write(tmp_path, GOOD)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(OSError):
        c._load(link)
    uid = os.geteuid()
    monkeypatch.setattr(c.os, "geteuid", lambda: uid + 1)
    with pytest.raises(ValueError, match="0600"):
        c._load(path)


@pytest.mark.parametrize("doc", [
    [], {**GOOD, "extra": 1}, {k: v for k, v in GOOD.items() if k != "scope"},
    {**GOOD, "seeds": []}, {**GOOD, "seeds": "10.0.0.1"}, {**GOOD, "seeds": ["10.0.0.1"] * 1025},
])
def test_malformed_configurations_are_refused(tmp_path, doc):
    with pytest.raises(ValueError, match="fields|seed"):
        c._load(write(tmp_path, doc))


def test_the_command_reports_failure_without_the_secret(tmp_path, capsys):
    path = write(tmp_path, {**GOOD, "auth_secret": "tooshort"})
    assert c.main(["--config", str(path)]) == 2
    assert "tooshort" not in capsys.readouterr().err


def test_boundaries_of_scope_and_secrets():
    assert Scope.parse(["10.1.0.0/16"]).permits("10.1.2.3")
    pair = Scope.parse(["10.0.0.0/31"])
    assert pair.permits("10.0.0.0") and pair.permits("10.0.0.1")
    for user in ("", "-u", "a b", "x\ny", None, "a" * 33):
        with pytest.raises(ValueError, match="user"):
            c.Credential(user, "a" * 20, "b" * 20)


def test_each_value_kind_and_its_malformed_form():
    base = "1.3"
    rows = ".1.3.1 = OID: .1.3.6\n.1.3.2 = 4711\n.1.3.3 = STRING: \"\"\n.1.3.4 = STRING: \n"
    assert parse_walk(rows, base) == {(1,): ".1.3.6", (2,): 4711, (3,): b"", (4,): b""}
    for bad in (".1.3.1 = IpAddress: 10.0.0\n", ".1.3.1 = nonsense\n", ".1.3.1 = STRING: x\n",
                ".1.3.1 INTEGER: 1\n", "61 62\n"):
        with pytest.raises(SnmpError):
            parse_walk(bad, base)


def test_a_missing_tool_is_an_error(monkeypatch):
    monkeypatch.setattr("annulon.discovery.snmp.shutil.which", lambda _, path=None: None)
    with pytest.raises(SnmpError, match="needs net-snmp"):
        SnmpClient(c.Credential("reader", "a" * 20, "b" * 20))


def facts(ip, name, n, **kw):
    return DeviceFacts(ip, name, f"c{n}", macs=frozenset({text(n)}), **kw)


def test_model_boundaries():
    now = c.datetime.now(c.timezone.utc)
    two_ports = facts("10.0.0.1", "s", 1, bridge_ports=frozenset({"a", "b"}),
                      learned=((text(9), "a"), (text(8), "b"), (text(8), "a")))
    model = build_model([two_ports], now)
    assert model.devices[0].roles == ("bridge",) and "learned" in model.devices[0].evidence[0]
    subjects = {(f.kind, f.subject) for f in model.findings}
    assert ("several_stations_on_one_port", "s a") in subjects
    assert ("several_stations_on_one_port", "s b") not in subjects
    # A host seen in two places is listed, but no cable is drawn for it.
    report = site_report(model, "t")
    assert [r[2] for r in report["neighbors"]] == ["host-" + text(9)]
    arp = facts("10.0.0.1", "gw", 1, arp=(("10.0.0.7", text(7), "e"),))
    assert not build_model([arp], now).findings


def test_a_device_named_like_another_devices_fallback_keeps_its_own_entry():
    now = c.datetime.now(c.timezone.utc)
    answers = [facts("10.0.0.1", "device-10.0.0.2", 1), facts("10.0.0.2", "bad name!", 2)]
    assert len(build_model(answers, now).devices) == 2


def test_port_names_are_exported_in_the_report_alphabet():
    now = c.datetime.now(c.timezone.utc)
    sw = facts("10.0.0.1", "s", 1, bridge_ports=frozenset({"<b>", "-x", ""}),
               learned=((text(9), "<b>"), (text(8), "-x"), (text(7), "")))
    labels = {r[1] for r in site_report(build_model([sw], now), "t")["neighbors"]}
    assert labels == {"p_b_", "p-x", "p"}


class Client(Network):
    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass


def test_a_failed_scan_keeps_the_last_report_and_a_good_one_replaces_it(
        tmp_path, monkeypatch, capsys):
    report = tmp_path / "site.json"
    report.write_text("previous")
    argv = ["--config", str(write(tmp_path, GOOD)), "--site-report", str(report)]
    monkeypatch.setattr(c, "SnmpClient", lambda _: Client())
    assert c.main(argv) == 1
    assert report.read_text() == "previous" and "not replaced" in capsys.readouterr().err
    monkeypatch.setattr(c, "SnmpClient", lambda _: Client(**two().agents))
    assert c.main(argv) == 0
    assert len(json.loads(report.read_text())["devices"]) >= 2
    assert report.stat().st_mode & 0o777 == 0o600
    assert {p.name for p in tmp_path.iterdir()} == {"config.json", "site.json"}
