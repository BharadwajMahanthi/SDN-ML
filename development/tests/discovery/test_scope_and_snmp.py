"""Try to make discovery contact something it may not, or believe a forged row."""

import os
import stat
import sys
from pathlib import Path

import pytest

from annulon.discovery import snmp
from annulon.discovery.scope import Scope, ScopeError
from annulon.discovery.snmp import (
    MAX_ROWS, Credential, SnmpClient, SnmpError, Unanswered, parse_walk,
)

AUTH, PRIV = "a" * 20, "b" * 20


@pytest.mark.parametrize("entries", [
    [], None, "10.0.0.0/24", ["0.0.0.0/0"], ["10.0.0.0/8"], ["10.0.0.5/24"],
    ["127.0.0.0/24"], ["224.0.0.0/16"], ["169.254.0.0/16"], ["::1/128"], [10],
    ["10.0.0.0/24"] * 65,
])
def test_unusable_allowlists_are_refused(entries):
    with pytest.raises(ScopeError):
        Scope.parse(entries)


@pytest.mark.parametrize("address", [
    "10.0.1.1", "10.0.0.0", "10.0.0.255", "9.255.255.255", "", " 10.0.0.5",
    "10.0.0.5 ", "10.0.0.05", "10.0.0.5/32", "0x0a000005", "167772165", 167772165,
    None, "::ffff:10.0.0.5", "10.0.0.5\n", "-10.0.0.5",
])
def test_nothing_but_a_canonical_member_is_permitted(address):
    assert not Scope.parse(["10.0.0.0/24"]).permits(address)


def test_members_and_single_addresses_are_permitted():
    scope = Scope.parse(["10.0.0.0/24", "192.0.2.7/32"])
    assert scope.permits("10.0.0.5") and scope.permits("192.0.2.7")
    assert not scope.permits("192.0.2.6") and not scope.permits("192.0.2.8")


BASE = "1.3.6.1.2.1.17.4.3.1.2"


def test_values_wrap_and_types_are_kept():
    out = (f".{BASE}.1 = INTEGER: 3\n"
           f".{BASE}.2 = Hex-STRING: 61 62 \n63 64 \n"
           f".{BASE}.3 = \"\"\n"
           f".{BASE}.4 = IpAddress: 10.0.0.1\n")
    assert parse_walk(out, BASE) == {(1,): 3, (2,): b"abcd", (3,): b"", (4,): "10.0.0.1"}


@pytest.mark.parametrize("out", [
    f".{BASE}.1 = INTEGER: 3\n.{BASE}.1 = INTEGER: 4\n",          # repeated row
    ".1.3.6.1.2.1.1.5.0 = INTEGER: 3\n",                           # another table
    f".{BASE}.1 = STRING: \"x\"\n",                                # not the hex we asked for
    f".{BASE}.1 = INTEGER: 3; rm\n",
    f".{BASE}.1 = Hex-STRING: 6\n",
    f".{BASE}.1 = Hex-STRING: 61\nTimeout: No Response\n",
    "Timeout: No Response\n",
    f".{BASE}.1 = Opaque: 1\n",
    f"{BASE}.1 = INTEGER: 1\n",
    f".{BASE}.1 = OID: .1.3\nnot a row\n",
])
def test_a_malformed_answer_fails_the_whole_table(out):
    with pytest.raises(SnmpError):
        parse_walk(out, BASE)


def test_absent_objects_are_an_empty_table_and_rows_are_bounded():
    absent = f".{BASE} = No Such Object available on this agent at this OID\n"
    assert parse_walk(absent, BASE) == {}
    rows = "".join(f".{BASE}.{i} = INTEGER: 1\n" for i in range(MAX_ROWS + 1))
    with pytest.raises(SnmpError):
        parse_walk(rows, BASE)


@pytest.mark.parametrize("secret", [
    "short", "a" * 15, "a" * 129, "with space in the middle", "a" * 16 + "\nrwuser x", None,
    "a" * 16 + "#", "é" * 16,
])
def test_secrets_that_are_weak_or_could_change_the_config_are_refused(secret):
    for pair in ((secret, PRIV), (AUTH, secret)):
        with pytest.raises(ValueError) as caught:
            Credential("reader", *pair)
        assert secret is None or secret not in str(caught.value)


def fake_tool(tmp_path, body, version="NET-SNMP version: 5.9.4", name="tool"):
    tool = tmp_path / name
    tool.write_text(f"#!{sys.executable}\nimport os, sys\nif sys.argv[1:] == ['-V']:\n"
                    f"    print({version!r}, file=sys.stderr); sys.exit(0)\n{body}\n")
    tool.chmod(0o755)
    return str(tool)


def test_secrets_reach_the_tool_only_through_a_private_file(tmp_path):
    seen = tmp_path / "seen"
    tool = fake_tool(tmp_path, f"open({str(seen)!r}, 'w').write(repr((sys.argv, dict(os.environ))))")
    credential = Credential("reader", AUTH, PRIV)
    with SnmpClient(credential, tool=tool) as client:
        client.walk("10.0.0.5", BASE)
        directory = client._dir.name
        conf = os.path.join(directory, "snmp.conf")
        assert stat.S_IMODE(os.stat(conf).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
        assert "authPriv" in open(conf).read()
    text = seen.read_text() + repr(credential)
    assert AUTH not in text and PRIV not in text
    assert not os.path.exists(directory)


def test_a_failed_or_partial_walk_is_never_a_short_table(tmp_path):
    tool = fake_tool(tmp_path, f"print('.{BASE}.1 = INTEGER: 1'); sys.exit(1)")
    with SnmpClient(Credential("reader", AUTH, PRIV), tool=tool) as client:
        with pytest.raises(Unanswered):
            client.walk("10.0.0.5", BASE)


@pytest.mark.parametrize("address,oid", [
    ("-Ci", BASE), ("10.0.0.5 -v1", BASE), ("host.example", BASE),
    ("10.0.0.5", "-v2c"), ("10.0.0.5", "sysName"), ("10.0.0.5", BASE + " x"),
])
def test_arguments_cannot_become_options(tmp_path, address, oid):
    with SnmpClient(Credential("reader", AUTH, PRIV), tool=fake_tool(tmp_path, "")) as client:
        with pytest.raises(ValueError):
            client.walk(address, oid)


def test_a_slow_or_oversized_answer_is_refused(tmp_path, monkeypatch):
    credential = Credential("reader", AUTH, PRIV)
    monkeypatch.setattr("annulon.discovery.snmp.MAX_BYTES", 64)
    with SnmpClient(credential, tool=fake_tool(tmp_path, "print('x' * 200)")) as client:
        with pytest.raises(SnmpError, match="size"):
            client.walk("10.0.0.5", BASE)
    monkeypatch.setattr("annulon.discovery.snmp.WALK_SECONDS", 0.5)
    tool = fake_tool(tmp_path, "import time; time.sleep(20)")
    with SnmpClient(credential, tool=tool) as client:
        with pytest.raises(Unanswered, match="time"):
            client.walk("10.0.0.5", BASE)


def test_the_only_program_started_is_snmpbulkwalk(monkeypatch):
    """The owner allowed this module to start one read-only tool, no other."""
    source = Path(snmp.__file__).read_text()
    assert source.count("subprocess.run(") == 1 and "Popen" not in source
    asked = []
    monkeypatch.setattr(snmp.shutil, "which", lambda name, path=None: asked.append(name))
    with pytest.raises(SnmpError):
        SnmpClient(Credential("reader", AUTH, PRIV))
    assert set(asked) == {"snmpbulkwalk"}


@pytest.mark.parametrize("version", [
    "NET-SNMP version: 5.6.2.1", "NET-SNMP version: 5.7.3", "NET-SNMP version: 4.9",
    "", "something else 9.9", "NET-SNMP version: x"])
def test_a_tool_that_would_downgrade_authentication_is_refused(tmp_path, version):
    # Measured: macOS's 5.6.2.1, told SHA-256, authenticated with MD5.
    with pytest.raises(SnmpError, match="5.8"):
        SnmpClient(Credential("reader", AUTH, PRIV), tool=fake_tool(tmp_path, "", version))


def test_a_newer_tool_off_the_path_is_preferred_to_an_old_one_on_it(tmp_path, monkeypatch):
    old = fake_tool(tmp_path, "", "NET-SNMP version: 5.6.2.1", "old")
    new = fake_tool(tmp_path, "", "NET-SNMP version: 5.8", "new")
    monkeypatch.setattr(snmp.shutil, "which", lambda _, path=None: new if path else old)
    assert SnmpClient(Credential("reader", AUTH, PRIV))._tool == new
