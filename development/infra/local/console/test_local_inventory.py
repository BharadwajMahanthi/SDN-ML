"""Workstation evidence is distinct from a managed inventory and IP traffic."""

import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import local_inventory as inventory
import network_view
from site_report import LOCAL_SOURCE, local_path, read_local_site


def snapshot():
    return network_view.project(
        [("en0", "192.0.2.20")],
        [("192.0.2.20", 1200, "198.51.100.3", 443, "TCP")],
        [
            ("en0", "192.0.2.20", "02:00:00:00:00:01"),
            ("en0", "192.0.2.15", "(incomplete)"),
            ("en0", "192.0.2.16", "02:00:00:00:00:02"),
            ("en0", "192.0.2.16", "02:00:00:00:00:02"),
        ],
        [],
        [("en0", "192.0.2.1"), ("utun1", "fe80::1")],
    )


class LocalInventory(unittest.TestCase):
    def setUp(self):
        # Exercise the actual producer from this checkout even in a standalone
        # console test run with no installed Annulon distribution.
        src = Path(__file__).resolve().parents[3] / "src"
        self.enterContext(patch.object(sys, "path", [str(src), *sys.path]))
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(Path, "home", return_value=Path(folder)))
        self.enterContext(patch.object(inventory, "_read", return_value="192.0.2.1"))

    def test_cache_accounting_and_no_traffic_peer_in_report(self):
        s = snapshot()
        self.assertEqual(
            s["cache_stats"],
            {"rows": 4, "local": 1, "duplicate": 1, "unresolved": 1, "excluded": 0},
        )
        with patch.object(sys, "platform", "darwin"):
            doc = inventory.report_for(s)
        self.assertEqual(doc["source"], LOCAL_SOURCE)
        self.assertEqual(doc["neighbors"], [])
        self.assertEqual(
            [d["capabilities"] for d in doc["devices"]], [["station"], ["router"], []]
        )
        for raw in ["198.51.100.3", "02:00:", "fe80::", "192.0.2.15"]:
            self.assertNotIn(raw, json.dumps(doc))

    def test_workstation_view_separates_prefix_sockets_and_keeps_reports_private(self):
        s = snapshot()
        peer = s["connections"][0]
        for index, address in enumerate(
            [
                "192.0.2.1",
                "192.0.2.16",
                "192.0.2.25",
                "192.0.2.25",
                "192.0.2.0",
                "192.0.2.255",
            ]
        ):
            s["connections"].append(
                {**peer, "peer": address, "local_port": 6000 + index}
            )
        s["connections"].append({**peer, "peer": "192.0.2.26", "interface": None})
        with patch.object(sys, "platform", "darwin"):
            view = inventory.workstation_view(
                s, [("en0", "192.0.2.20", 24)], partial=False
            )
            self.assertNotIn("192.0.2.25", json.dumps(inventory.report_for(s)))
        self.assertEqual(
            [(p["address"], p["source"], p["sockets"]) for p in view["peers"]],
            [
                ("192.0.2.1", "lease", 1),
                ("192.0.2.16", "cache", 1),
                ("192.0.2.25", "prefix", 2),
            ],
        )
        self.assertEqual(view["expires_at"] - view["observed_at"], inventory.VALID_S)

    def test_prefix_requires_matching_interface_family_and_unambiguous_length(self):
        name, local, remote = "a", "2001:db8::1", "2001:db8::2"
        s = network_view.project(
            [(name, local)], [(local, 1, remote, 2, "TCP")], [], []
        )

        def peers(rows):
            view = inventory.workstation_view(s, rows, partial=True)
            self.assertEqual(view["status"], "partial")
            return view["peers"]

        self.assertEqual(peers([(name, local, 64)])[0]["address"], remote)
        for length in (None, True, 0, 129, 128, "64"):
            self.assertFalse(peers([(name, local, length)]))
        self.assertFalse(peers([("b", local, 64)]))
        self.assertFalse(
            peers([(name, local, 64), (name, local, 48), (name, local, 64)])
        )

    def test_cached_gateway_scope_rejects_conflicts_and_changes_between_servers(self):
        mac = "02:00:00:00:00:05"
        pair = ("eth0", "192.0.2.1")

        def scoped(rows, key):
            result = network_view.project([("eth0", "192.0.2.5")], [], rows, [], [pair])
            result["workstation"] = inventory.workstation_view(
                result, [], partial=False
            )
            network_view._scope_peers(result, rows, key)
            self.assertNotIn(mac, json.dumps(result))
            return result["workstation"]

        row = (*pair, mac)
        one = scoped([row], b"one")
        self.assertEqual(one, scoped([row, row], b"one"))
        self.assertNotEqual(one["scope"], scoped([row], b"two")["scope"])
        conflict = scoped([row, (*pair, "02:00:00:00:00:06")], b"one")
        self.assertTrue(conflict["binding_conflict"])
        self.assertNotIn("scope", conflict)
        self.assertNotIn("scope", scoped([], b"one"))

    def test_mac_live_projection_without_file_access_or_network_requests(self):
        def local_read(*args):
            if args == ("/sbin/ifconfig", "-a"):
                return (
                    "en0:\n  inet 192.0.2.5 netmask 0xffffff00 broadcast 192.0.2.255\n"
                    "  inet6 2001:db8::1 prefixlen 64\n  inet 192.0.3.1 netmask 0xff00ff00"
                )
            if args == ("/usr/sbin/netstat", "-rn", "-f", "inet"):
                return "default 192.0.2.1 UG en0"
            if args == ("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fn"):
                return (
                    "n192.0.2.5:12->192.0.2.21:80\nn[2001:db8::1]:12->[2001:db8::3]:80"
                )
            if args in (
                ("/usr/sbin/netstat", "-rn", "-f", "inet6"),
                ("/usr/sbin/arp", "-an"),
                ("/usr/sbin/ndp", "-an"),
                ("/usr/sbin/lsof", "-nP", "-iUDP", "-Fn"),
            ):
                return ""
            self.fail("unexpected command")

        with (
            patch.object(sys, "platform", "darwin"),
            patch.object(network_view, "_read", side_effect=local_read),
            patch.object(network_view, "read_local_site") as published,
        ):
            self.assertEqual([i[2] for i in network_view._interfaces()], [24, 64, None])
            record = network_view.network_snapshot()
            published.assert_not_called()
        self.assertEqual(record["issues"], [])
        self.assertEqual(
            [p["source"] for p in record["workstation"]["peers"]],
            ["lease", "prefix", "prefix"],
        )
        self.assertNotIn("local_site", record)

    def test_linux_and_windows_read_prefix_on_existing_interface_query(self):
        with (
            patch.object(sys, "platform", "linux"),
            patch.object(
                network_view,
                "_linux",
                return_value=json.dumps(
                    [
                        {
                            "ifname": "eth0",
                            "addr_info": [{"local": "192.0.2.3", "prefixlen": 24}],
                        }
                    ]
                ),
            ),
        ):
            self.assertEqual(
                list(network_view._interfaces()), [("eth0", "192.0.2.3", 24)]
            )
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(
                network_view,
                "_windows",
                return_value=[
                    {
                        "InterfaceAlias": "LAN",
                        "IPAddress": "192.0.2.5",
                        "PrefixLength": 26,
                    }
                ],
            ),
        ):
            self.assertEqual(
                list(network_view._interfaces()), [("LAN", "192.0.2.5", 26)]
            )

    def test_route_alone_is_insufficient_and_cached_router_not_counted_twice(self):
        with (
            patch.object(sys, "platform", "darwin"),
            patch.object(inventory, "_read", return_value="192.0.2.30"),
        ):
            s = snapshot()
            self.assertEqual(len(list(inventory.observations(s))), 2)
            s["neighbors"].append(s["gateways"][0])
            self.assertEqual(len(list(inventory.observations(s))), 3)
            self.assertEqual(list(inventory.observations(s))[1][1], ("router",))
            s["issues"].append("Missing source")
            with self.assertRaises(ValueError):
                inventory.report_for(s)

    def test_publish_read_expire_and_preserve_file_on_failure(self):
        managed = local_path().parent.parent / "site.json"
        with inventory._writer() as path:
            managed.write_text("unrelated")
            s = snapshot()
            inventory._replace(s, path)
            self.assertEqual(read_local_site()["status"], "reported")
            old = path.read_bytes()
            with self.assertRaises(ValueError):
                inventory._replace(s, path)
            with patch(
                "site_report.time.time",
                return_value=datetime.fromisoformat(s["observed_at"]).timestamp()
                + inventory.VALID_S,
            ):
                self.assertEqual(read_local_site()["status"], "stale")
            with self.assertRaises(ValueError):
                inventory._replace({**s, "interfaces": []}, path)
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(managed.read_text(), "unrelated")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with inventory._writer() as path:
            path.write_text("{}")
            with self.assertRaises(ValueError):
                inventory._replace(snapshot(), path)
            self.assertEqual(path.read_text(), "{}")

    @unittest.skipUnless(os.name == "posix", "Unix mode and advisory locks")
    def test_single_writer_private_directory_and_symlink_refusal(self):
        with inventory._writer() as path:
            with self.assertRaises(OSError), inventory._writer():
                self.fail("second publisher acquired lock")
            other = path.with_name("unrelated")
            other.write_text("keep")
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                inventory._replace(snapshot(), path)
            self.assertEqual(other.read_text(), "keep")
        path.parent.chmod(0o755)
        with self.assertRaises(ValueError), inventory._writer():
            self.fail("shared directory accepted")

    def test_read_only_with_opt_in_and_no_socket_collection(self):
        with (
            patch.object(network_view, "_connections", side_effect=AssertionError),
            patch.object(network_view, "_read", return_value=""),
        ):
            self.assertNotIn(
                "local_site", network_view.network_snapshot(include_sockets=False)
            )
            self.assertEqual(
                network_view.network_snapshot(include_sockets=False, local_report=True)[
                    "local_site"
                ],
                {"status": "unavailable"},
            )

    def test_reject_invalid_scope_and_address(self):
        doc = inventory.report_for(snapshot())
        with inventory._writer() as path:
            for bad in [
                {"source": "wrong"},
                {"devices": doc["devices"][1:]},
                {
                    "devices": [
                        doc["devices"][0],
                        {"id": "x / 127.0.0.1", "capabilities": []},
                    ]
                },
                {"neighbors": [["This workstation", "a", "other", "b"]]},
            ]:
                path.write_text(json.dumps({**doc, **bad}))
                self.assertEqual(read_local_site(), {"status": "invalid"})
            with self.assertRaises(ValueError):
                inventory.report_for(
                    {
                        **snapshot(),
                        "observed_at": datetime.fromtimestamp(0, UTC).isoformat(),
                    }
                )
