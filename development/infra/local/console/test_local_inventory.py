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
