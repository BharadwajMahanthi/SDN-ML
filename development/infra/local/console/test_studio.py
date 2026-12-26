"""Contracts for the loopback API, native lab and passive OS projections."""

import base64
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

import network_view
from lab_runner import executable, experiment, plan
from local_server import server
from network_view import MAX_ROWS, _mac_sockets, project
from packets import inspect_file


def design():
    return {
        "nodes": ["h1", "h2", "s1"],
        "links": [
            {"a": n, "b": "s1", "up": True, "delay": 1, "rate": 0} for n in ("h1", "h2")
        ],
        "mode": "udp",
        "source": "h1",
        "destination": "h2",
        "capture": True,
        "addresses": {"h1": "192.0.2.1/24", "h2": "192.0.2.2/24"},
        "port": 65535,
    }


class TopologyBoundary(unittest.TestCase):
    def test_settings_cannot_inject_commands_or_read_paths(self):
        for field, bad in (
            ("port", False),
            ("port", 65536),
            ("mode", "net"),
            ("mode", "ping\nstats"),
            ("nodes", ["h1", "s1", "--help"]),
            ("source", "192.0.2.3"),
            ("destination", "h1"),
            ("addresses", {"h1": "192.0.2.1/24 --run", "h2": "192.0.2.2/24"}),
            ("capture", "false"),
            ("path", "file"),
            ("nodes", ["h1", "h2", "h3", "s1"]),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                plan({**design(), field: bad})
        for field, bad in (
            ("delay", 0),
            ("up", "false"),
            ("rate", True),
            ("rate", 1001),
            ("a", "h2; exit"),
        ):
            spec = design()
            spec["links"][0][field] = bad
            with self.assertRaises(ValueError):
                plan(spec)

    def test_network_and_binary_routes_require_local_authorization(self):
        with server(Path.cwd(), None, 0, True) as http:
            thread = threading.Thread(
                target=http.serve_forever, args=(0.01,), daemon=True
            )
            thread.start()

            def send(url, method, body=None, **headers):
                c = HTTPConnection("127.0.0.1", http.server_port, timeout=4)
                try:
                    c.request(method, url, body=body, headers=headers)
                    r = c.getresponse()
                    r.read()
                    return r.status
                finally:
                    c.close()

            try:
                auth = {
                    "X-Annulon": "console",
                    "Origin": "http://127.0.0.1:" + str(http.server_port),
                }
                self.assertEqual(send("/api/network", "GET", **auth), 403)
                for endpoint in ("/api/inspect", "/api/experiment"):
                    self.assertEqual(send(endpoint, "POST", b"x"), 403)
                    self.assertEqual(send(endpoint, "POST", b"x", **auth), 400)
                    self.assertEqual(
                        send(
                            endpoint,
                            "POST",
                            b"x",
                            **{**auth, "Origin": "https://example.org"},
                        ),
                        403,
                    )
                self.assertEqual(
                    send(
                        "/api/experiment",
                        "POST",
                        b"[]",
                        **auth,
                        **{"Content-Type": "application/json"},
                    ),
                    400,
                )
            finally:
                http.shutdown()
                thread.join(1)

    @unittest.skipUnless(executable(), "build the release binary as a regular user")
    def test_real_frames_follow_config_and_control(self):
        options = design()
        result = experiment(options)
        self.assertTrue(result["ok"])
        self.assertNotIn("PCAP ", result["output"])
        packets = result["decode"]["packets"]
        self.assertEqual(len(packets), result["metrics"]["frames"])
        udp = next(row for row in packets if row["protocol"] == "UDP")
        self.assertEqual(
            (udp["src"], udp["dst"], udp["dport"]), ("192.0.2.1", "192.0.2.2", "65535")
        )
        self.assertTrue(bytes.fromhex(udp["hex"]).endswith(b"annulon-netlab"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.bin"
            path.write_bytes(base64.b64decode(result["capture"]))
            target = Path(tmp) / "report.html"
            self.assertEqual(inspect_file(executable(), path, target), len(packets))
            self.assertIn(udp["hex"], target.read_text(encoding="utf-8"))
            if os.name != "nt":
                self.assertEqual(target.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                inspect_file(executable(), path, target)
        options["links"][1]["up"] = False
        blocked = experiment(options)
        self.assertFalse(blocked["ok"])
        self.assertIn("timeout", blocked["output"])
        self.assertGreater(
            sum(row["dropped"] for row in blocked["metrics"]["links"]), 0
        )


class NetworkProjection(unittest.TestCase):
    def test_linux_socket_endpoints_preserve_ports(self):
        rows = list(
            network_view._linux_sockets(
                "0 0 [2001:db8::5]:54321 [2001:db8::6]:1\n0 0 192.0.2.1:21 192.0.2.2:65535"
            )
        )
        self.assertEqual(
            rows,
            [
                ("2001:db8::5", 54321, "2001:db8::6", 1),
                ("192.0.2.1", 21, "192.0.2.2", 65535),
            ],
        )

    def test_neighbors_are_separate_from_sockets_and_hardware_ids_discarded(self):
        addresses = [("en0", "192.0.2.1"), ("en0", "fe80::1%en0")]
        flows = [
            (*x, "TCP")
            for x in _mac_sockets(
                "p1\nn192.0.2.1:321->198.51.100.1:65535\nn[fe80::1%en0]:5001->[fe80::2%en0]:22"
            )
        ]
        neighbors = [
            ("en0", "192.0.2.1", "02:00:00:00:00:01"),
            ("en0", "192.0.2.2", "02:00:00:00:00:02"),
            ("en0", "192.0.2.3", "(incomplete)"),
            ("en0", "224.0.0.1", "01:00:00:00:00:01"),
        ]
        result = project(addresses, flows * 2, neighbors, [])
        self.assertFalse(result["issues"])
        self.assertEqual(len(result["connections"]), 2)
        self.assertEqual(
            result["neighbors"], [{"interface": "en0", "address": "192.0.2.2"}]
        )
        self.assertNotIn("02:00:", str(result))

    def test_limits_and_uncertain_interface_are_visible(self):
        result = project(
            [("a", "192.0.2.1"), ("b", "192.0.2.1")],
            [
                ("192.0.2.1", port, "192.0.2.5", 53, "UDP")
                for port in range(1, MAX_ROWS + 2)
            ],
            [],
            [],
        )
        self.assertEqual(len(result["connections"]), MAX_ROWS)
        self.assertIsNone(result["connections"][0]["interface"])
        self.assertTrue(result["issues"])
