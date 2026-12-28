"""Contracts for the loopback API, native lab and passive OS projections."""

import base64
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock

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
                self.assertEqual(send("/api/observe", "POST", b"", **auth), 403)
                for endpoint in ("/api/inspect", "/api/experiment", "/api/build"):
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

    @staticmethod
    def routed_design():
        options = design()
        options.update(
            nodes=["h1", "r1", "r2", "h2"],
            mode="ping",
            addresses={"h1": "10.0.1.2/24", "h2": "10.0.2.2/24"},
            links=[
                {
                    "a": a,
                    "b": b,
                    "up": True,
                    "rate": 0,
                    "delay": 1,
                    "ports": {a: x, b: y},
                }
                for a, x, b, y in [
                    ("h1", 0, "r1", 1),
                    ("r1", 7, "r2", 4),
                    ("r2", 1, "h2", 0),
                ]
            ],
            network={
                "interfaces": {
                    "r1.1": "10.0.1.1/24",
                    "r1.7": "10.0.12.1/30",
                    "r2.4": "10.0.12.2/30",
                    "r2.1": "10.0.2.1/24",
                },
                "gateways": {"h1": "10.0.1.1", "h2": "10.0.2.1"},
                "routes": {
                    "r1=10.0.2.0/24": "10.0.12.2",
                    "r2=10.0.1.0/24": "10.0.12.1",
                },
                "tap": "r1-r2",
            },
        )
        return options

    def test_numbered_interfaces_reject_incomplete_duplicate_and_untyped_settings(self):
        for ports in (
            {"r1": 1, "r2": 4},
            {"r1": True, "r2": 4},
            {"r1": 0, "r2": 4},
            {"r1": 2},
            {"r1": 7, "r2": 9},
            None,
        ):
            options = self.routed_design()
            options["links"][1]["ports"] = ports
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                plan(options)
        for patch in [
            {"routes": {"h1=0.0.0.0/0": "10.0.12.2"}},
            {"routes": {"r1=10.0.2.2/24": "10.0.12.2"}},
            {"routes": {"r1=0.0.0.0/0": "--run"}},
            {"interfaces": {"r1.7": "10.0.12.1/30 --run"}},
            {"interfaces": {"r1.9": "10.0.12.1/30"}},
            {"trunks": {"r1-r2": [10]}},
        ]:
            options = self.routed_design()
            options["network"].update(patch)
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                plan(options)

    def test_only_assigned_router_endpoints_can_be_pinged(self):
        for mode, src, dst in (
            ("ping", "r1", "10.0.1.1"),
            ("ping", "r1", "10.0.12.2\nstats"),
            ("ping", "h1", "127.0.0.1"),
            ("ping", "r1", "r2"),
            ("ping", "r3", "h2"),
            ("ping", "r1", []),
            ("udp", "r1", "h2"),
            ("tcp", "h1", "10.0.2.1"),
            ("pingall", "r2", "h1"),
        ):
            options = self.routed_design()
            options.update(mode=mode, source=src, destination=dst)
            with (
                self.subTest(mode=mode, src=src, dst=dst),
                self.assertRaises(ValueError),
            ):
                plan(options)

    @unittest.skipUnless(executable(), "build the release binary as a regular user")
    def test_router_echo_on_both_sides_of_transit_and_missing_return(self):
        options = self.routed_design()

        def packets(tap, ok=True):
            options["network"]["tap"] = tap
            result = experiment(options)
            self.assertEqual(result["ok"], ok, result["output"])
            return [
                (p["src"], p["dst"], p["ttl"])
                for p in result["decode"]["packets"]
                if p["protocol"] == "ICMP"
            ]

        options["destination"] = "10.0.2.1"
        request = ("10.0.1.2", "10.0.2.1")
        reply = request[::-1]
        self.assertEqual(packets("h1-r1"), [(*request, 64), (*reply, 63)])
        self.assertEqual(packets("r1-r2"), [(*request, 63), (*reply, 64)])
        options["network"]["tap"] = "r2-h2"
        quiet = experiment(options)
        self.assertTrue(quiet["ok"] and quiet["capture_empty"])
        self.assertNotIn("capture", quiet)
        self.assertNotIn("decode", quiet)
        self.assertEqual(
            [
                link["admitted"]
                for link in quiet["metrics"]["links"]
                if "h2" in (link["a"], link["b"])
            ],
            [0],
        )
        del options["network"]["routes"]["r2=10.0.1.0/24"]
        self.assertEqual(packets("r1-r2", False), [(*request, 63)])
        self.assertEqual(packets("h1-r1", False), [(*request, 64)])
        options.update(source="r1", destination="h2")
        self.assertEqual(
            packets("r1-r2"),
            [("10.0.12.1", "10.0.2.2", 64), ("10.0.2.2", "10.0.12.1", 63)],
        )

    @unittest.skipUnless(executable(), "build the release binary as a regular user")
    def test_single_cable_router_pair_without_hosts(self):
        options = self.routed_design()
        options.update(
            nodes=["r1", "r2"],
            source="r1",
            destination="10.0.12.2",
            links=options["links"][1:2],
            addresses={},
            network={
                "interfaces": {"r1.7": "10.0.12.1/30", "r2.4": "10.0.12.2/30"},
                "tap": "r1-r2",
            },
        )
        result = experiment(options)
        self.assertTrue(result["ok"], result["output"])
        self.assertEqual(
            [p["ttl"] for p in result["decode"]["packets"] if p["protocol"] == "ICMP"],
            [64, 64],
        )
        options["links"][0]["up"] = False
        result = experiment(options)
        self.assertFalse(result["ok"])
        self.assertIn("timeout", result["output"])
        self.assertTrue(result["capture_empty"])

    @unittest.skipUnless(executable(), "build the release binary as a regular user")
    def test_transit_capture_and_return_route_control(self):
        options = self.routed_design()
        result = experiment(options)
        self.assertTrue(result["ok"], result["output"])
        self.assertEqual(
            [p["ttl"] for p in result["decode"]["packets"] if p["protocol"] == "ICMP"],
            [63, 63],
        )
        self.assertEqual(len(result["metrics"]["links"]), 3)
        del options["network"]["routes"]["r2=10.0.1.0/24"]
        result = experiment(options)
        self.assertFalse(result["ok"])
        self.assertEqual(result["exit_code"], 1)
        self.assertTrue(
            any(
                e["node"] == "r2" and e["reason"] == "no-route"
                for e in result["metrics"]["events"]
            )
        )
        self.assertEqual(
            [p["ttl"] for p in result["decode"]["packets"] if p["protocol"] == "ICMP"],
            [63],
        )

    def test_l3_boundaries(self):
        for cfg in (
            {"tap": "s1-s2"},
            {"tap": "h1-s1 --run"},
            {"access": {"h1": True}},
            {"access": {"h1": 0}},
            {"access": {"h1": 4095}},
            {"trunks": {"h1-s1": [10]}},
            {"svis": {"s1.0": "10.0.0.1/24"}},
            {"svis": {"s1.10": "10.0.0.1/24 --run"}},
            {"gateways": {"s1": "192.0.2.1"}},
            {"gateways": {"h1": "example.org"}},
            {"interfaces": {}},
            True,
        ):
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                plan({**design(), "network": cfg})

    def test_observation_contract_excludes_raw_fields(self):
        frame = {"wire": 42, "us": 100, "vlan": None, "ether_type": 2048}
        sample = {
            "frames": [frame],
            "limited": False,
            "stats": None,
            "elapsed_ms": 2000,
        }
        self.assertTrue(network_view._valid_sample(sample))
        for patch in (
            {"wire": True},
            {"vlan": 4096},
            {"data": "extra"},
            {"ether_type": 65536},
            {"us": -1},
        ):
            self.assertFalse(
                network_view._valid_sample({**sample, "frames": [{**frame, **patch}]})
            )
        self.assertFalse(network_view._valid_sample({**sample, "limited": True}))
        self.assertIn("error", network_view.observe_adapter("--list"))

    @unittest.skipUnless(executable(), "requires release binary")
    def test_two_taps_record_same_ip_request_with_changed_mac_ttl_and_tag(self):
        options = design()
        net = {
            "access": {"h1": 10, "h2": 20},
            "trunks": {"s1-s2": [10, 20], "s2-s1": [10, 20]},
            "svis": {"s1.10": "10.0.10.1/24", "s1.20": "10.0.20.1/24"},
            "gateways": {"h1": "10.0.10.1", "h2": "10.0.20.1"},
        }
        options.update(
            mode="ping",
            nodes=["h1", "h2", "s1", "s2"],
            addresses={"h1": "10.0.10.2/24", "h2": "10.0.20.2/24"},
            network=net,
        )
        options["links"][1]["b"] = "s2"
        options["links"].append(
            {"a": "s1", "b": "s2", "up": True, "delay": 1, "rate": 0}
        )

        def ping():
            result = experiment(options)
            self.assertTrue(result["ok"], result["output"])
            self.assertTrue(
                any(e["reason"] == "routed" for e in result["metrics"]["events"])
            )
            return next(
                p
                for p in result["decode"]["packets"]
                if p["protocol"] == "ICMP" and p["src"] == "10.0.10.2"
            )

        host = ping()
        net["tap"] = "s1-s2"
        trunk = ping()
        self.assertNotIn("vlan", host)
        self.assertEqual(trunk["vlan"], 20)
        self.assertEqual(host["ttl"] - 1, trunk["ttl"])
        self.assertNotEqual(host["hex"][:24], trunk["hex"][:24])
        self.assertEqual(host["hex"][68:], trunk["hex"][76:])
        self.assertEqual(trunk["size"], host["size"] + 4)
        net["trunks"]["s2-s1"] = [10]
        result = experiment(options)
        self.assertFalse(result["ok"])
        self.assertTrue(
            any(
                e["reason"] == "ingress-denied" and e["vlan"] == 20
                for e in result["metrics"]["events"]
            )
        )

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
    def test_default_routes_are_scoped_and_distinct_from_neighbors(self):
        routes = list(
            network_view._mac_gateways(
                "Destination Gateway Flags Netif Expire\n"
                "default link#1 UCSIg en0 4\ndefault 192.0.2.1 UGScg en0\n"
                "default 192.0.2.2 UGR en0\n192.0.2.3 192.0.2.1 UGH en0\n"
                "default fe80::1%en0 UGcIg en0\ndefault fe80::1%en1 UGcIg en1"
            )
        )
        self.assertEqual(len(routes), 3)
        result = project(
            [("en0", "192.0.2.4")],
            [],
            [],
            [],
            routes * 2
            + [("en0", "::"), ("en0", "192.0.2.4"), ("en0", "bad"), ("", "192.0.2.8")],
        )
        self.assertEqual(
            result["gateways"],
            [
                {"interface": "en0", "address": "192.0.2.1"},
                {"interface": "en0", "address": "fe80::1"},
                {"interface": "en1", "address": "fe80::1"},
            ],
        )
        self.assertFalse(result["neighbors"] or result["connections"])
        self.assertEqual(result["issues"], ["2 invalid address records skipped."])

    def test_route_sources_and_partial_failure(self):
        with (
            mock.patch.object(network_view.sys, "platform", "linux"),
            mock.patch.object(
                network_view,
                "_linux",
                return_value='[{"dev":"a"},{"dev":"b","gateway":"192.0.2.1"}]',
            ),
        ):
            self.assertEqual(list(network_view._gateways(4)), [("b", "192.0.2.1")])
        with (
            mock.patch.object(network_view.sys, "platform", "win32"),
            mock.patch.object(
                network_view,
                "_windows",
                return_value=[{"InterfaceAlias": "Ethernet", "NextHop": "192.0.2.2"}],
            ),
        ):
            self.assertEqual(
                list(network_view._gateways(None)), [("Ethernet", "192.0.2.2")]
            )

        def read(cmd, *args):
            if cmd.endswith("netstat"):
                if args[-1] == "inet6":
                    raise OSError("private")
                return "default 192.0.2.1 UG en0"
            return "en0:\n  inet 192.0.2.8" if cmd.endswith("ifconfig") else ""

        with (
            mock.patch.object(network_view.sys, "platform", "darwin"),
            mock.patch.object(network_view, "_read", read),
        ):
            result = network_view.network_snapshot()
        self.assertEqual(
            result["gateways"], [{"interface": "en0", "address": "192.0.2.1"}]
        )
        self.assertEqual(result["issues"], ["IPv6 routes unavailable or unreadable."])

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
