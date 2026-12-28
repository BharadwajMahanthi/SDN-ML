"""Loopback contract and passive evidence. No real host VPN changes in tests."""

import json
import threading
import unittest
from http.client import HTTPConnection
from unittest.mock import patch

from lab_runner import executable
from local_server import HERE, server
from network_view import _valid_sample
from test_program import SOURCE
from vpn import inventory, vpn_command, vpn_status
from web_review import ResponseReview, assess


class Review(unittest.TestCase):
    def start(self, enabled=True):
        http = server(HERE, None, 0, enabled)
        thread = threading.Thread(target=http.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(http.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(http.shutdown)
        self.port = http.server_port

    def request(self, path, body=None, auth=True, **headers):
        c = HTTPConnection("127.0.0.1", self.port, timeout=5)
        if auth:
            headers["X-Annulon"] = "console"
        if body is not None:
            headers.setdefault("Content-Type", "application/json")
            headers.setdefault("Origin", f"http://127.0.0.1:{self.port}")
        try:
            c.request(
                "GET" if body is None else "POST", path, body=body, headers=headers
            )
            r = c.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            c.close()

    def snapshot(self):
        status, _, body = self.request("/api/review")
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_policy_on_wire(self):
        self.start()
        self.assertEqual(self.snapshot()["total"], 0)
        status, headers, body = self.request("/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cross-Origin-Opener-Policy"], "same-origin")
        measured = assess(headers, "text/html")
        self.assertEqual([k for k, v in measured.items() if not v], ["3.4.7"])
        self.assertFalse(assess({}, "text/html")["3.4.8"])
        self.assertNotIn("3.4.8", assess({}, "application/json"))
        headers["Content-Security-Policy"] += "; script-src *"
        self.assertFalse(assess(headers, "text/html")["3.4.3"])
        self.assertEqual(self.request("/api/unknown")[0], 404)
        snapshot = self.snapshot()
        self.assertEqual(self.snapshot(), snapshot)
        self.assertEqual(snapshot["total"], 2)
        self.assertEqual(snapshot["recent"][1]["bytes"], len(body))
        self.assertEqual(snapshot["recent"][1]["gaps"], ["3.4.7"])
        self.assertEqual(snapshot["controls"][-1]["applicable"], 1)
        self.assertEqual([r["control"] for r in snapshot["findings"]], ["3.4.7"])
        self.assertEqual(snapshot["findings"][0]["evidence"]["id"], 2)
        self.assertEqual(len(snapshot["categories"]), 10)
        self.assertEqual(
            sum(c["status"] == "NOT_RUN" for c in snapshot["categories"]), 9
        )
        self.start()
        self.assertEqual(self.snapshot()["total"], 0)

    def test_review_boundary(self):
        self.start()
        for kwargs in [
            {"auth": False},
            {"Origin": "https://example.invalid"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Host": "localhost"},
        ]:
            self.assertEqual(self.request("/api/review", **kwargs)[0], 403)
        self.assertEqual(self.request("/api/vpn", b"")[0], 404)
        self.assertEqual(self.request("/api/observe", b"")[0], 403)
        self.start(False)
        self.assertEqual(self.request("/api/review")[0], 403)
        self.assertEqual(self.request("/api/build", b"{}")[0], 403)

    def test_minimization(self):
        self.start()
        self.request("/?private-marker", Cookie="private-marker")
        self.request("/api/build", json.dumps({"source": "private-marker"}))
        self.assertNotIn("private-marker", json.dumps(self.snapshot()))
        review = ResponseReview()
        for i in range(50):
            review.observe(
                "private-marker", 400, "text/plain", i, {"Cookie": "private-marker"}
            )
        clip = review.snapshot()
        self.assertEqual(len(clip["recent"]), 32)
        self.assertEqual(clip["recent"][0]["bytes"], 49)
        self.assertEqual(clip["controls"][0]["gaps"], 50)
        self.assertNotIn("private-marker", str(clip))

    @unittest.skipUnless(executable(), "requires native release binary")
    def test_build_api(self):
        self.start()
        endpoint = "/api/build"
        for invalid in (b"{", b"[]", b"{}", b'{"source":"x","path":"y"}', b"x" * 16385):
            self.assertEqual(self.request(endpoint, invalid)[0], 400)
        valid = json.dumps({"source": SOURCE})
        self.assertEqual(
            self.request(endpoint, valid, Origin="http://example.invalid")[0], 403
        )
        self.assertEqual(
            self.request(endpoint, valid, **{"Content-Type": "text/plain"})[0], 400
        )
        for bad in (
            "import os",
            "net.save('x')",
            "for x in range(999):\n    net.add_router('r')",
        ):
            data = json.loads(self.request(endpoint, json.dumps({"source": bad}))[2])
            self.assertFalse(data["ok"])
            self.assertNotIn("project", data)
        data = json.loads(self.request(endpoint, valid)[2])
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["project"]["links"]), 8)

    def test_transport_requires_explicit_opt_in_and_bounded_fields(self):
        frame = {
            "wire": 80,
            "us": 10,
            "vlan": 10,
            "ether_type": 2048,
            "ip_protocol": 17,
            "ports": [0, 65535],
        }
        sample = {
            "frames": [frame],
            "limited": False,
            "stats": None,
            "elapsed_ms": 2000,
        }
        self.assertFalse(_valid_sample(sample))
        self.assertTrue(_valid_sample(sample, transport=True))
        for change in (
            {"ip_protocol": 1},
            {"ip_protocol": True},
            {"ip_protocol": 256},
            {"ports": [1, False]},
            {"ports": [1, 65536]},
            {"ports": [1]},
            {"raw": "private-marker"},
        ):
            self.assertFalse(
                _valid_sample(
                    {**sample, "frames": [{**frame, **change}]}, transport=True
                )
            )


class Profiles(unittest.TestCase):
    @patch("vpn.sys.platform", "darwin")
    @patch("vpn._read")
    def test_inventory_and_command_boundary(self, read):
        identifier = "00000000-0000-4000-8000-000000000001"
        read.return_value = f"Available network connection services\n* (Disconnected) {identifier} VPN profile"
        self.assertEqual(
            vpn_status(),
            {"available": True, "profiles": 1, "connected": 0, "unknown": 0},
        )
        self.assertFalse(vpn_command("disconnect", identifier)["requested"])
        self.assertEqual(
            vpn_command("list"), {"profiles": {identifier: "disconnected"}}
        )
        self.assertEqual(vpn_command("status"), vpn_status())
        for invalid in ("list", "status", "unsupported"):
            self.assertIn("error", vpn_command(invalid, identifier))
        for bad in ("--help", identifier + " ", None):
            self.assertIn("error", vpn_command("connect", bad))
        self.assertTrue(all(call.args[-1] == "list" for call in read.call_args_list))
        self.assertTrue(vpn_command("connect", identifier)["requested"])
        read.assert_called_with("/usr/sbin/scutil", "--nc", "start", identifier)
        read.return_value = "Available network connection services\ninvalid"
        self.assertEqual(vpn_status(), {"available": False})
        read.return_value = "unexpected"
        self.assertEqual(vpn_status(), {"available": False})
        read.side_effect = OSError("private-marker")
        self.assertNotIn("private-marker", str(vpn_command("list")))

    @patch("vpn.sys.platform", "linux")
    @patch("vpn._linux")
    def test_linux_inventory(self, nm):
        identifier = "00000000-0000-4000-8000-000000000001"
        nm.return_value = (
            f"{identifier}:wireguard:activated\nignored:ethernet:activated"
        )
        self.assertEqual(inventory(), {identifier: "connected"})
        self.assertTrue(vpn_command("disconnect", identifier)["requested"])
        nm.assert_called_with(
            "nmcli", "--wait", "0", "connection", "down", "uuid", identifier
        )

    @patch("vpn.sys.platform", "win32")
    @patch("vpn._windows")
    @patch("vpn._read")
    def test_unknown_and_option_like_profiles_rejected(self, read, win):
        win.return_value = [{"Name": "work", "ConnectionStatus": "Connected"}]
        self.assertEqual(vpn_command("list"), {"profiles": {"work": "connected"}})
        for name, state in (
            ("/disconnect", "Connected"),
            ("name", "Connecting"),
            ("a\nb", "Connected"),
        ):
            win.return_value = [{"Name": name, "ConnectionStatus": state}]
            if state == "Connected":
                self.assertFalse(vpn_status()["available"])
            else:
                self.assertEqual(vpn_status()["unknown"], 1)
                self.assertIn(
                    "unknown or changing", vpn_command("disconnect", name)["error"]
                )
            self.assertIn("error", vpn_command("disconnect", name))
        read.assert_not_called()
