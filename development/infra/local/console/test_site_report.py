"""Offline projection and the loopback, opt-in site report boundary."""

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

import local_server
from evidence import MAX_FILE, read_artifact
from site_report import (
    MAX_CHANGES,
    MAX_DEVICES,
    MAX_FINDINGS,
    MAX_REPORTS,
    project_site,
    read_site,
)


def report():
    return {
        "version": 1,
        "source": "test-collector",
        "observed_at": 100,
        "valid_for_s": 30,
        "devices": [
            {"id": "A", "capabilities": ["router", "bridge"], "floor": "1"},
            {"id": "B", "capabilities": ["bridge"], "floor": "5"},
            {"id": "C", "capabilities": []},
            {
                "id": "D",
                "capabilities": ["server", "gpu"],
                "service": {"model": "example", "ready": 1, "desired": 2},
            },
        ],
        "neighbors": [
            ["A", "1", "B", "24"],
            ["B", "24", "A", "1"],
            ["B", "2", "D", "nic"],
        ],
    }


class Waiting(unittest.TestCase):
    def test_a_browsers_burst_of_connections_waits_instead_of_being_reset(self):
        with tempfile.TemporaryDirectory() as folder:
            with local_server.server(Path(folder), None, 0, False) as http:
                port = http.server_port
                # All queued before the first is accepted.
                clients = [
                    socket.create_connection(("127.0.0.1", port), 5) for _ in range(30)
                ]
                try:
                    for c in clients:
                        c.sendall(
                            b"GET /network.js HTTP/1.0\r\nHost: 127.0.0.1:%d\r\n\r\n"
                            % port
                        )
                    worker = threading.Thread(target=http.serve_forever, daemon=True)
                    worker.start()
                    try:
                        for c in clients:
                            self.assertIn(b"200", c.recv(64))
                    finally:
                        http.shutdown()
                        worker.join()
                finally:
                    for c in clients:
                        c.close()


class SiteProjection(unittest.TestCase):
    def test_saved_discovery_exports_before_and_after_cut(self):
        evidence = Path(__file__).resolve().parents[4] / "docs" / "evidence"
        for run in range(1, 4):
            artifact, _ = read_artifact(evidence / f"discovery-01-refvm-run{run}.json")
            for case, count in (("baseline", 6), ("cable_cut", 5)):
                doc = artifact["runs"][case]["site"]
                projected = project_site(doc, doc["observed_at"])
                self.assertEqual(
                    sum(link["state"] == "reciprocal" for link in projected["links"]),
                    count,
                )
                self.assertEqual(len(projected["devices"]), len(doc["devices"]))
            empty = artifact["runs"]["control_wrong_secret"]["site"]
            with self.assertRaises(ValueError):
                project_site(empty, empty["observed_at"])

    def test_roles_service_and_unknowns(self):
        doc = report()
        doc["neighbors"] += [["A", "1", "B", "24"], ["A", "3", "E", "nic"]]
        view = project_site(doc, 129)
        self.assertEqual(view["status"], "reported")
        self.assertEqual(view["devices"][0]["role"], "routing switch")
        self.assertEqual(view["devices"][2]["role"], "unknown")
        self.assertEqual(view["devices"][3]["service"]["shortfall"], 1)
        self.assertCountEqual(
            [l["state"] for l in view["links"]],
            ["reciprocal", "one-sided", "unlisted peer"],
        )
        self.assertEqual(view["without_reciprocal"], ["C", "D"])
        self.assertEqual(project_site(doc, 130)["status"], "stale")

    def test_conflicting_claim_invalidates_both_directions(self):
        doc = report()
        doc["neighbors"].append(["C", "3", "B", "24"])
        view = project_site(doc, 101)
        self.assertEqual(view["without_reciprocal"], list("ABCD"))
        self.assertEqual(sum(l["state"] == "conflict" for l in view["links"]), 2)
        doc["neighbors"].reverse()
        self.assertEqual(project_site(doc, 101), view)

    def test_reject_partial_malformed_future_and_oversize(self):
        doc = report()
        for change in [
            {"version": True},
            {"source": "<output>"},
            {"valid_for_s": 0},
            {"valid_for_s": 3601},
            {"observed_at": 102},
            {"observed_at": False},
            {"payload": "not projected"},
            {"devices": []},
            {"devices": doc["devices"] * 2},
            {"devices": [{"id": "X", "capabilities": ["unknown"]}]},
            {"devices": [{"id": "X", "capabilities": ["bridge", "bridge"]}]},
            {
                "devices": [
                    {
                        "id": "X",
                        "capabilities": [],
                        "service": {"model": "x", "ready": True, "desired": 1},
                    }
                ]
            },
            {"devices": [{}] * (MAX_DEVICES + 1)},
            {"neighbors": [[]] * (MAX_REPORTS + 1)},
            {"neighbors": [["X", "1", "B", "24"]]},
            {"neighbors": [["A", "1", "A", "2"]]},
            {"neighbors": [["A", "1", "B"]]},
            {"neighbors": [["A", "1", "B", {}]]},
        ]:
            with self.assertRaises(ValueError):
                project_site({**doc, **change}, 101)

    def test_version_two_adds_attributed_changes_and_warnings(self):
        entry = {"kind": "host_moved", "subject": "02:00 <b>", "detail": "from A 1"}
        doc = {
            **report(),
            "version": 2,
            "findings": [{**entry, "kind": "odd", "device": "A"}],
            "findings_total": 7,
            "changes": [{**entry, "at": 90}],
            "hosts_omitted": 3,
        }
        view = project_site(doc, 101)
        self.assertEqual(view["version"], 2)
        for name in ("findings", "findings_total", "changes", "hosts_omitted"):
            self.assertEqual(view[name], doc[name])
        self.assertNotIn("changes", project_site(report(), 101))
        full = {**doc, "changes": doc["changes"] * MAX_CHANGES}
        self.assertEqual(len(project_site(full, 101)["changes"]), MAX_CHANGES)
        bad_rows = [
            {**entry},
            {**entry, "at": True},
            {**entry, "at": -1},
            {**entry, "at": 1, "more": 1},
            {**entry, "at": 1, "device": "Z"},
            {**entry, "at": 1, "kind": "Host moved"},
            {**entry, "at": 1, "detail": "line\nbreak"},
            {**entry, "at": 1, "detail": "x" * 241},
            {**entry, "at": 1, "subject": 5},
            [],
        ]
        for change in [
            *({"changes": [row]} for row in bad_rows),
            {"changes": doc["changes"] * (MAX_CHANGES + 1)},
            {"changes": None},
            {"findings": doc["findings"] * (MAX_FINDINGS + 1), "findings_total": 999},
            {"findings_total": 0},
            {"hosts_omitted": -1},
            {"version": 1},
            {"version": 3},
            {"version": 2.0, "devices": []},
        ]:
            with self.subTest(change=str(change)[:80]), self.assertRaises(ValueError):
                project_site({**doc, **change}, 101)
        for name in ("findings", "findings_total", "changes", "hosts_omitted"):
            with self.assertRaises(ValueError):
                project_site({k: v for k, v in doc.items() if k != name}, 101)

    def test_file_replacement_size_duplicate_keys_and_privacy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "site.json"
            self.assertEqual(read_site(path), {"status": "unavailable"})
            for raw in [
                b'{"version":1,"version":2}',
                b"[]",
                b"[" * 2000,
                b"x" * (MAX_FILE + 1),
                b"\xff",
            ]:
                path.write_bytes(raw)
                self.assertEqual(read_site(path), {"status": "invalid"})
            path.write_text(json.dumps(report()))
            first = read_site(path)
            self.assertEqual(first["status"], "stale")
            new = path.with_suffix(".new")
            new.write_text(json.dumps({**report(), "observed_at": int(time.time())}))
            new.replace(path)
            self.assertNotEqual(first["sha256"], read_site(path)["sha256"])
            if os.name != "nt":
                new.symlink_to(path)
                self.assertEqual(read_site(new), {"status": "invalid"})

    def test_authorized_refresh_only_and_no_carryover(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch("network_view._read", return_value=""),
            patch.object(local_server, "vpn_status", return_value={}),
        ):
            path = Path(folder) / "site.json"
            with local_server.server(
                Path(folder), None, 0, False, True, site_report=path
            ) as http:

                def get(headers):
                    client = HTTPConnection("127.0.0.1", http.server_port, timeout=4)
                    try:
                        client.request("GET", "/api/network", headers=headers)
                        response = client.getresponse()
                        return response.status, response.read()
                    finally:
                        client.close()

                worker = threading.Thread(target=http.serve_forever, daemon=True)
                worker.start()
                try:
                    auth = {
                        "X-Annulon": "console",
                        "Origin": f"http://127.0.0.1:{http.server_port}",
                    }
                    self.assertEqual(get({})[0], 403)
                    self.assertEqual(
                        get({**auth, "Origin": "https://example.org"})[0], 403
                    )
                    self.assertEqual(
                        json.loads(get(auth)[1])["site"], {"status": "unavailable"}
                    )
                    new = path.with_suffix(".new")
                    new.write_text(
                        json.dumps({**report(), "observed_at": int(time.time())})
                    )
                    new.replace(path)
                    self.assertEqual(
                        json.loads(get(auth)[1])["site"]["status"], "reported"
                    )
                    path.write_text("not a report")
                    self.assertEqual(
                        json.loads(get(auth)[1])["site"], {"status": "invalid"}
                    )
                finally:
                    http.shutdown()
                    worker.join()
