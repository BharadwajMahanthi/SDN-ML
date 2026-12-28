"""Local console contracts. Test copies of recordings are never written back."""

import base64
import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

from build_campus import campus
from evidence import agent_tail, run_view, snapshot
from lab_runner import executable
from local_server import server

ROOT = next(
    p
    for p in Path(__file__).resolve().parents
    if (p / "docs/capabilities.json").is_file()
)
EVIDENCE = ROOT / "docs/evidence"
MAC = "v2-tel-01-refmac-broker-verify"
LINUX = "kf-132-refvm-separated-chain"


class EvidenceTests(unittest.TestCase):
    def test_mac_run_1_keeps_correction_and_run_2_keeps_scope(self):
        original = run_view(EVIDENCE / (MAC + "-run1.json"), MAC + "-run1")
        self.assertEqual(
            original["answers"]["an_unknown_uid_is_given_no_descriptor"], "NOT_RUN"
        )
        self.assertEqual(original["verdict"], "INCONCLUSIVE")
        current = run_view(EVIDENCE / (MAC + ".json"), MAC)
        self.assertEqual((current["verified"], current["profile"]), (22, "REF-MAC"))

    def test_incomplete_record_cannot_retain_verified(self):
        doc = json.loads((EVIDENCE / (MAC + ".json")).read_bytes())
        doc["answers"].pop(next(iter(doc["answers"])))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "partial.json"
            path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                run_view(path, MAC)

    def test_mislabeled_profile_cannot_keep_verified(self):
        doc = json.loads((EVIDENCE / (MAC + ".json")).read_bytes())
        doc["profile"] = "REF-VM"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "wrong.json"
            path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                run_view(path, MAC)

    def test_linux_controls_when_available(self):
        if not (EVIDENCE / (LINUX + ".json")).exists():
            self.skipTest("KF-132 artifact not installed")
        rows = {r["key"]: r for r in snapshot(ROOT)["runs"]}
        self.assertEqual(rows[LINUX]["verified"], 14)
        self.assertEqual(rows[LINUX]["traffic"]["contained_bystander"], "OPEN")
        self.assertEqual(rows[LINUX + "-control"]["verdict"], "INCONCLUSIVE")
        self.assertEqual(rows[LINUX + "-run1-refuted"]["verdict"], "REFUTED")
        self.assertEqual(
            rows["kf-141-refvm-stale-buffer-control"]["verdict"], "REFUTED"
        )

    def test_empty_repository_has_no_positive_results(self):
        with tempfile.TemporaryDirectory() as folder:
            view = snapshot(Path(folder))
            self.assertTrue(view["issues"])
            self.assertEqual(view["runs"], [])
            self.assertEqual(view["capabilities"], [])

    def test_measurements_cannot_contradict_success(self):
        cases = [(MAC, "measurements", "attribution", "missed", 1)]
        if (EVIDENCE / (LINUX + ".json")).exists():
            cases += [
                (LINUX, "traffic", "contained_bystander", "TIMEOUT"),
                (LINUX, "traffic", "recovered_workload", "TIMEOUT"),
                (LINUX, "privilege_separation_exercised", False),
            ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "contradiction.json"
            for name, *fields, value in cases:
                with self.subTest(name=name, field=fields[-1]):
                    record = json.loads((EVIDENCE / (name + ".json")).read_bytes())
                    target = record
                    for field in fields[:-1]:
                        target = target[field]
                    target[fields[-1]] = value
                    path.write_text(json.dumps(record))
                    with self.assertRaises(ValueError):
                        run_view(path, name)

    def test_duplicate_json_fields_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_text('{"answers": {}, "answers": {}}')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                run_view(path, MAC)


class AgentTests(unittest.TestCase):
    def test_agent_redaction_limit_and_interrupted_append(self):
        record = {
            "observations": 2,
            "findings": 1,
            "trustworthy_absence": False,
            "liveness": "DEGRADED",
            "normalization": {"dropped": 0},
            "outcomes": [{"action": "denied", "finding": "private-test-marker"}],
        }
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "turns.jsonl"
            file.write_text((json.dumps(record) + "\n") * 80 + '{"observations":')
            data = agent_tail(file)
            self.assertEqual(len(data), 60)
            self.assertEqual(data[-1]["actions"], {"denied": 1})
            self.assertNotIn("private-test-marker", json.dumps(data))
            self.assertFalse(data[-1]["trustworthy_absence"])
            for field, value in (
                ("trustworthy_absence", "false"),
                ("findings", True),
                ("observations", -1),
                ("liveness", "ok"),
                ("outcomes", {}),
            ):
                file.write_text(json.dumps({**record, field: value}) + "\n")
                with self.assertRaises(
                    TypeError if field == "outcomes" else ValueError
                ):
                    agent_tail(file)


class BoundaryTests(unittest.TestCase):
    def start(self, enabled=False):
        self.http = server(ROOT, None, 0, enabled)
        thread = threading.Thread(
            target=self.http.serve_forever, args=(0.02,), daemon=True
        )
        thread.start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)

    def request(self, path, method="GET", body=None, **headers):
        client = HTTPConnection("127.0.0.1", self.http.server_port, timeout=3)
        self.addCleanup(client.close)
        client.request(method, path, body=body, headers=headers)
        res = client.getresponse()
        if body is None:
            res.read()
        return res

    def test_same_origin_and_no_arbitrary_files(self):
        self.start()
        url = "/api/overview"
        headers = {"X-Annulon": "console"}
        self.assertEqual(self.request("/api/session", "POST", **headers).status, 403)
        self.assertEqual(self.request(url).status, 403)
        for key, value in (
            ("Host", "example.invalid"),
            ("Origin", "https://example.invalid"),
            ("Sec-Fetch-Site", "cross-site"),
        ):
            self.assertEqual(self.request(url, **headers, **{key: value}).status, 403)
        self.assertEqual(self.request("/../evidence.py").status, 404)
        self.assertEqual(
            self.request("/api/demo/linear,4", "POST", **headers).status, 403
        )
        res = self.request(url, **headers)
        self.assertEqual(res.status, 200)
        self.assertEqual(res.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", res.headers["Content-Security-Policy"])

    def test_opt_in_still_requires_same_origin_and_known_preset(self):
        self.start(enabled=True)
        headers = {"X-Annulon": "console", "Origin": "https://example.invalid"}
        self.assertEqual(self.request("/api/session", "POST", **headers).status, 403)
        self.assertEqual(
            self.request("/api/demo/linear,4", "POST", **headers).status, 403
        )
        headers["Origin"] = "http://127.0.0.1:" + str(self.http.server_port)
        self.assertEqual(
            self.request("/api/demo/linear,33", "POST", **headers).status, 404
        )

    @unittest.skipUnless(executable(), "Requires the local release binary")
    def test_step_over_loopback_and_refuse_duplicates(self):
        self.start(enabled=True)

        def post(data, status=200):
            headers = {
                "X-Annulon": "console",
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{self.http.server_port}",
            }
            res = self.request("/api/session", "POST", json.dumps(data), **headers)
            self.assertEqual(res.status, status)
            payload = res.read()
            return json.loads(payload) if status == 200 else None

        opened = post({"action": "open", "design": campus(1)._spec(capture=True)})
        base = {
            "session": opened["session"],
            "revision": 0,
            "action": "start",
            "fields": {"mode": "ping", "source": "h1", "destination": "h2"},
        }
        for fields in (
            {"self": ""},
            {"operation": "quit"},
            {"command": "stats"},
            dict(base["fields"], mode="demo"),
        ):
            post(dict(base, fields=fields), 400)
        self.assertEqual(post(base)["phase"], "paused")
        self.assertIn("error", post(base))
        done = post(dict(base, revision=1, fields={}, action="resume"))
        self.assertTrue(done["delivered"])
        close = dict(base, revision=2, fields={}, action="close")
        data = post(dict(close, action="pcap"))
        self.assertEqual(data["revision"], 2)
        self.assertGreater(data["recording"]["frames"], 0)
        self.assertEqual(
            len(base64.b64decode(data["capture"], validate=True)),
            data["recording"]["bytes"],
        )
        self.assertEqual(post(close)["phase"], "closed")
        self.assertIn("error", post(close))
