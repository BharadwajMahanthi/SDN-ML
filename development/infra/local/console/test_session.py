"""Exercise the real child process and the same typed operations as the UI."""

import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from annulon_netlab import Network
from build_campus import campus
from lab_runner import executable
from lab_session import MAX_SESSIONS, Session, SessionError, Sessions
from packets import dissect


def switched(count=2):
    net = Network()
    sw = net.add_switch("access")
    for n in range(1, count + 1):
        net.add_link(net.add_host(f"desk-{n}"), sw, port2=n)
    return net


class Validation(unittest.TestCase):
    def test_bad_design_never_starts_a_process(self):
        for change in (
            {"port": True},
            {"nodes": [[]]},
            {"capture": "true"},
            {"network": {"tap": "h1-s1"}},
            {"args": ["status"]},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                Session({**switched()._spec(), **change})


@unittest.skipUnless(executable(), "Build the native release as a regular user")
class NativeSessions(unittest.TestCase):
    def test_capture_has_its_own_tap_and_no_effect_on_the_clock(self):
        net = switched()
        with net.session() as off, self.assertRaises(ValueError):
            off.pcap()
        with net.session(tap=("access", "desk-1")) as s:
            self.assertEqual(s.pcap(), b"")
            s.ping("h1", "h2", step=True)
            before = s.step()
            data = s.pcap()
            self.assertEqual(before, s.status())
            self.assertEqual(s.pcap(), data)
            first = dissect(executable(), data)["packets"]
            self.assertEqual(len(first), 1)
            self.assertEqual(first[0]["protocol"], "ARP")
            complete = s.resume()
            self.assertTrue(complete["delivered"])
            self.assertEqual(complete["recording"]["frames"], 4)
            self.assertEqual(complete["recording"]["skipped"], 0)
            saved = s.pcap()
            self.assertTrue(saved.startswith(data))
            self.assertEqual(len(dissect(executable(), saved)["packets"]), 4)
            s.set_link("desk-1", "access", False)
            self.assertFalse(s.ping("h1", "h2")["delivered"])
            self.assertEqual(saved, s.pcap())

    def test_paused_events_share_a_clock_and_the_cli_schedule(self):
        net = switched()
        with net.session() as s:
            net.set_link("desk-1", "access", False)
            first = s.ping("desk-1", "10.0.0.2", step=True)
            self.assertEqual(first, s.status())
            self.assertEqual(first["event"]["packet"]["protocol"], "ARP")
            ingress = s.step()
            self.assertEqual(len(ingress["metrics"]["learned"]), 1)
            cut = s.set_link("desk-2", "access", False)
            self.assertEqual(ingress["event"], cut["event"])
            self.assertEqual(
                ingress["metrics"],
                {**cut["metrics"], "links": ingress["metrics"]["links"]},
            )
            path = [
                (x["event"]["time"], x["event"]["reason"])
                for x in (first, ingress, s.step(), s.step())
            ]
            self.assertEqual(
                path, [(0, "sent"), (1, "ingress"), (1, "flood"), (1, "link-down")]
            )
            end = s.resume()
            self.assertIs(end["delivered"], False)
            self.assertEqual(end["metrics"]["elapsed_ms"], 2000)
            s.set_link("access", "desk-2", True)
            ok = s.ping("desk-1", "desk-2")
            self.assertTrue(ok["delivered"])
            self.assertEqual(ok["metrics"]["elapsed_ms"], 2009)
            self.assertEqual(len(ok["metrics"]["learned"]), 2)
            warm = s.ping("desk-1", "desk-2", step=True)
            self.assertEqual(warm["event"]["packet"]["protocol"], "ICMP")
        self.assertIsNotNone(s._process.poll())
        s.close()
        with self.assertRaises(SessionError):
            s.status()

    def test_http_request_and_return_are_independent_frames(self):
        with switched().session(port=8000) as s:
            state = s.run("http", "desk-1", "desk-2", step=True)
            seen = []
            for _ in range(100):
                if state["phase"] != "paused":
                    break
                event = state["event"]
                packet = event["packet"]
                if event["reason"] == "sent" and packet.get("payload_size"):
                    data = bytes.fromhex(packet["hex"])[-packet["payload_size"] :]
                    seen.append(data)
                    if data.startswith(b"HTTP/"):
                        self.assertEqual(packet["sport"], "8000")
                        s.set_link("desk-2", "access", False)
                        break
                state = s.step()
            request, response = seen
            self.assertIn(b"GET / HTTP/1.1\r\nHost: 10.0.0.2:8000\r\n", request)
            header, body = response.split(b"\r\n\r\n")
            self.assertIn(f"Content-Length: {len(body)}".encode(), header)
            self.assertIn(b"h2", body)
            failed = s.resume()
            self.assertFalse(failed["delivered"])
            self.assertNotIn("200 OK", failed["output"])
            s.set_link("desk-2", "access", True)
            self.assertTrue(s.run("http", "desk-1", "desk-2")["delivered"])

    def test_queued_arrivals_on_same_tick_are_discarded_on_a_cut(self):
        with switched(3).session() as s:
            state = s.ping("h1", "h3", step=True)
            for _ in range(12):
                event = state["event"]
                if event["node"] == "h2" and event["reason"] == "received":
                    break
                state = s.step()
            self.assertEqual(state["pending"], 1)
            self.assertEqual(s.set_link("h3", "s1", False)["pending"], 0)
            s.set_link("h3", "s1", True)
            # A later ARP retry may succeed. The first copy must be gone.
            self.assertGreater(s.step()["event"]["time"], event["time"])

    def test_routed_application_and_neighbor_aging(self):
        with campus(2).session() as s:
            a, b = "pc-1-1", "pc-2-1"
            http = s.run("http", a, b)
            self.assertIn("HTTP GET / 200 OK", http["output"])
            self.assertEqual(len(http["neighbors"]), 4)
            self.assertEqual(s.advance(60000)["neighbors"], [])
            self.assertTrue(s.run("udp", a, b)["delivered"])
            self.assertTrue(s.run("tcp", a, b)["delivered"])
            self.assertEqual(
                s.ping_all()["metrics"]["pairs"], {"sent": 12, "replies": 12}
            )

    def test_web_uses_the_answer_from_a_different_server(self):
        net = switched(3)

        def steps(name):
            state = s.run("web", "desk-1", "desk-2", step=True, query=name)
            sent = []
            for _ in range(120):
                if state["phase"] == "complete":
                    return state, sent
                event = state["event"]
                if event["reason"] == "sent":
                    sent.append(event["packet"])
                state = s.step()
            self.fail("Unexpected number of steps")

        with net.session() as s:
            missing, packets = steps("none.test")
            self.assertFalse(missing["delivered"])
            self.assertIn("NXDOMAIN", missing["lookup"])
            self.assertNotIn("TCP", [p["protocol"] for p in packets])
            ok, packets = steps("h3.test")
            self.assertTrue(ok["delivered"])
            self.assertIn("10.0.0.3", ok["lookup"])
            q, a = [p for p in packets if p["protocol"] == "DNS"]
            self.assertEqual((q["dst"], q["dport"]), ("10.0.0.2", "53"))
            self.assertEqual(a["message"], "h3.test = 10.0.0.3")
            get = next(p for p in packets if p.get("message", "").startswith("GET"))
            self.assertEqual(get["dst"], "10.0.0.3")
            self.assertIn("Host: h3.test:8080", get["message"])
            s.set_link("s1", "h2", False)
            timeout = s.run("web", "h1", "h2", query="h3.test")
            self.assertIn("timeout", timeout["lookup"])
            self.assertNotIn("HTTP", timeout["output"])
            for bad in ["h1.test", "a.test\nstatus", "unassigned.invalid", True]:
                with self.assertRaises(ValueError):
                    s.run("web", "h1", "h2", query=bad)
        self.assertTrue(net.run("web", "h1", "h2", query="h3.test", capture=True)["ok"])

    def test_link_settings_change_timing_and_other_ports_stay_learned(self):
        with switched().session() as s:
            base = s.ping("h1", "h2")["metrics"]["elapsed_ms"]
            s.ping("h1", "h2", step=True)
            s.set_delay("access", "desk-2", 10)
            s.set_rate("h2", "s1", 1)
            end = s.resume()
            self.assertGreater(end["metrics"]["elapsed_ms"] - base, base)
            link = next(e for e in end["metrics"]["links"] if "h2" in (e["a"], e["b"]))
            self.assertEqual((link["rate"], link["delay"]), (1, 10))
            self.assertFalse(
                any(e["rate"] for e in s.set_rate("h2", "s1", 0)["metrics"]["links"])
            )
            cut = s.set_link("h1", "s1", False)
            self.assertEqual([e["peer"] for e in cut["metrics"]["learned"]], ["h2"])

    def test_invalid_commands_fail_without_disturbing_a_pause(self):
        with switched().session() as s:
            with self.assertRaises(ValueError):
                s.step()
            for bad in [True, 0, 60001, "1"]:
                with self.assertRaises(ValueError):
                    s.advance(bad)
            start = s.ping("h1", "h2", step=True)
            for bad in [
                lambda: s.advance(1),
                lambda: s.ping("h1", "h2"),
                lambda: s.set_link("h1", "h2", True),
                lambda: s.set_link("h1", "s1", "false"),
                lambda: s.set_delay("h1", "s1", 11),
                lambda: s.set_rate("h1", "s1", -1),
                lambda: s.request("status\nquit"),
            ]:
                with self.assertRaises(ValueError):
                    bad()
            self.assertEqual(start, s.status())
            self.assertTrue(s.resume()["delivered"])
            for bad in ["demo", "ping\nquit", "unknown"]:
                with self.assertRaises(ValueError):
                    s.run(bad, "h1", "h2")

    def test_concurrent_steps_serialize_and_child_exit_is_final(self):
        with switched().session() as s, ThreadPoolExecutor(max_workers=2) as pool:
            s.ping("h1", "h2", step=True)
            results = list(pool.map(lambda _: s.step(), range(2)))
            self.assertEqual(sorted(r["revision"] for r in results), [2, 3])
            s._process.kill()
            s._process.wait(timeout=2)
            with self.assertRaises(SessionError):
                s.status()
            self.assertTrue(s._process.stdout.closed)

    def test_process_slot_limit_stale_actions_and_idle_reaping(self):
        manager = Sessions()
        self.addCleanup(manager.close)
        spec = {"action": "open", "design": switched()._spec()}
        opened = [manager.dispatch(spec) for _ in range(MAX_SESSIONS)]
        with self.assertRaises(SessionError):
            manager.dispatch(spec)
        cmd = {
            "action": "advance",
            "fields": {"ms": 50},
            "revision": 0,
            "session": opened[0]["session"],
        }
        self.assertEqual(manager.dispatch(cmd)["revision"], 1)
        with self.assertRaises(SessionError):
            manager.dispatch(cmd)
        self.assertEqual(
            manager.dispatch(dict(cmd, session=opened[1]["session"]))["metrics"][
                "elapsed_ms"
            ],
            50,
        )
        children = [s._process for s in manager._active.values()]
        with patch("lab_session.IDLE_SECONDS", 0):
            manager.expire()
        self.assertTrue(all(p.poll() is not None for p in children))
        with self.assertRaises(SessionError):
            manager.dispatch(cmd)

    def test_over_budget_response_terminates_child(self):
        with switched().session() as s, patch("lab_session.RESPONSE_LIMIT", 10):
            with self.assertRaises(SessionError):
                s.status()
            self.assertIsInstance(s._process, subprocess.Popen)
            self.assertIsNotNone(s._process.poll())
