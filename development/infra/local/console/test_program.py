"""Programmable designs, browser declarations and the native datapath."""

import io
import json
import tempfile
import tokenize
import unittest
from pathlib import Path
from unittest.mock import patch

from annulon_netlab import Network
from build_campus import campus
from lab_runner import executable
from topology_source import build_network

SOURCE = """core = net.add_switch("core")
for floor in range(1,3):
    edge = net.add_switch(f"floor-{floor}")
    net.add_link(core, edge, port2=8)
    for desk in range(1,4):
        pc = net.add_host(f"pc-{floor}-{desk}")
        net.add_link(pc, edge, port2=desk)
"""


class Declarations(unittest.TestCase):
    def test_network_chassis_bounds_before_and_after_cabling(self):
        base = 's=net.add_switch("edge")\nr=net.add_router("gw")\n'
        equip = 'net.equip(s,chassis="s8")\nnet.equip(r,chassis="r2")\n'
        cable = "net.add_link(s,r,port1=8,port2=2)\n"
        build_network(base + equip + cable)
        for extra in (
            equip + cable.replace("=8", "=9"),
            equip + cable.replace("=2", "=3"),
            cable.replace("=8", "=9") + equip,
            'net.equip(s,chassis="r2")',
            'net.equip(r,chassis="r2",gpu="l4",cards=1)',
            equip + 'net.interface(r,3,"10.0.0.1/24")',
            'net.interface(r,3,"10.0.0.1/24")\n' + equip,
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                build_network(base + extra)

    def test_component_mismatches_are_rejected_before_project_export(self):
        for spec in [
            'profile="laptop", gpu="l4", cards=1',
            'profile="gpu", gpu="l4", cards=True',
            'profile="gpu", gpu="missing", cards=1',
            'profile="gpu", gpu="h100-sxm", cards=1',
            'profile="gpu", gpu="l4", cards=5',
            'profile="gpu", gpu="h200", cards=3',
            'profile="gpu", gpu="h200", cards=1, chassis="edge"',
            'profile="h", gpu="rtx5090", cards=1, psu=800',
            'profile="h", gpu="rtx4090", cards=1, chassis="tower"',
            'profile="h", gpu="rtx4090", cards=2, chassis="full", psu=1199',
            'profile="gpu", model="model", memory=12',
            'profile="gpu", floor=1',
        ]:
            with self.assertRaises(ValueError):
                build_network('x=net.add_host("a")\nnet.equip(x,' + spec + ")")

    def test_literal_and_loop_boundaries(self):
        full = "a" * 64
        allowed = [
            f'x="{full}"',
            f'x="{full}"\ny=f"{{x}}"',
            "x=65535",
            's=net.add_switch("edge")\nt=net.add_switch("office")\nnet.add_link(s,t,up=True,trunk=['
            + ",".join(map(str, range(1, 65)))
            + "])",
            "for i in range(64):\n" + "    a=1\n" * 7 + "a=2\n" * 63,
            "a=1\n#" + "a" * 8187,
        ]
        for source in allowed:
            build_network(source)
        for source in (
            "a=1.5",
            "a=65536",
            'a="' + full + 'z"',
            'a="' + full + '"\nb=f"{a}x"',
            'a=1\nb=f"{a!r}"',
            'a=1\nb=f"{a:10}"',
            "for i in [1,2]:\n    x=1",
            "for i in range(1):\n    for j in range(1):\n        for k in range(1):\n            for l in range(1):\n                x=1",
            "s=net.add_switch('edge')\nh=net.add_host('pc')\nx=net.add_link(h,s)",
            "s=net.add_switch('edge')\nt=net.add_switch('other')\nnet.add_link(s,t,trunk=[True])",
            "s=net.add_switch('edge')\nt=net.add_switch('other')\nnet.add_link(s,t,trunk=[1+1])",
        ):
            with self.subTest(source=source[:24]), self.assertRaises(ValueError):
                build_network(source)

    def test_syntax_errors_and_token_budget(self):
        code = "a = 3"
        count = len(list(tokenize.generate_tokens(io.StringIO(code).readline)))
        with (
            patch("topology_source.MAX_TOKENS", count - 1),
            self.assertRaises(ValueError),
        ):
            build_network(code)
        with self.assertRaisesRegex(ValueError, "near line 2"):
            build_network("x=2\ny=!")
        with self.assertRaisesRegex(ValueError, "^Line 2 ·"):
            build_network("for i in range(2):\n    net.invalid()")
        with self.assertRaisesRegex(ValueError, "^Line 1 ·"):
            build_network("for i in range(0):\n    x=1")

    def test_restricted_editor(self):
        for source in (
            None,
            "",
            "#",
            "import os",
            "net.save('file')",
            "net.ping_all()",
            "a = net.__dict__",
            "fn()",
            "net.add_link(net.add_host('x'),1)",
            "net.add_switch(f'{len([])}')",
            "x = 'x' * 10",
            "net = 2",
            "x=1\n" * 460,
            " " * 8193 + "x=1",
            "net.add_switch([1])",
            "for i in range(0):\n    x=1",
            "for i in range(65):\n    x=1",
            "for i in range(64):\n    for j in range(64):\n        x=1",
            "net.add_router('h1')",
            "net.add_host('a')\nnet.add_host('a')",
            "net.add_switch('s', t=1)",
            "net.add_host('x', ip='foo', ip='bar')",
        ):
            with self.subTest(source=str(source)[:32]), self.assertRaises(ValueError):
                build_network(source)

    def test_cable_reservation_and_identity(self):
        net = Network()
        sw, host = net.add_switch("office"), net.add_host("desk")
        net.add_link("office", host, port1=5)
        second = net.add_host("next")
        for kwargs in ({"port1": 5}, {"port2": 1}, {"port1": False}, {"trunk": [10]}):
            with self.assertRaises(ValueError):
                net.add_link(sw, second, **kwargs)
        net.add_link(sw, second, port1=6)
        with self.assertRaises(ValueError):
            net.set_link("desk", "next", True)
        with self.assertRaises(ValueError):
            net.set_link(sw, host, "false")

    def test_invalid_build(self):
        for source in (
            "net.add_host('only')",
            SOURCE + "net.add_link('floor-1', 'floor-2')",
            SOURCE + "net.add_router('orphan')",
            SOURCE.replace("port2=8", "port2=8,tunnel=True"),
            SOURCE.replace("port2=8", "port2=8,tunnel='false'"),
            SOURCE.replace("port2=desk", "port2=1"),
        ):
            with self.assertRaises(ValueError):
                build_network(source).project()


@unittest.skipUnless(executable(), "requires native release binary")
class Program(unittest.TestCase):
    def test_chassis_forward_across_vlans_or_two_routers_and_recover(self):
        for routed in (False, True):
            with self.subTest(routed=routed):
                net = Network()
                a = net.add_host("workstation", ip="10.1.0.20/24", gateway="10.1.0.1")
                b = net.add_host("compute", ip="10.2.0.20/24", gateway="10.2.0.1")
                net.equip(a, profile="laptop")
                net.equip(b, profile="gpu", gpu="l4", cards=1)
                s = net.add_switch("distribution")
                net.equip(s, chassis="s24")
                net.add_link(a, s, port2=24, vlan=10)
                if routed:
                    t = net.add_switch("access")
                    net.equip(t, chassis="s8")
                    net.add_link(b, t, port2=8, vlan=20)
                    west, east = net.add_router("west"), net.add_router("east")
                    net.equip(west, chassis="r2")
                    net.equip(east, chassis="r4")
                    net.add_link(s, west, port1=1, port2=1, vlan=10)
                    net.add_link(t, east, port1=1, port2=1, vlan=20)
                    net.add_link(west, east, port1=2, port2=4)
                    net.interface(west, 1, "10.1.0.1/24")
                    net.interface(east, 1, "10.2.0.1/24")
                    net.interface(west, 2, "10.12.0.1/30")
                    net.interface(east, 4, "10.12.0.2/30")
                    net.route(west, "10.2.0.0/24", "10.12.0.2")
                    net.route(east, "10.1.0.0/24", "10.12.0.1")
                    cable = (west, east)
                else:
                    net.add_link(b, s, port2=2, vlan=20)
                    net.interface(s, 10, "10.1.0.1/24")
                    net.interface(s, 20, "10.2.0.1/24")
                    cable = (s, a)
                self.assertTrue(net.ping(a, b)["ok"])
                net.set_link(*cable, False)
                failed = net.ping(a, b)
                self.assertFalse(failed["ok"])
                self.assertIn("timeout", failed["output"])
                net.set_link(*cable, True)
                self.assertTrue(net.ping(a, b)["ok"])

    def test_network_chassis_survive_native_validation(self):
        design = build_network("""
s=net.add_switch("edge")
r=net.add_router("gw")
h=net.add_host("desk")
net.equip(s,chassis="s8")
net.equip(r,chassis="r2")
net.add_link(s,r,port1=8,port2=2)
net.add_link(h,s)
net.interface(r,2,"10.0.0.254/24")
""").project()
        self.assertEqual(
            {n["hardware"]["chassis"] for n in design["nodes"] if "hardware" in n},
            {"s8", "r2"},
        )

    def test_gpu_project_and_fifth_floor_loss_recovery(self):
        net = build_network("""core=net.add_switch("core")
for floor in range(1,6):
    s=net.add_switch(f"edge-{floor}")
    net.equip(s,floor=f"{floor}")
    net.add_link(core,s,port2=24)
    h=net.add_host(f"pc-{floor}")
    net.equip(h,profile="laptop",floor=f"{floor}")
    net.add_link(h,s)
x=net.add_host("inference")
net.equip(x,profile="gpu",gpu="l4",cards=2,model="model",memory=16,replicas=2)
net.add_link(x,"edge-5")""")
        nodes = net.project()["nodes"]
        self.assertEqual(nodes[-1]["hardware"]["boards"], ["l4", "l4"])
        nodes[-1]["hardware"]["boards"].clear()
        self.assertEqual(len(net.project()["nodes"][-1]["hardware"]["boards"]), 2)
        for up in (True, False, True):
            net.set_link("core", "edge-5", up)
            run = net.run("http", "pc-1", "inference")
            self.assertIn("elapsed_ms", run["metrics"])
            self.assertIs(run["ok"], up)
            self.assertTrue(net.ping("pc-1", "pc-2")["ok"])

    def test_two_center_layout_groups_each_lan(self):
        project = campus(2).project()
        nodes = {n["name"]: n for n in project["nodes"]}
        self.assertEqual(nodes["edge-1"]["y"], nodes["edge-2"]["y"])
        self.assertEqual(nodes["floor-1"]["y"], nodes["floor-2"]["y"])
        for i in (1, 2):
            switch = nodes[f"floor-{i}"]
            for j in (1, 2):
                host = nodes[f"pc-{i}-{j}"]
                self.assertGreater(host["y"], switch["y"])
                self.assertEqual(host["x"] < 400, switch["x"] < 400)
        pair = build_network(
            'a=net.add_router("a")\nb=net.add_router("b")\nnet.add_link(a,b)'
        )
        left, right = pair.project()["nodes"]
        self.assertEqual(left["y"], right["y"])
        self.assertNotEqual(left["x"], right["x"])

    def test_editor_project_round_trip(self):
        net = build_network(SOURCE)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "project.json"
            net.save(path)
            with self.assertRaises(FileExistsError):
                net.save(path)
            project = json.loads(path.read_text())
            self.assertEqual(project, net.project())
            self.assertEqual([len(project[k]) for k in ("nodes", "links")], [9, 8])
            self.assertEqual(project["links"][0]["ports"], {"s1": 1, "s2": 8})
            self.assertEqual(
                net.ping_all()["metrics"]["pairs"], {"replies": 30, "sent": 30}
            )
            self.assertTrue(net.ping("pc-1-1", "10.0.0.6")["ok"])

    def test_wire_visibility(self):
        def packets(net, tap):
            result = net.run("udp", "pc-1-1", "pc-2-1", port=4040, tap=tap)
            self.assertTrue(result["ok"])
            return [p for p in result["decode"]["packets"] if p["protocol"] != "ARP"]

        wire = ("edge-1", "edge-2")
        protected = campus(1)
        for clear in (
            packets(campus(1, tunnel=False), wire),
            packets(protected, ("pc-1-1", "floor-1")),
        ):
            self.assertEqual([p["dport"] for p in clear], ["4040"])
            self.assertTrue(bytes.fromhex(clear[0]["hex"]).endswith(b"annulon-netlab"))
        transit = packets(protected, wire)
        self.assertGreaterEqual(len(transit), 3)
        self.assertTrue(
            all(p["protocol"] == "UDP" and p["dport"] == "51820" for p in transit)
        )
        self.assertFalse(
            any(b"annulon-netlab" in bytes.fromhex(p["hex"]) for p in transit)
        )

    def test_routed_failure_recovery_and_independent_state(self):
        net = campus(2)

        def ping():
            return net.ping("pc-2-1", "pc-1-1")

        self.assertTrue(ping()["ok"])
        net.set_link("edge-2", "edge-1", False)
        failure = ping()
        self.assertFalse(failure["ok"])
        self.assertIn("timeout", failure["output"])
        self.assertTrue(campus(1).ping_all()["ok"])
        net.set_link("edge-1", "edge-2", True)
        self.assertTrue(ping()["ok"])
        project = net.project()
        project["links"][-1]["tunnel"] = False
        self.assertIs(net.project()["links"][-1]["tunnel"], True)

    def test_large_lan_and_routed_campus(self):
        for net in (
            build_network(
                's=net.add_switch("edge")\nfor i in range(32):\n    h=net.add_host(f"pc-{i}")\n    net.add_link(h,s)'
            ),
            campus(16),
        ):
            run = net.ping_all()
            self.assertEqual(run["metrics"]["pairs"], {"replies": 992, "sent": 992})
            self.assertTrue(run["ok"])
