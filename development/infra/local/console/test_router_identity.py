"""Negative controls for passive macOS gateway attribution and the public index."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ieee_registry as ieee
import network_view as view

HEADER = "Registry,Assignment,Organization Name,Organization Address\n"
SERVICE = "12345678-1234-1234-1234-123456789abc"
GLOBAL = f"PrimaryService : {SERVICE}\nPrimaryInterface : en0\nRouter : 192.0.2.1"
MAC = "00:11:22:33:44:55"
CURRENT = f"""InterfaceName : en0
Router : 192.0.2.1
NetworkSignature : IPv4.Router=192.0.2.1;IPv4.RouterHardwareAddress={MAC}"""
CHECK = "RouterARPVerified : TRUE"


class Identity(unittest.TestCase):
    def setUp(self):
        src = Path(__file__).resolve().parents[3] / "src"
        self.enterContext(patch.object(sys, "path", [str(src), *sys.path]))
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(Path, "home", return_value=Path(folder)))
        gateway = {"interface": "en0", "address": "192.0.2.1"}
        self.snapshot = {
            "gateways": [gateway],
            "local_site": {
                "devices": [{"role": "host"}, {**gateway, "role": "router"}]
            },
        }

    def identify(self, service=CURRENT, global_state=GLOBAL, check=CHECK, final=GLOBAL):
        with patch.object(
            view, "_read", side_effect=[global_state, service, check, final]
        ) as read:
            info = view._primary_router(self.snapshot)
        for call in read.call_args_list:
            if call.args[0] == "/usr/sbin/scutil":
                self.assertIn(
                    call.kwargs["query"],
                    [
                        "show State:/Network/Global/IPv4\n",
                        f"show State:/Network/Service/{SERVICE}/IPv4\n",
                    ],
                )
            else:
                self.assertEqual(call.args, ("/usr/sbin/ipconfig", "getsummary", "en0"))
        self.assertNotIn(MAC, json.dumps(info))
        self.assertNotIn(SERVICE, json.dumps(info))
        return info

    def test_public_lookup_only_after_all_sources_agree(self):
        self.assertEqual(self.identify()["registry"], "missing")
        with patch.object(ieee, "lookup") as lookup:
            for service in (
                CURRENT.replace("en0", "en1"),
                CURRENT.replace("192.0.2.1", "192.0.2.2"),
                CURRENT.replace(MAC, "02:11:22:33:44:55"),
                CURRENT.replace(MAC, "01:11:22:33:44:55"),
                CURRENT.replace(MAC, "00:00:00:00:00:00"),
                CURRENT.replace(MAC, "bad"),
                CURRENT + "\n" + CURRENT,
            ):
                self.assertNotEqual(self.identify(service)["status"], "observed")
            for which in ("PrimaryService", "Router", "PrimaryInterface"):
                self.assertNotEqual(
                    self.identify(final=GLOBAL.replace(which, "Missing"))["status"],
                    "observed",
                )
            self.assertEqual(
                self.identify(check=CHECK.replace("TRUE", "FALSE"))["status"],
                "unconfirmed",
            )
            self.assertEqual(
                self.identify(global_state=GLOBAL.replace(SERVICE, "malformed"))[
                    "status"
                ],
                "unsupported",
            )
            self.snapshot["local_site"]["devices"].pop()
            self.assertEqual(self.identify()["status"], "uncorroborated")
            lookup.assert_not_called()

    def test_complete_atomic_update_and_longest_prefix(self):
        def download(path):
            table = next(k for k, (_, p) in ieee.TABLES.items() if p == path)
            width = ieee.TABLES[table][0]
            return (
                HEADER + f"{table},{'001122334'[:width]},Organization {table},Country\n"
            ).encode()

        with patch.object(ieee, "_fetch", side_effect=download):
            self.assertEqual(ieee.update()["prefixes"], 3)
        self.assertEqual(self.identify()["organization"], "Organization MA-S")
        self.assertEqual(ieee.lookup("0011223FF")["organization"], "Organization MA-M")
        self.assertEqual(ieee.lookup("001122FFF")["organization"], "Organization MA-L")
        self.assertEqual(ieee.lookup("001123FFF")["registry"], "unknown")
        with patch.object(
            ieee, "_fetch", side_effect=[download("/oui/oui.csv"), OSError()]
        ):
            self.assertEqual(ieee.run_update()[1], 1)
        self.assertEqual(self.identify()["organization"], "Organization MA-S")
        ieee.registry_path().write_text("[]")
        self.assertEqual(self.identify()["registry"], "invalid")

    def test_ambiguous_and_malformed_registration(self):
        record = "MA-L,001122,Name,Country\n"
        rows = ieee._assignments("MA-L", (HEADER + record + record).encode())
        self.assertEqual(rows["001122"], "")
        for row in (
            "",
            record.replace("MA-L", "MA-S"),
            record.replace("001122", "short"),
            "MA-L,001122,a\n",
        ):
            with self.assertRaises(ValueError):
                ieee._assignments("MA-L", (HEADER + row).encode())

    def test_missing_or_stale_report_does_not_authorize_enrichment(self):
        with (
            patch.object(sys, "platform", "darwin"),
            patch.object(view, "_read", return_value=""),
            patch.object(view, "read_local_site", return_value={"status": "stale"}),
            patch.object(view, "_primary_router") as identity,
        ):
            for flag in (False, True):
                result = view.network_snapshot(include_sockets=False, local_report=flag)
                self.assertNotIn("router_identity", result)
            identity.assert_not_called()
