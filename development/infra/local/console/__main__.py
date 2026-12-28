"""Entry point for the local Annulon console. Run this directory with Python."""

import argparse
import json
import sys
from pathlib import Path

from evidence import RUNS, snapshot
from lab_runner import TOPOLOGIES, demo, executable
from local_server import serve
from network_view import network_snapshot, observe_adapter
from packets import inspect_file
from site_report import read_site
from vpn import vpn_command


def main() -> int:
    parser = argparse.ArgumentParser(prog="annulon-console")
    parser.add_argument(
        "--json", action="store_true", help="print projected data as JSON"
    )
    commands = parser.add_subparsers(required=True, dest="command")
    commands.add_parser(
        "update-registry",
        help="download public IEEE assignments for offline gateway identification",
    )
    publish = commands.add_parser(
        "publish-local",
        help="publish private workstation observations without probing devices",
    )
    publish.add_argument(
        "--once", action="store_true", help="publish one snapshot and exit"
    )
    commands.add_parser("status", help="list recorded verifier runs")
    commands.add_parser(
        "capabilities", help="list declared capabilities by reference profile"
    )
    commands.add_parser("show", help="inspect a verifier artifact").add_argument(
        "key", choices=RUNS
    )
    commands.add_parser(
        "agent", help="read the most recent complete JSONL turns"
    ).add_argument("report", type=Path)
    commands.add_parser("lab", help="run the native Netlab demo").add_argument(
        "--topology", choices=TOPOLOGIES, default="linear,4"
    )
    inspect = commands.add_parser(
        "inspect", help="create a private offline HTML packet inspector"
    )
    inspect.add_argument("capture", type=Path)
    inspect.add_argument("html", type=Path)
    network = commands.add_parser(
        "network",
        help="one passive snapshot of addresses, gateways, neighbors and connected peers",
    )
    commands.add_parser(
        "site", help="project an authorized collector report offline"
    ).add_argument("report", type=Path)
    vpn = commands.add_parser(
        "vpn", help="inspect or request changes to your system VPN profiles"
    )
    vpn.add_argument("action", choices=("status", "list", "connect", "disconnect"))
    vpn.add_argument("profile", nargs="?", help="exact identifier from vpn list")
    web = commands.add_parser("serve", help="serve the console on IPv4 loopback")
    web.add_argument(
        "--port", type=int, default=0, help="default asks the OS for a free port"
    )
    web.add_argument(
        "--report", type=Path, help="operator-selected agent stdout JSONL file"
    )
    web.add_argument(
        "--enable-lab", action="store_true", help="allow the built-in userspace demos"
    )
    web.add_argument(
        "--enable-network", action="store_true", help="allow local OS network snapshots"
    )
    for command in (web, network):
        command.add_argument(
            "--local-report",
            action="store_true",
            help="read the separate workstation site.json",
        )
        command.add_argument(
            "--site-report",
            type=Path,
            help="read a local site report on each authorized network refresh",
        )
    observe = commands.add_parser(
        "observe", help="sample local Ethernet metadata for up to two seconds"
    )
    observe.add_argument("interface")
    for command in (web, observe):
        command.add_argument(
            "--transport",
            action="store_true",
            help="include IP protocol and port numbers using a 128-byte sample prefix",
        )
    web.add_argument(
        "--observe-interface",
        help="permit explicit header sampling only on this adapter with --enable-network",
    )
    args = parser.parse_args()
    if args.command == "update-registry":
        from ieee_registry import run_update

        report, status = run_update()
        print(json.dumps(report))
        return status
    if args.command == "publish-local":
        from local_inventory import publish

        return publish(once=args.once)
    if args.command == "vpn":
        result = vpn_command(args.action, args.profile)
        print(json.dumps(result, indent=None if args.json else 2))
        return int("error" in result or result.get("available") is False)
    if args.command == "observe":
        result = observe_adapter(args.interface, transport=args.transport)
        print(json.dumps(result, indent=None if args.json else 2))
        return 1 if "error" in result else 0
    if args.command == "inspect":
        try:
            engine = executable()
            if not engine:
                parser.error(
                    "Build Netlab in release mode first and use a regular account."
                )
            count = inspect_file(engine, args.capture, args.html)
        except ValueError as exc:
            parser.error(str(exc))
        except OSError:
            parser.error("Cannot read capture or create new HTML file.")
        print(
            json.dumps({"frames": count})
            if args.json
            else f"{count} frames. The private report contains raw bytes."
        )
        return 0
    if args.command == "site":
        site = read_site(args.report)
        print(json.dumps(site, indent=None if args.json else 2))
        return 0 if site["status"] == "reported" else 1
    if args.command == "network":
        record = network_snapshot(args.site_report, local_report=args.local_report)
        print(json.dumps(record, indent=None if args.json else 2))
        return 1 if record["issues"] else 0
    root = next(
        (
            p
            for p in Path(__file__).resolve().parents
            if (p / "docs/capabilities.json").is_file()
        ),
        None,
    )
    if args.command == "lab":
        result = demo(args.topology)
        print(json.dumps(result) if args.json else result["output"])
        return 0 if result["ok"] else 1
    if root is None:
        parser.error("Run inside an Annulon checkout with docs/capabilities.json")
    if args.command == "serve":
        if not 0 <= args.port <= 65535:
            parser.error("Expected a port from 0 to 65535")
        if args.observe_interface and not args.enable_network:
            parser.error("--observe-interface requires --enable-network")
        if args.site_report and not args.enable_network:
            parser.error("--site-report requires --enable-network")
        if args.local_report and not args.enable_network:
            parser.error("--local-report requires --enable-network")
        if args.transport and not args.observe_interface:
            parser.error("--transport requires --observe-interface")
        return serve(
            root,
            args.report,
            args.port,
            args.enable_lab,
            args.enable_network,
            args.observe_interface,
            args.transport,
            args.site_report,
            args.local_report,
        )

    data = snapshot(root, getattr(args, "report", None))
    if args.command == "show":
        run = next((r for r in data["runs"] if r["key"] == args.key), None)
        if not run:
            parser.error("Missing or invalid artifact")
        if args.json:
            print(json.dumps(run))
        else:
            print(run["title"], run["verdict"], run["profile"], run["started"])
            print(run["file"], run["sha256"])
            if run["note"]:
                print(run["note"])
            for field in ("answers", "metrics", "traffic"):
                for label, value in run[field].items():
                    print(f"{value!s:16} {label}")
        return 0
    if args.command == "agent":
        rows = data["turns"]
        if not rows:
            parser.error("No complete valid agent report available")
        print(
            json.dumps(rows)
            if args.json
            else "\n".join(
                f"{r['liveness']:14} observations={r['observations']} findings={r['findings']} "
                f"dropped={r['dropped']} trustworthy_absence={r['trustworthy_absence']} actions={r['actions']}"
                for r in rows
            )
        )
    elif args.command == "capabilities":
        rows = data["capabilities"]
        if not rows:
            parser.error("Invalid capability registry")
        print(
            json.dumps(rows)
            if args.json
            else "\n".join(
                f"{r['status']:18} {r['id']:42} {', '.join(r['profiles']) or '-'}"
                for r in rows
            )
        )
    elif args.json:
        print(json.dumps(data))
    else:
        for r in data["runs"]:
            print(
                f"{r['verdict']:14} {r['verified']:2}/{len(r['answers']):<2} {r['profile']:12} {r['key']}"
            )
        for issue in data["issues"]:
            print(issue, file=sys.stderr)
    return int(args.command == "status" and bool(data["issues"]))


if __name__ == "__main__":
    raise SystemExit(main())
