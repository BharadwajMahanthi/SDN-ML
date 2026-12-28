"""Translate a bounded canvas experiment into native Netlab arguments."""

import base64
import ipaddress
import os
import re
import subprocess
import tempfile
from pathlib import Path

from packets import MAX_CAPTURE, dissect

TOPOLOGIES = ("linear,4", "single,4", "tree,2,2")
NODE = re.compile(r"[hsr](?:[1-9]|[12][0-9]|3[0-2])")
PORT_RANGES = {"h": (0, 0), "s": (1, 63), "r": (1, 8)}
MAX_NODES = 64
MAX_LINKS = 63
SUMMARY = re.compile(r"(\d+) virtual ms, (\d+) frames emitted by hosts")
COUNTERS = re.compile(
    r"([hsr]\d+)-([hsr]\d+) (up|down) (\d+) ms, (?:unlimited|(\d+) Mbps), "
    r"(\d+) frames admitted, (\d+) dropped"
)


def executable(*, observer: bool = False) -> Path | None:
    name = "annulon-observe" if observer else "annulon-netlab"
    binary = (
        Path(__file__).resolve().parent.parent
        / "netlab/target/release"
        / (name + ".exe" if os.name == "nt" else name)
    )
    if (
        binary.resolve() != binary
        or not binary.is_file()
        or not os.access(binary, os.X_OK)
    ):
        return None
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return None
    return binary


def _check(condition, message="Invalid topology or traffic settings."):
    if not condition:
        raise ValueError(message)


def _network_args(config, hosts, nodes, pairs, capture):
    """Allow structured network settings only. The native layer owns routing semantics."""
    _check(
        type(config) is dict
        and config.keys()
        <= {"access", "trunks", "svis", "gateways", "tap", "interfaces", "routes"}
    )
    if "interfaces" in config or "routes" in config:
        _check(any(n.startswith("r") for n in nodes))
    args = []

    def entries(key, limit):
        obj = config.get(key, {})
        _check(type(obj) is dict and len(obj) <= limit)
        return obj.items()

    def vlan(v):
        _check(type(v) is int and 1 <= v <= 4094)
        return str(v)

    def interface(value):
        _check(
            type(value) is str
            and len(value) <= 18
            and str(ipaddress.IPv4Interface(value)) == value
        )
        return value

    def attached(port):
        _check(type(port) is str)
        a, _, b = port.partition("-")
        _check(a in nodes and b in nodes and (port in pairs or f"{b}-{a}" in pairs))
        return a, b

    for h, v in entries("access", 63):
        if h not in hosts:
            a, b = attached(h)
            _check(a.startswith("s") and b.startswith("r"))
        args.extend(["--access", h + "=" + vlan(v)])
    for pair, allowed in entries("trunks", 126):
        a, b = attached(pair)
        _check(a.startswith("s") and b.startswith("s"))
        _check(type(allowed) is list and 1 <= len(allowed) <= 64)
        ids = [vlan(i) for i in allowed]
        _check(len(set(ids)) == len(ids))
        args.extend(["--trunk", pair + "=" + ",".join(ids)])
    for key, value in entries("svis", 64):
        _check(type(key) is str)
        sw, _, num = key.partition(".")
        _check(
            sw in nodes
            and sw.startswith("s")
            and re.fullmatch(r"[1-9]\d{0,3}", num)
            and vlan(int(num)) == num
        )
        args.extend(["--svi", key + "=" + interface(value)])
    for key, value in entries("interfaces", 126):
        _check(type(key) is str)
        router, _, number = key.partition(".")
        _check(
            router in nodes and router.startswith("r") and re.fullmatch("[1-8]", number)
        )
        args.extend(["--interface", key + "=" + interface(value)])
    for key, value in entries("routes", 128):
        _check(type(key) is str)
        router, _, prefix = key.partition("=")
        _check(router in nodes and router.startswith("r") and len(prefix) <= 18)
        _check(str(ipaddress.IPv4Network(prefix)) == prefix)
        _check(type(value) is str and str(ipaddress.IPv4Address(value)) == value)
        args.extend(["--route", key + "," + value])
    for h, addr in entries("gateways", 32):
        _check(
            h in hosts
            and type(addr) is str
            and str(ipaddress.IPv4Address(addr)) == addr
        )
        args.extend(["--gateway", h + "=" + addr])
    if config.get("tap") is not None:
        _check(capture)
        attached(config["tap"])
        args.extend(["--tap", config["tap"]])
    return args


def check_link_setting(kind: str, value: int) -> None:
    _check(
        type(value) is int
        and (
            (kind == "delay" and 1 <= value <= 10)
            or (kind == "rate" and 0 <= value <= 1000)
        )
    )


def _prepare(
    spec: dict, *, trace: bool = True
) -> tuple[str, list[str], list[str], list[str]]:
    """One path for cabling, link changes, addresses and native settings."""
    nodes, links = spec["nodes"], spec["links"]
    _check(type(nodes) is list and 2 <= len(nodes) <= MAX_NODES)
    _check(all(type(n) is str and NODE.fullmatch(n) for n in nodes))
    _check(len(set(nodes)) == len(nodes) and type(spec["capture"]) is bool)
    _check(type(links) is list and 1 <= len(links) <= MAX_LINKS)
    attached, pairs, commands = set(), [], []
    bindings = []
    used = set()
    for link in links:
        _check(
            type(link) is dict
            and link.keys() - {"ports", "tunnel"} == {"a", "b", "up", "delay", "rate"}
        )
        a, b, up, ms, rate = (link[k] for k in ("a", "b", "up", "delay", "rate"))
        _check(a in nodes and b in nodes and type(up) is bool)
        check_link_setting("delay", ms)
        check_link_setting("rate", rate)
        _check(type(link.get("tunnel", False)) is bool)
        if link.get("tunnel"):
            _check(
                a.startswith("r") and b.startswith("r"),
                "WireGuard requires two routers.",
            )
            bindings.extend(["--tunnel", f"{a}-{b}"])
        if "ports" in link:
            ports = link["ports"]
            _check(type(ports) is dict and ports.keys() == {a, b} and a != b)
            for local, peer in ((a, b), (b, a)):
                number = ports[local]
                start, end = PORT_RANGES[local[0]]
                _check(type(number) is int and start <= number <= end)
                _check((local, number) not in used, "Port is already connected.")
                used.add((local, number))
                bindings.extend(["--port", f"{local}-{peer}={number}"])
        attached.update((a, b))
        pairs.append(f"{a}-{b}")
        if not up:
            commands.append(f"link {a} {b} down")
        if ms != 1:
            commands.append(f"delay {a} {b} {ms}")
        if rate:
            commands.append(f"rate {a} {b} {rate}")
    _check(attached == set(nodes), "Connect every node before running.")
    hosts = sorted((n for n in nodes if n.startswith("h")), key=lambda n: int(n[1:]))
    port = spec["port"]
    _check(type(port) is int and 1 <= port <= 65535)
    settings = ["--service-port", str(port), *bindings]
    addresses = spec["addresses"]
    _check(type(addresses) is dict and addresses.keys() == set(hosts))
    for name, raw in addresses.items():
        _check(type(raw) is str and len(raw) <= 18)
        network = ipaddress.IPv4Interface(raw)
        _check(str(network) == raw)
        settings.extend(["--address", name + "=" + str(network)])
    if "network" in spec:
        if trace:
            settings.append("--trace")
        settings.extend(
            _network_args(spec["network"], hosts, nodes, pairs, spec["capture"])
        )
    return "links," + ",".join(pairs), commands, settings, hosts


def validate_network(spec: dict) -> dict:
    """Ask the native parser to construct the graph without sending traffic."""
    topology, commands, settings, _ = _prepare(spec)
    return _run(topology, [*commands, "stats"], False, settings)


def plan(spec: dict) -> tuple[str, list[str], list[str]]:
    """Check the wire format here. Rust owns topology semantics and execution."""
    _check(
        type(spec) is dict
        and spec.keys() - {"network", "query"}
        == {
            "nodes",
            "links",
            "mode",
            "source",
            "destination",
            "capture",
            "addresses",
            "port",
        }
    )
    topology, commands, settings, hosts = _prepare(spec)
    commands.extend([traffic_command(spec, hosts), "forwarding", "stats"])
    return topology, commands, settings


def traffic_command(spec: dict, hosts: list[str]) -> str:
    mode, src, dst = spec["mode"], spec["source"], spec["destination"]
    _check(type(mode) is str and type(src) is str and type(dst) is str)
    _check(mode in ("ping", "udp", "tcp", "http", "dns", "web", "demo", "pingall"))
    if mode != "ping":
        _check(
            src in hosts and dst in hosts and src != dst, "Choose two different hosts."
        )
    if "query" in spec:
        query = spec["query"]
        _check(
            mode in ("dns", "web")
            and type(query) is str
            and re.fullmatch(r"[a-z0-9]{1,63}\.test", query)
        )
        _check(mode != "web" or query != f"{src}.test", "Choose another host for HTTP.")
        return f"{src} {mode} {dst} {query}"
    if mode == "demo":
        _check(
            (src, dst) == (hosts[0], hosts[-1]),
            "The recovery demo uses the first and last hosts.",
        )
    if mode == "ping":
        dst = next(
            (n for n, ip in spec["addresses"].items() if ip.partition("/")[0] == dst),
            dst,
        )
        # Only canonical, validated lab interface IPs may become command arguments.
        interfaces = spec.get("network", {}).get("interfaces", {})
        routers = {key.partition(".")[0] for key in interfaces}
        targets = {
            cidr.partition("/")[0]: key.partition(".")[0]
            for key, cidr in interfaces.items()
        }
        _check(type(src) is str and (src in hosts or src in routers))
        _check(type(dst) is str and (dst in hosts or dst in targets))
        _check(src != targets.get(dst, dst), "Choose two different devices.")
    return mode if mode in ("demo", "pingall") else f"{src} {mode} {dst}"


def _metrics(output: str) -> dict:
    stats = {}
    learned = []
    links = []
    events = []
    for line in output.splitlines():
        if match := re.fullmatch(
            r"event (\d+) ([shr]\d+) ([shr]\d+) (\d+) ([a-z-]+)", line
        ):
            events.append(
                {
                    "time": int(match[1]),
                    "node": match[2],
                    "peer": match[3],
                    "vlan": int(match[4]),
                    "reason": match[5],
                }
            )
        elif match := re.fullmatch(
            r"learned (s\d+) ([0-9a-fA-F-]{17}) ([shr]\d+)(?: vlan (\d+))?", line
        ):
            learned.append(
                {
                    "switch": match[1],
                    "mac": match[2],
                    "peer": match[3],
                    "vlan": int(match[4] or 1),
                }
            )
        elif match := re.fullmatch(r"pingall (\d+)/(\d+) replies", line):
            stats["pairs"] = {"replies": int(match[1]), "sent": int(match[2])}
        elif match := SUMMARY.fullmatch(line):
            stats.update(elapsed_ms=int(match[1]), frames=int(match[2]))
        elif match := COUNTERS.fullmatch(line):
            links.append(
                {
                    "a": match[1],
                    "b": match[2],
                    "up": match[3] == "up",
                    "delay": int(match[4]),
                    "rate": int(match[5] or 0),
                    "admitted": int(match[6]),
                    "dropped": int(match[7]),
                }
            )
    return {
        **stats,
        "links": links,
        "learned": learned,
        "events": events,
        "truncated": "trace truncated" in output.splitlines(),
    }


def _check_output(output: str) -> bool:
    return len(output) <= 131072 and all(c.isprintable() or c in "\r\n" for c in output)


def _run(
    topology: str,
    commands: list[str],
    capture: bool = False,
    settings: list[str] | None = None,
) -> dict:
    binary = executable()
    if binary is None:
        return {
            "ok": False,
            "output": "Install the Netlab release and use a regular account.",
        }
    argv = [str(binary), "--topo", topology, *(settings or [])]
    for cmd in commands:
        argv.extend(["--run", cmd])
    try:
        with tempfile.TemporaryDirectory(prefix="annulon-netlab-") as work:
            path = Path(work) / "lab.pcap"
            if capture:
                argv.extend(["--capture", str(path), "--capture-if-traffic"])
            proc = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                cwd=binary.parent,
                timeout=10,
                check=False,
            )
            output = proc.stdout.decode("utf-8", "replace").strip()
            # The native publication message contains a temporary path.
            output = "\n".join(
                line for line in output.splitlines() if not line.startswith("PCAP ")
            )
            if not output:
                # Only expose topology diagnostics from the fixed Rust schema.
                error = (
                    proc.stderr.decode("utf-8", "replace")
                    .strip()
                    .removeprefix("Error: ")
                )
                allowed = (
                    "overlapping connected routes",
                    "next hop must be directly connected",
                    "next hop cannot be a local address",
                    "invalid router interface",
                    "no free ports on device",
                    "invalid VLAN interface",
                    "gateway must be on the host subnet",
                    "duplicate IPv4 address",
                    "invalid IPv4 prefix",
                    "expected a unicast",
                    "network and broadcast",
                    "invalid link ",
                    "duplicate link ",
                    "links must form ",
                    "switch-only loop",
                    "WireGuard needs addresses",
                    "at least two hosts",
                    "demo requires the target link",
                )
                message = (
                    error
                    if (
                        error.startswith(allowed)
                        or re.fullmatch(r"h\d+ needs exactly one attachment", error)
                    )
                    and len(error) < 110
                    and error.isprintable()
                    else "The lab could not start this topology."
                )
                return {"ok": False, "output": message}
            if not _check_output(output):
                return {"ok": False, "output": "Netlab returned unusable output."}
            metrics = _metrics(output)
            output = "\n".join(
                line for line in output.splitlines() if not line.startswith("event ")
            )
            complete = "elapsed_ms" in metrics and bool(metrics["links"])
            result = {
                "ok": proc.returncode == 0 and complete,
                "exit_code": proc.returncode,
                "output": output,
                "metrics": metrics,
            }
            if capture:
                if (
                    path.is_file()
                    and not path.is_symlink()
                    and 24 < path.stat().st_size <= MAX_CAPTURE
                ):
                    raw = path.read_bytes()
                    result["capture"] = base64.b64encode(raw).decode("ascii")
                    result["decode"] = dissect(binary, raw)
                elif (
                    "No frames at capture point. No file saved." in output.splitlines()
                ):
                    result["capture_empty"] = True
                else:
                    result["capture_error"] = (
                        "No complete capture within the 2 MiB download limit."
                    )
            return result
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "output": "Netlab unavailable or timed out."}


def experiment(spec: dict) -> dict:
    topology, commands, settings = plan(spec)
    return _run(topology, commands, spec["capture"], settings)


def demo(topology: str) -> dict:
    if topology not in TOPOLOGIES:
        return {
            "ok": False,
            "output": "Choose an installed, unprivileged Netlab preset.",
        }
    return _run(topology, ["demo", "stats"])
