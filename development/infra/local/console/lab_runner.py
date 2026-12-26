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
NODE = re.compile(r"[hs](?:[1-9]|[12][0-9]|3[0-2])")
SUMMARY = re.compile(r"(\d+) virtual ms, (\d+) frames emitted by hosts")
COUNTERS = re.compile(
    r"([hs]\d+)-([hs]\d+) (up|down) \d+ ms, (?:unlimited|\d+ Mbps), "
    r"(\d+) frames admitted, (\d+) dropped"
)


def executable() -> Path | None:
    binary = (
        Path(__file__).resolve().parent.parent
        / "netlab/target/release"
        / ("annulon-netlab.exe" if os.name == "nt" else "annulon-netlab")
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


def plan(spec: dict) -> tuple[str, list[str], list[str]]:
    """Check the wire format here. Rust owns topology semantics and execution."""
    _check(
        type(spec) is dict
        and spec.keys()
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
    nodes, links = spec["nodes"], spec["links"]
    _check(type(nodes) is list and 3 <= len(nodes) <= 64)
    _check(all(type(n) is str and NODE.fullmatch(n) for n in nodes))
    _check(len(set(nodes)) == len(nodes) and type(spec["capture"]) is bool)
    _check(type(links) is list and 2 <= len(links) <= 63)
    attached, pairs, commands = set(), [], []
    for link in links:
        _check(type(link) is dict and link.keys() == {"a", "b", "up", "delay", "rate"})
        a, b, up, ms, rate = (link[k] for k in ("a", "b", "up", "delay", "rate"))
        _check(a in nodes and b in nodes and type(up) is bool)
        _check(type(ms) is int and 1 <= ms <= 10)
        _check(type(rate) is int and 0 <= rate <= 1000)
        attached.update((a, b))
        pairs.append(f"{a}-{b}")
        if not up:
            commands.append(f"link {a} {b} down")
        if ms != 1:
            commands.append(f"delay {a} {b} {ms}")
        if rate:
            commands.append(f"rate {a} {b} {rate}")
    _check(attached == set(nodes), "Connect every node before running.")
    mode, src, dst = spec["mode"], spec["source"], spec["destination"]
    hosts = sorted((n for n in nodes if n.startswith("h")), key=lambda n: int(n[1:]))
    _check(mode in ("ping", "udp", "tcp", "demo", "pingall"))
    _check(src in hosts and dst in hosts and src != dst, "Choose two different hosts.")
    if mode == "demo":
        _check(
            (src, dst) == (hosts[0], hosts[-1]),
            "The recovery demo uses the first and last hosts.",
        )
    port = spec["port"]
    _check(type(port) is int and 1 <= port <= 65535)
    settings = ["--service-port", str(port)]
    addresses = spec["addresses"]
    _check(type(addresses) is dict and addresses.keys() == set(hosts))
    for name, raw in addresses.items():
        _check(type(raw) is str and len(raw) <= 18)
        network = ipaddress.IPv4Interface(raw)
        _check(str(network) == raw)
        settings.extend(["--address", name + "=" + str(network)])
    commands.extend(
        [
            mode if mode in ("demo", "pingall") else f"{src} {mode} {dst}",
            "forwarding",
            "stats",
        ]
    )
    return "links," + ",".join(pairs), commands, settings


def _metrics(output: str) -> dict:
    stats = {}
    learned = []
    links = []
    for line in output.splitlines():
        if match := re.fullmatch(r"learned (s\d+) ([0-9a-fA-F-]{17}) ([sh]\d+)", line):
            learned.append({"switch": match[1], "mac": match[2], "peer": match[3]})
        elif match := SUMMARY.fullmatch(line):
            stats = {"elapsed_ms": int(match[1]), "frames": int(match[2])}
        elif match := COUNTERS.fullmatch(line):
            links.append(
                {
                    "a": match[1],
                    "b": match[2],
                    "up": match[3] == "up",
                    "admitted": int(match[4]),
                    "dropped": int(match[5]),
                }
            )
    return {**stats, "links": links, "learned": learned}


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
                argv.extend(["--capture", str(path)])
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
                    "duplicate IPv4 address",
                    "invalid IPv4 prefix",
                    "expected a unicast",
                    "network and broadcast",
                    "invalid link ",
                    "duplicate link ",
                    "links must form ",
                    "at least two hosts",
                    "demo requires the target link",
                )
                message = (
                    error
                    if (
                        error.startswith(allowed)
                        or re.fullmatch(r"h\d+ needs exactly one switch", error)
                    )
                    and len(error) < 110
                    and error.isprintable()
                    else "The lab could not start this topology."
                )
                return {"ok": False, "output": message}
            if len(output) > 131072 or any(
                not (c.isprintable() or c in "\r\n") for c in output
            ):
                return {"ok": False, "output": "Netlab returned unusable output."}
            metrics = _metrics(output)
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
