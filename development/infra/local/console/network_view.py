"""Read this workstation's OS tables. No network probes, name lookups or payloads."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

from site_report import read_local_site, read_site

# Bound each local tool separately and never include its diagnostics in the API.
MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 512


def _read(*args: str, query: str | None = None) -> str:
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE if query else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as p:
        timer = threading.Timer(4, p.kill)
        timer.start()
        try:
            if query:
                with p.stdin:
                    p.stdin.write(query.encode("ascii"))
            data = p.stdout.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                p.kill()
                raise ValueError("output limit")
            if p.wait() != 0:
                raise OSError("collector unavailable")
            return data.decode("utf-8")
        finally:
            timer.cancel()


def _address(raw: str) -> str:
    addr = ipaddress.ip_address(raw.split("%")[0])
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _mac_interfaces():
    name = None
    for line in _read("/sbin/ifconfig", "-a").splitlines():
        if line and not line[0].isspace():
            name = line.partition(":")[0]
        elif name and (fields := line.split()) and fields[0] in ("inet", "inet6"):
            marker = "netmask" if fields[0] == "inet" else "prefixlen"
            prefix = None
            if marker in fields:
                try:
                    raw = fields[fields.index(marker) + 1]
                    if marker == "netmask":
                        mask = str(ipaddress.IPv4Address(int(raw, 16)))
                        prefix = ipaddress.IPv4Network(("0.0.0.0", mask)).prefixlen
                        if str(ipaddress.IPv4Network((0, prefix)).netmask) != mask:
                            prefix = None  # IPv4Network also accepts inverse masks.
                    else:
                        prefix = int(raw)
                except (IndexError, ValueError):
                    # Keep the address for socket attribution without a prefix.
                    prefix = None
            yield name, fields[1], prefix


def _mac_sockets(text: str):
    for line in text.splitlines():
        if line.startswith("n") and "->" in line:
            local, remote = line[1:].split("->", 1)
            src, _, sport = local.rpartition(":")
            dst, _, dport = remote.rpartition(":")
            yield src.strip("[]"), int(sport), dst.strip("[]"), int(dport)


def _linux(tool: str, *args: str) -> str:
    for parent in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        candidate = Path(parent) / tool
        if candidate.is_file():
            return _read(str(candidate), *args)
    raise OSError("iproute2 missing")


def _linux_sockets(text: str):
    for line in text.splitlines():
        local, remote = line.split()[-2:]
        src, _, sport = local.rpartition(":")
        dst, _, dport = remote.rpartition(":")
        if dst not in ("*", "0.0.0.0", "[::]"):
            yield src.strip("[]"), int(sport), dst.strip("[]"), int(dport)


def _windows(table: str):
    # Queries are constants and receive no user-supplied host, address or command.
    queries = {
        "vpn": "Get-VpnConnection | Select-Object Name,ConnectionStatus",
        "interfaces": "Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,PrefixLength",
        "routes": "Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } | Select-Object InterfaceAlias,NextHop",
        "tcp": "Get-NetTCPConnection | Where-Object { $_.State -eq 'Established' } | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort",
        "neighbors": "Get-NetNeighbor | Where-Object { $_.State -notin 'Unreachable','Incomplete' } | Select-Object InterfaceAlias,IPAddress,LinkLayerAddress",
    }
    cmd = (
        Path(os.environ["SystemRoot"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    raw = _read(
        str(cmd),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "ConvertTo-Json -Compress -InputObject @(" + queries[table] + ")",
    )
    rows = json.loads(raw)
    if type(rows) is not list:
        raise ValueError("invalid inventory")
    return rows


def _connections(kind):
    if sys.platform == "darwin":
        flags = ("-iTCP", "-sTCP:ESTABLISHED") if kind == "tcp" else ("-iUDP",)
        yield from _mac_sockets(_read("/usr/sbin/lsof", "-nP", *flags, "-Fn"))
    elif sys.platform.startswith("linux"):
        yield from _linux_sockets(
            _linux(
                "ss",
                "-H",
                "-n",
                "-t" if kind == "tcp" else "-u",
                "state",
                "established",
            )
        )
    elif sys.platform == "win32" and kind == "tcp":
        for row in _windows("tcp"):
            yield (
                row["LocalAddress"],
                row["LocalPort"],
                row["RemoteAddress"],
                row["RemotePort"],
            )
    else:
        raise OSError("socket type unavailable")


def _interfaces():
    if sys.platform == "darwin":
        yield from _mac_interfaces()
    elif sys.platform.startswith("linux"):
        for item in json.loads(_linux("ip", "-j", "addr", "show")):
            for addr in item.get("addr_info", []):
                yield item["ifname"], addr["local"], addr.get("prefixlen")
    elif sys.platform == "win32":
        for item in _windows("interfaces"):
            yield item["InterfaceAlias"], item["IPAddress"], item.get("PrefixLength")
    else:
        raise OSError("unsupported OS")


def _mac_gateways(text: str):
    for line in text.splitlines():
        cols = line.split()
        if cols and cols[0] == "default":
            _, gateway, flags, interface, *_ = cols
            # Require up and gateway. Ignore direct, reject and blackhole routes.
            if {"U", "G"} <= set(flags) and not {"R", "B"}.intersection(flags):
                yield interface, gateway


def _gateways(family: int | None):
    if sys.platform == "darwin":
        yield from _mac_gateways(
            _read("/usr/sbin/netstat", "-rn", "-f", "inet" if family == 4 else "inet6")
        )
    elif sys.platform.startswith("linux"):
        for row in json.loads(
            _linux("ip", "-j", f"-{family}", "route", "show", "default")
        ):
            for hop in row.get("nexthops", [row]):
                if hop.get("gateway"):
                    yield hop["dev"], hop["gateway"]
    elif sys.platform == "win32":
        for row in _windows("routes"):
            yield row["InterfaceAlias"], row["NextHop"]
    else:
        raise OSError("unsupported platform")


def _mac_cache(text: str, ipv6: bool):
    for line in text.splitlines():
        cols = line.split()
        if ipv6:
            if len(cols) >= 4 and not line.startswith("Neighbor"):
                yield cols[2], cols[0], cols[1]
        elif len(cols) >= 6 and cols[2] == "at" and cols[4] == "on":
            yield cols[5], cols[1].strip("()"), cols[3]


def _platform_cache():
    if sys.platform == "win32":
        for row in _windows("neighbors"):
            yield row["InterfaceAlias"], row["IPAddress"], row["LinkLayerAddress"]
    elif sys.platform.startswith("linux"):
        for row in json.loads(_linux("ip", "-j", "neigh", "show")):
            if row.get("lladdr") and not {"FAILED", "INCOMPLETE"}.intersection(
                row.get("state", [])
            ):
                yield row["dev"], row["dst"], row["lladdr"]
    else:
        raise OSError("unsupported platform")


def _unicast(mac: str) -> bool:
    # Retain no hardware identifiers. A cached binding doesn't prove presence.
    if not isinstance(mac, str) or not re.fullmatch(
        r"(?i)[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}", mac
    ):
        return False
    octets = [int(b, 16) for b in re.split("[:-]", mac)]
    return bool(any(octets)) and not octets[0] & 1


def _usable(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast)


def _state_value(state: str, key: str) -> str:
    values = re.findall(rf"(?m)^[ \t]*{re.escape(key)}[ \t]*:[ \t]*(\S+)[ \t]*$", state)
    if len(values) != 1:
        raise ValueError("Missing or conflicting network state")
    return values[0]


def _binding_scope(key: bytes, mac: str) -> str:
    # Comparable only within this running console. Never send a hardware address.
    octets = bytes(int(b, 16) for b in re.split("[:-]", mac))
    return hmac.digest(key, octets, "sha256").hex()


def _primary_router(snapshot: dict, scope_key: bytes | None = None) -> dict:
    """Use local SystemConfiguration state only. Retain no hardware identifiers."""
    from ieee_registry import lookup

    def state(key):
        return _read("/usr/sbin/scutil", query=f"show State:/Network/{key}\n")

    try:
        global_state = state("Global/IPv4")
        name = _state_value(global_state, "PrimaryInterface")
        service = _state_value(global_state, "PrimaryService")
        address = str(ipaddress.IPv4Address(_state_value(global_state, "Router")))
        if not re.fullmatch(r"en[0-9]+", name) or not re.fullmatch(
            r"(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", service
        ):
            return {"status": "unsupported"}
        pair = {"interface": name, "address": address}
        report = snapshot["local_site"]
        if pair not in snapshot["gateways"] or not any(
            p["role"] == "router" and p["interface"] == name and p["address"] == address
            for p in report["devices"]
        ):
            return {"status": "uncorroborated"}
        current = state(f"Service/{service}/IPv4")
        signature = _state_value(current, "NetworkSignature")
        prefix = f"IPv4.Router={address};IPv4.RouterHardwareAddress="
        if (
            _state_value(current, "InterfaceName") != name
            or _state_value(current, "Router") != address
            or not signature.startswith(prefix)
        ):
            return {"status": "conflict"}
        mac = signature[len(prefix) :]
        if "-" in mac or not _unicast(mac) or int(mac.split(":")[0], 16) & 2:
            return {"status": "unassigned"}
        summary = _read("/usr/sbin/ipconfig", "getsummary", name)
        if _state_value(summary, "RouterARPVerified") != "TRUE":
            return {"status": "unconfirmed"}
        refreshed = state("Global/IPv4")
        if any(
            _state_value(refreshed, k) != value
            for k, value in (
                ("PrimaryInterface", name),
                ("PrimaryService", service),
                ("Router", address),
            )
        ):
            return {"status": "conflict"}
        key = "".join(o.zfill(2) for o in mac.upper().split(":"))[:9]
        result = {**pair, "status": "observed", **lookup(key)}
        if scope_key:
            result["scope"] = _binding_scope(scope_key, mac)
        return result
    except (OSError, ValueError):
        return {"status": "unavailable"}


def _scope_peers(snapshot: dict, neighbors: list, scope_key: bytes) -> None:
    """Keep prior observations only behind one unambiguous gateway binding."""
    view = snapshot["workstation"]
    identity = snapshot.get("router_identity", {})
    routers = {
        (p["interface"], p["address"]) for p in view["peers"] if p["role"] == "router"
    }
    if identity:
        if identity["status"] != "observed":
            return
        primary = (identity["interface"], identity["address"])
        if primary not in routers:
            return
        routers = {primary}
    if len(routers) != 1:
        return
    name, address = routers.pop()
    bindings = {
        _binding_scope(scope_key, mac)
        for interface, raw, mac in neighbors
        if interface == name and _unicast(mac) and _address(raw) == address
    }
    if identity:
        bindings.add(identity["scope"])
    if len(bindings) > 1:
        view["binding_conflict"] = True
    elif bindings:
        view["scope"] = {
            "interface": name,
            "address": address,
            "binding": bindings.pop(),
        }


def network_snapshot(
    site_report: Path | None = None,
    *,
    local_report: bool = False,
    include_sockets: bool = True,
    scope_key: bytes | None = None,
) -> dict:
    """Capture each source independently. Absence of a row cannot attest absence."""
    issues = []

    def collect(label, source):
        try:
            return list(source())
        except (OSError, ValueError, IndexError, KeyError, TypeError, AttributeError):
            issues.append(f"{label} unavailable or unreadable.")
        return []

    interfaces = collect("Interfaces", _interfaces)
    streams = [
        (*row, kind.upper())
        for kind in (("tcp", "udp") if include_sockets else ())
        for row in collect(kind.upper() + " sockets", lambda k=kind: _connections(k))
    ]
    if sys.platform == "darwin":
        neighbors = collect(
            "IPv4 cache", lambda: _mac_cache(_read("/usr/sbin/arp", "-an"), False)
        )
        neighbors += collect(
            "IPv6 cache", lambda: _mac_cache(_read("/usr/sbin/ndp", "-an"), True)
        )
    else:
        neighbors = collect("Neighbor cache", _platform_cache)
    if sys.platform == "win32":
        gateways = collect("Default routes", lambda: _gateways(None))
    else:
        gateways = collect("IPv4 routes", lambda: _gateways(4))
        gateways += collect("IPv6 routes", lambda: _gateways(6))
    result = project(
        [(name, ip) for name, ip, _ in interfaces], streams, neighbors, issues, gateways
    )
    partial = bool(issues)
    if local_report:
        result["local_site"] = read_local_site()
        if result["local_site"]["status"] != "reported":
            issues.append("Local inventory " + result["local_site"]["status"] + ".")
        elif sys.platform == "darwin":
            result["router_identity"] = _primary_router(
                result, scope_key if include_sockets and not partial else None
            )
    if include_sockets:
        from local_inventory import workstation_view

        result["workstation"] = workstation_view(result, interfaces, partial=partial)
        if scope_key and not partial:
            _scope_peers(result, neighbors, scope_key)
            result.get("router_identity", {}).pop("scope", None)
    if site_report is not None:
        result["site"] = read_site(site_report)
        status = result["site"]["status"]
        if status != "reported":
            issues.append(f"Site report {status}.")
    return result


def project(interfaces, streams, neighbors, issues, gateways=()):
    bindings = {}
    cache = set()
    routes = set()
    flows = set()
    skipped = 0

    def interface_address(name, raw):
        if not isinstance(name, str) or not name or len(name) > 128:
            raise ValueError("invalid interface name")
        return _address(raw)

    for name, raw in interfaces:
        try:
            addr = interface_address(name, raw)
            if _usable(addr):
                bindings.setdefault(addr, set()).add(name)
        except (ValueError, AttributeError):
            skipped += 1
    stats = {"rows": 0, "local": 0, "unresolved": 0, "excluded": 0, "duplicate": 0}
    for name, raw, mac in neighbors:
        stats["rows"] += 1
        try:
            addr = interface_address(name, raw)
            if addr in bindings:
                stats["local"] += 1
            elif not _usable(addr):
                stats["excluded"] += 1
            elif not _unicast(mac):
                stats["unresolved"] += 1
            elif (name, addr) in cache:
                stats["duplicate"] += 1
            else:
                cache.add((name, addr))
        except (ValueError, AttributeError):
            skipped += 1
            stats["excluded"] += 1
    for name, raw in gateways:
        try:
            addr = interface_address(name, raw)
            if _usable(addr) and addr not in bindings:
                routes.add((name, addr))
        except (ValueError, AttributeError):
            skipped += 1
    for src, sport, dst, dport, protocol in streams:
        try:
            src, dst = _address(src), _address(dst)
            if not _usable(dst) or dst in bindings:
                continue
            if (
                type(sport) is not int
                or type(dport) is not int
                or not (0 < sport <= 65535 and 0 < dport <= 65535)
            ):
                raise ValueError("invalid port")
            names = bindings.get(src, set())
            interface = next(iter(names)) if len(names) == 1 else None
            flows.add((src, sport, dst, dport, interface, protocol))
        except (ValueError, AttributeError, TypeError):
            skipped += 1
    if skipped:
        issues.append(f"{skipped} invalid address records skipped.")
    if not bindings:
        issues.append("No non-loopback interface addresses observed.")

    def bounded(label, rows):
        if len(rows) > MAX_ROWS:
            issues.append(f"{label} limited to {MAX_ROWS} of {len(rows)} rows.")
        return sorted(rows)[:MAX_ROWS]

    return {
        "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "platform": sys.platform,
        "issues": issues,
        "cache_stats": stats,
        "interfaces": [
            {"name": n, "address": a}
            for n, a in bounded(
                "Addresses", [(n, a) for a, v in bindings.items() for n in v]
            )
        ],
        "neighbors": [
            {"interface": n, "address": a} for n, a in bounded("Neighbors", cache)
        ],
        "gateways": [
            {"interface": n, "address": a}
            for n, a in bounded("Default gateways", routes)
        ],
        "connections": [
            {
                "local": src,
                "local_port": sp,
                "peer": dst,
                "peer_port": dp,
                "interface": n,
                "protocol": proto,
            }
            for src, sp, dst, dp, n, proto in bounded("Connections", flows)
        ],
    }


def observe_adapter(adapter: str, *, transport=False) -> dict:
    """One short operator-selected Ethernet sample. No addresses or raw bytes."""
    from lab_runner import executable

    observer = executable(observer=True)
    if not observer:
        return {"error": "Build the optional observer and use a regular account."}
    if (
        not adapter
        or len(adapter) > 256
        or not adapter.isprintable()
        or adapter.startswith("-")
    ):
        return {"error": "Invalid local adapter name."}
    try:
        result = json.loads(
            _read(str(observer), adapter, *(["--transport"] if transport else []))
        )
        if not _valid_sample(result, transport=transport):
            return {"error": "Invalid observer result."}
        return result
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        return {
            "error": "No sample. Check the selected Ethernet adapter, capture provider and OS permissions."
        }


def _valid_sample(result, *, transport=False) -> bool:
    def integer(n, maximum):
        return type(n) is int and 0 <= n <= maximum

    if type(result) is not dict or result.keys() != {
        "elapsed_ms",
        "limited",
        "frames",
        "stats",
    }:
        return False
    frames = result["frames"]
    if (
        type(frames) is not list
        or len(frames) > MAX_ROWS
        or not integer(result["elapsed_ms"], 4000)
        or result["limited"] is not (len(frames) == MAX_ROWS)
    ):
        return False
    stats = result["stats"]
    if stats is not None and (
        type(stats) is not dict
        or stats.keys() != {"dropped", "interface_dropped"}
        or not all(integer(v, 2**32 - 1) for v in stats.values())
    ):
        return False
    fields = {"us", "wire", "ether_type", "vlan"}
    if transport:
        fields.update(("ip_protocol", "ports"))

    def valid_transport(frame):
        protocol, ports = frame["ip_protocol"], frame["ports"]
        return (protocol is None or integer(protocol, 255)) and (
            ports is None
            or (
                protocol in (6, 17)
                and type(ports) is list
                and len(ports) == 2
                and all(integer(p, 65535) for p in ports)
            )
        )

    return all(
        type(f) is dict
        and f.keys() == fields
        and (not transport or valid_transport(f))
        and integer(f["wire"], 2**32 - 1)
        and integer(f["us"], 4_000_000)
        and (f["ether_type"] is None or integer(f["ether_type"], 65535))
        and (f["vlan"] is None or integer(f["vlan"], 4095))
        for f in frames
    )
