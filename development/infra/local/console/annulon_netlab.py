"""Local Python API for Annulon Netlab. Only the Rust engine delivers traffic."""

from __future__ import annotations

import json
import re
from collections import deque
from copy import deepcopy
from pathlib import Path

import lab_runner as runner
from evidence import read_artifact

COMPONENTS, _ = read_artifact(Path(__file__).with_name("components.json"))


def _assembly(
    kind: str, gpu: str, cards: int, chassis: str | None, psu: int | None
) -> dict:
    """Validate a homogeneous set of cards against the shared bay specifications."""
    if (
        type(cards) is not int
        or cards < 0
        or not isinstance(gpu, str)
        or bool(cards) != bool(gpu)
    ):
        raise ValueError("Supply a GPU catalog ID and a positive card count together.")
    if kind not in COMPONENTS["defaults"]:
        if kind in ("r", "s") and chassis is not None and not gpu and psu is None:
            spec = (
                COMPONENTS["networkChassis"].get(chassis)
                if isinstance(chassis, str)
                else None
            )
            if not spec or spec["profile"] != kind:
                raise ValueError("Choose a compatible network chassis.")
            return {"chassis": chassis}
        if gpu or chassis is not None or psu is not None:
            raise ValueError("This device has no GPU slots.")
        return {}
    if chassis is None:
        chassis = COMPONENTS["defaults"][kind]
    system = COMPONENTS["systems"].get(chassis) if isinstance(chassis, str) else None
    if not system or kind not in system["profiles"] or cards > system["bays"]:
        raise ValueError("Incompatible chassis or too many cards.")
    if psu is None:
        psu = system["psu"]
    if type(psu) is not int or not system["base"] <= psu <= 10000:
        raise ValueError("Invalid power supply budget.")
    if gpu:
        part = COMPONENTS["cards"].get(gpu)
        if (
            not part
            or part["kind"] != system["kind"]
            or part["width"] > system["width"]
            or (
                system["length"]
                and (not part["length"] or part["length"] > system["length"])
            )
        ):
            raise ValueError("GPU does not match the slot, cooling or clearance.")
        if part["watts"] > system["perBay"] or psu < max(
            part["psu"], system["base"] + cards * part["watts"]
        ):
            raise ValueError("Insufficient power for this GPU configuration.")
    return {"chassis": chassis, "psu": psu, "boards": [gpu] * cards}


def _positions(nodes: list[str], links: list[dict]) -> dict[str, tuple[int, int]]:
    """Layer a connected graph around its central device or central cable."""
    adjacent = {node: [] for node in nodes}
    for e in links:
        adjacent[e["a"]].append(e["b"])
        adjacent[e["b"]].append(e["a"])

    def layers(roots):
        queue = deque((root, 0) for root in roots)
        seen = set(roots)
        rows = []
        while queue:
            node, depth = queue.popleft()
            if depth == len(rows):
                rows.append([])
            rows[depth].append(node)
            for peer in adjacent[node]:
                if peer not in seen:
                    queue.append((peer, depth + 1))
                    seen.add(peer)
        return rows

    # With two centers, keeping the central cable horizontal avoids drawing
    # one site's access links through the other site's host address labels.
    depths = {n: len(layers([n])) for n in nodes}
    radius = min(depths.values())
    centers = [n for n in nodes if depths[n] == radius]
    first = max(centers, key=lambda n: len(adjacent[n]))
    second = next((n for n in adjacent[first] if n in centers), None)
    levels = layers([first, second] if second else [first])
    # Keep clear of the canvas margins and host address labels. Dense projects
    # also pass through the canvas collision resolver when opened.
    return {
        node: (
            round(
                400 + (i - (len(row) - 1) / 2) * min(235, 680 / max(1, len(row) - 1))
            ),
            round(78 + j * 268 / (len(levels) - 1)) if len(levels) > 1 else 212,
        )
        for j, row in enumerate(levels)
        for i, node in enumerate(row)
    }


class Network:
    """A mutable design. Use session() to keep runtime state between exchanges."""

    def __init__(self):
        self._names: dict[str, str] = {}
        self._links: list[dict] = []
        self._addresses: dict[str, str] = {}
        self._network: dict[str, dict] = {}
        self._hardware: dict[str, dict] = {}

    def _device(self, name: str) -> str:
        if name in self._names:
            return name
        for node, alias in self._names.items():
            if name == alias:
                return node
        raise ValueError("Unknown device. Add it before referencing it.")

    def _add(self, kind: str, name: str) -> str:
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9-]{0,23}", name
        ):
            raise ValueError(
                "Use a device name of 1–24 letters, digits or hyphens, starting with a letter."
            )
        if name in self._names or name in self._names.values():
            raise ValueError("Duplicate device name.")
        if len(self._names) >= runner.MAX_NODES:
            raise ValueError("Device limit reached.")
        if runner.NODE.fullmatch(name):
            if not name.startswith(kind):
                raise ValueError("Reserved ID for another device type.")
            node = name
        else:
            node = next(
                (
                    kind + str(i)
                    for i in range(1, 33)
                    if kind + str(i) not in self._names
                ),
                None,
            )
            if node is None:
                raise ValueError("Device type limit reached.")
        self._names[node] = name
        return node

    def add_host(
        self, name: str, *, ip: str | None = None, gateway: str | None = None
    ) -> str:
        node = self._add("h", name)
        self._addresses[node] = f"10.0.0.{node[1:]}/24" if ip is None else ip
        if gateway is not None:
            self._network.setdefault("gateways", {})[node] = gateway
        return node

    def add_switch(self, name: str) -> str:
        return self._add("s", name)

    def add_router(self, name: str) -> str:
        return self._add("r", name)

    def equip(
        self,
        device: str,
        *,
        profile: str | None = None,
        floor: str = "",
        rack: str = "",
        cards: int = 0,
        gpu: str = "",
        chassis: str | None = None,
        psu: int | None = None,
        model: str = "",
        memory: int | None = None,
        replicas: int | None = None,
    ) -> None:
        """Install a matched set of boards. Use GB for whole-replica budgets."""
        node = self._device(device)
        kind = node[0] if profile is None else profile
        allowed = (
            ("h", "laptop", "server", "gpu") if node.startswith("h") else (node[0],)
        )
        if kind not in allowed:
            raise ValueError("Incompatible device profile.")
        for label in (floor, rack):
            if (
                not isinstance(label, str)
                or label.strip() != label
                or not re.fullmatch(r"[A-Za-z0-9 ._-]{0,32}", label)
            ):
                raise ValueError("Invalid floor or rack label.")
        attrs = {"profile": kind, "floor": floor, "rack": rack}
        attrs.update(_assembly(kind, gpu, cards, chassis, psu))
        if not isinstance(model, str) or (
            model
            and (
                "boards" not in attrs
                or model.strip() != model
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,63}", model)
            )
        ):
            raise ValueError("Supply a short model label for a GPU-capable system.")
        if "boards" in attrs:
            attrs["model"] = model
        for key, value in (("memory", memory), ("replicas", replicas)):
            limit = COMPONENTS["limits"][key]
            if model:
                if type(value) is not int or not 1 <= value <= limit:
                    raise ValueError(f"Supply {key} between 1 and {limit}.")
                attrs[key] = value
            elif value is not None:
                raise ValueError(f"Unexpected {key} for this profile.")
        if kind in ("r", "s") and chassis is not None:
            limit = COMPONENTS["networkChassis"][chassis]["ports"]
            if any(e["ports"].get(node, 0) > limit for e in self._links) or any(
                int(key.split(".")[1]) > limit
                for key in self._network.get("interfaces", {})
                if key.startswith(node + ".")
            ):
                raise ValueError("An existing port is outside this chassis.")
        self._hardware[node] = attrs

    def _port_range(self, node: str) -> tuple[int, int]:
        start, end = runner.PORT_RANGES[node[0]]
        chassis = self._hardware.get(node, {}).get("chassis")
        if node[0] in ("r", "s") and chassis is not None:
            end = COMPONENTS["networkChassis"][chassis]["ports"]
        return start, end

    def interface(self, device: str, port: int, ip: str) -> None:
        """Assign an IPv4 prefix to a router port or a switch VLAN interface."""
        node = self._device(device)
        if node.startswith("h") or type(port) is not int:
            raise ValueError("Use a router port number or switch VLAN number.")
        key = "interfaces" if node.startswith("r") else "svis"
        if key == "interfaces" and not 1 <= port <= self._port_range(node)[1]:
            raise ValueError("Choose an available router port.")
        self._network.setdefault(key, {})[f"{node}.{port}"] = ip

    def route(self, router: str, prefix: str, via: str) -> None:
        """Install or replace a static route for exactly this prefix."""
        node = self._device(router)
        if not node.startswith("r") or not isinstance(prefix, str):
            raise ValueError("A route requires a router and a network prefix.")
        self._network.setdefault("routes", {})[node + "=" + prefix] = via

    def _port(self, node: str, requested: int | None) -> int:
        start, end = self._port_range(node)
        used = {e["ports"][node] for e in self._links if node in e["ports"]}
        if requested is None:
            requested = next((p for p in range(start, end + 1) if p not in used), None)
        if (
            type(requested) is not int
            or not start <= requested <= end
            or requested in used
        ):
            raise ValueError(f"Choose a free port on {node} in {start}–{end}.")
        return requested

    def add_link(
        self,
        left: str,
        right: str,
        *,
        port1: int | None = None,
        port2: int | None = None,
        vlan: int | None = None,
        trunk: list[int] | None = None,
        delay: int = 1,
        rate: int = 0,
        up: bool = True,
        tunnel: bool = False,
    ) -> None:
        a, b = self._device(left), self._device(right)
        if (
            a == b
            or a[0] == b[0] == "h"
            or any({a, b} == set(e["ports"]) for e in self._links)
        ):
            raise ValueError("Invalid or duplicate cable.")
        if len(self._links) >= runner.MAX_LINKS:
            raise ValueError("Cable limit reached.")
        ports = {a: self._port(a, port1), b: self._port(b, port2)}
        if vlan is not None:
            if (a[0] == "s") == (b[0] == "s") or trunk is not None:
                raise ValueError("Access VLANs require exactly one switch end.")
            switch, peer = (a, b) if a[0] == "s" else (b, a)
            key = peer if peer[0] == "h" else switch + "-" + peer
            self._network.setdefault("access", {})[key] = vlan
        if trunk is not None:
            if a[0] != "s" or b[0] != "s" or type(trunk) is not list:
                raise ValueError("A trunk needs two switches and a list of VLANs.")
            for src, dst in ((a, b), (b, a)):
                self._network.setdefault("trunks", {})[src + "-" + dst] = trunk.copy()
        self._links.append(
            {
                "a": a,
                "b": b,
                "ports": ports,
                "up": up,
                "delay": delay,
                "rate": rate,
                "tunnel": tunnel,
            }
        )

    def set_link(self, left: str, right: str, up: bool) -> None:
        pair = {self._device(left), self._device(right)}
        for link in self._links:
            if set(link["ports"]) == pair and type(up) is bool:
                link["up"] = up
                return
        raise ValueError("Choose an existing cable and a boolean link state.")

    def _spec(
        self,
        port: int = 8080,
        capture: bool = False,
        tap: tuple[str, str] | None = None,
    ) -> dict:
        network = dict(self._network)
        if tap is not None:
            if not isinstance(tap, (list, tuple)) or len(tap) != 2:
                raise ValueError("Select both ends of the capture link.")
            network["tap"] = "-".join(self._device(peer) for peer in tap)
            capture = True
        return {
            "nodes": list(self._names),
            "links": self._links,
            "addresses": self._addresses,
            "port": port,
            "network": network,
            "capture": capture,
        }

    def session(
        self,
        *,
        port: int = 8080,
        capture: bool = False,
        tap: tuple[str, str] | None = None,
    ):
        """Freeze the current design and start a context-managed native session."""
        from lab_session import Session

        return Session(
            self._spec(port, capture, tap),
            aliases={alias: key for key, alias in self._names.items()},
        )

    def run(
        self,
        mode: str,
        source: str,
        destination: str,
        *,
        port: int = 8080,
        query: str | None = None,
        capture: bool = False,
        tap: tuple[str, str] | None = None,
    ) -> dict:
        """Return the same measured outcome, events and optional capture as the GUI."""
        target = destination
        if destination in self._names or destination in self._names.values():
            target = self._device(destination)
        return runner.experiment(
            dict(
                self._spec(port, capture, tap),
                mode=mode,
                source=self._device(source),
                destination=target,
                **({"query": query} if query is not None else {}),
            )
        )

    def ping(self, source: str, destination: str, **options) -> dict:
        return self.run("ping", source, destination, **options)

    def ping_all(self, **options) -> dict:
        hosts = sorted(self._addresses, key=lambda h: int(h[1:]))
        if len(hosts) < 2:
            raise ValueError("Ping every pair requires two hosts.")
        return self.run("pingall", hosts[0], hosts[-1], **options)

    def project(self) -> dict:
        """Validate in Rust and convert the wire settings into editable canvas records."""
        result = runner.validate_network(self._spec())
        if not result["ok"]:
            raise ValueError(result["output"])
        config = self._network
        positions = _positions(list(self._names), self._links)
        nodes = []
        for node, name in self._names.items():
            x, y = positions[node]
            row = {"id": node, "x": x, "y": y}
            if node in self._hardware:
                row["hardware"] = deepcopy(self._hardware[node])
            if node != name:
                row["name"] = name
            if node in self._addresses:
                row["cidr"] = self._addresses[node]
                if node in config.get("gateways", {}):
                    row["gateway"] = config["gateways"][node]
            for key, sep in (("interfaces", "."), ("svis", "."), ("routes", "=")):
                values = {
                    k.partition(sep)[2]: v
                    for k, v in config.get(key, {}).items()
                    if k.startswith(node + sep)
                }
                if values:
                    row[key] = values
                    if key == "svis":
                        row["routing"] = True
            nodes.append(row)
        links = deepcopy(self._links)
        for link in links:
            for a, b in ((link["a"], link["b"]), (link["b"], link["a"])):
                access = b if b.startswith("h") else a + "-" + b
                if access in config.get("access", {}):
                    link["vlan"] = config["access"][access]
                if a + "-" + b in config.get("trunks", {}):
                    link.setdefault("trunks", {})[a] = config["trunks"][
                        a + "-" + b
                    ].copy()
        return {"nodes": nodes, "links": links}

    def save(self, path: str | Path) -> None:
        """Create an editable project without overwriting an existing file."""
        payload = json.dumps(self.project(), indent=2)
        with Path(path).open("x", encoding="utf-8") as output:
            output.write(payload + "\n")
