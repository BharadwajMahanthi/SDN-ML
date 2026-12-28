"""A bounded, interactive native lab. No raw commands cross the HTTP boundary."""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import threading
import time
from contextlib import suppress
from copy import deepcopy

import lab_runner as runner
from lab_runner import _check


class SessionError(RuntimeError):
    """The native session can no longer be used."""


# Same command deadline and text budget as one-shot experiments.
DEADLINE = 10
RESPONSE_LIMIT = 131072
MAX_SESSIONS = 4
IDLE_SECONDS = 600


class Session:
    """One serialized command stream per immutable topology snapshot."""

    def __init__(self, design: dict, *, aliases: dict[str, str] | None = None):
        _check(
            type(design) is dict
            and design.keys() - {"network"}
            == {"nodes", "links", "addresses", "port", "capture"}
        )
        self._spec = deepcopy(design)
        self._aliases = dict(aliases or {})
        try:
            topo, setup, settings, self._hosts = runner._prepare(
                self._spec, trace=False
            )
        except (TypeError, KeyError, AttributeError) as exc:
            raise ValueError("Invalid session topology.") from exc
        self._edges = {frozenset((e["a"], e["b"])) for e in self._spec["links"]}
        binary = runner.executable()
        if binary is None:
            raise SessionError("Build Netlab and run the console as a regular user.")
        argv = [str(binary), "--session", "--topo", topo, *settings]
        if self._spec["capture"]:
            argv.append("--buffer")
        for command in setup:
            argv.extend(["--run", command])
        self._lock = threading.RLock()
        self._closed = False
        self.revision = 0
        self.phase = "ready"
        self._lookup = ""
        self.last_used = time.monotonic()
        try:
            self._process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=binary.parent,
            )
        except OSError as exc:
            raise SessionError("Could not open the native lab.") from exc
        self.initial = self._exchange(None)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            p = self._process
            if p.poll() is None:
                p.kill()
            p.wait(timeout=DEADLINE)
            p.stdout.close()
            # The process was reaped. A failed write can leave buffered bytes
            # that close() tries to flush back to the dead reader.
            with suppress(BrokenPipeError):
                p.stdin.close()

    def _read_capture(self) -> bytes:
        # The length-delimited binary record is separate from the bounded
        # line protocol so packet bytes cannot be interpreted as commands.
        stream = self._process.stdout
        header = stream.readline(32)
        size = header.removeprefix(b"@pcap ").removesuffix(b"\n")
        _check(header == b"@pcap " + size + b"\n" and size.isdigit())
        count = int(size)
        _check(count == 0 or 24 < count <= runner.MAX_CAPTURE)
        raw = stream.read(count)
        _check(len(raw) == count)
        return raw

    def _read(self) -> dict:
        remaining = RESPONSE_LIMIT
        output = bytearray()
        while remaining:
            line = self._process.stdout.readline(remaining + 1)
            _check(line.endswith(b"\n") and len(line) <= remaining)
            remaining -= len(line)
            if line.startswith(b"@session "):
                state = json.loads(line[9:])
                break
            output.extend(line)
        else:
            raise ValueError("Response budget exceeded.")
        text = output.decode().strip()
        _check(runner._check_output(text))
        metrics = runner._metrics(text)
        _check(
            "elapsed_ms" in metrics
            and len(metrics["links"]) == len(self._edges)
            and {frozenset((e["a"], e["b"])) for e in metrics["links"]} == self._edges
        )
        _check(
            type(state) is dict
            and state.get("phase") in ("ready", "paused", "complete")
        )
        _check(
            type(state["pending"]) is int
            and state["pending"] >= 0
            and type(state["neighbors"]) is list
        )
        _check(
            type(state["delivered"]) is bool
            if state["phase"] == "complete"
            else state["delivered"] is None
        )
        for entry in state["neighbors"]:
            _check(
                type(entry) is dict
                and entry["node"] in self._spec["nodes"]
                and type(entry["ip"]) is str
                and type(entry["mac"]) is str
                and type(entry["remaining_ms"]) is int
                and entry["remaining_ms"] > 0
            )
        recording = state["recording"]
        if self._spec["capture"]:
            _check(
                type(recording) is dict
                and all(
                    type(recording[k]) is int and recording[k] >= 0
                    for k in ("frames", "bytes", "skipped")
                )
                and 24 <= recording["bytes"] <= runner.MAX_CAPTURE
            )
            expected = self._spec.get("network", {}).get("tap")
            _check(
                recording["tap"] is None
                if expected is None
                else set(recording["tap"].split("-")) == set(expected.split("-"))
            )
        else:
            _check(recording is None)
        event = state["event"]
        if state["phase"] == "paused":
            _check(type(event) is dict and event["time"] == metrics["elapsed_ms"])
            _check(
                event["node"] in self._spec["nodes"]
                and event["peer"] in self._spec["nodes"]
            )
            _check(type(event["reason"]) is str and type(event["vlan"]) is int)
            packet = event["packet"]
            if packet is not None:
                _check(
                    type(packet) is dict
                    and type(packet["protocol"]) is str
                    and type(packet["layers"]) is str
                    and type(packet["hex"]) is str
                    and type(packet["size"]) is int
                    and len(bytes.fromhex(packet["hex"])) == packet["size"]
                )
        else:
            _check(event is None)
        return {**state, "metrics": metrics, "output": text}

    def _exchange(self, line: str | None) -> dict:
        # A watchdog also bounds a stalled read on Windows, where select()
        # cannot wait on anonymous subprocess pipes.
        process = self._process
        timer = threading.Timer(DEADLINE, process.kill)
        timer.daemon = True
        timer.start()
        try:
            if line is not None:
                process.stdin.write((line + "\n").encode("ascii"))
                process.stdin.flush()
            raw = self._read_capture() if line == "pcap" else None
            state = self._read()
            if raw is not None:
                info = state["recording"]
                _check(len(raw) == (info["bytes"] if info["frames"] else 0))
                state["capture"] = raw
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            RecursionError,
        ) as exc:
            self.close()
            raise SessionError(
                "Native session stopped. Check the topology and release build."
            ) from exc
        finally:
            timer.cancel()
        self.phase = state["phase"]
        # DNS can finish in an earlier step than the GET. Carry its measured
        # result through the final snapshot of this exchange.
        for row in state["output"].splitlines():
            if "  DNS A " in row:
                self._lookup = row
        if self._lookup:
            state["lookup"] = self._lookup
        self.last_used = time.monotonic()
        if line and line not in ("status", "pcap"):
            self.revision += 1
        return {**state, "revision": self.revision}

    def _node(self, value: str) -> str:
        _check(type(value) is str)
        return self._aliases.get(value, value)

    def _command(self, operation: str, fields: dict) -> str:
        paused = self.phase == "paused"
        if operation == "status" and not fields:
            return "status"
        if operation == "pcap" and not fields:
            _check(self._spec["capture"], "Enable capture before opening the session.")
            return "pcap"
        if operation in ("step", "resume") and not fields:
            _check(paused, "Start a stepped exchange first.")
            return operation
        if operation == "advance" and fields.keys() == {"ms"}:
            ms = fields["ms"]
            _check(not paused and type(ms) is int and 1 <= ms <= 60000)
            return f"advance {ms}"
        if operation in ("link", "delay", "rate"):
            key = "up" if operation == "link" else "value"
            _check(fields.keys() == {"a", "b", key})
            a, b = self._node(fields["a"]), self._node(fields["b"])
            _check(frozenset((a, b)) in self._edges)
            if operation != "link":
                value = fields["value"]
                runner.check_link_setting(operation, value)
                return f"{operation} {a} {b} {value or 'unlimited'}"
            _check(type(fields["up"]) is bool)
            return f"link {a} {b} " + ("up" if fields["up"] else "down")
        if operation in ("start", "run") and fields.keys() - {"query"} == {
            "mode",
            "source",
            "destination",
        }:
            _check(not paused, "Resume or close the active exchange first.")
            mode = fields["mode"]
            _check(mode != "demo")
            destination = self._node(fields["destination"])
            spec = dict(
                self._spec,
                mode=mode,
                source=self._node(fields["source"]),
                destination=destination,
                **({"query": fields["query"]} if "query" in fields else {}),
            )
            command = runner.traffic_command(spec, self._hosts)
            return ("start " if operation == "start" else "") + command
        raise ValueError("Unknown session action or parameters.")

    def request(self, operation: str, **fields) -> dict:
        with self._lock:
            if self._closed:
                raise SessionError("Session closed.")
            command = self._command(operation, fields)
            if operation in ("start", "run"):
                self._lookup = ""
            return self._exchange(command)

    def run(
        self,
        mode: str,
        source: str,
        destination: str,
        *,
        step: bool = False,
        query: str | None = None,
    ) -> dict:
        _check(type(step) is bool)
        return self.request(
            "start" if step else "run",
            mode=mode,
            source=source,
            destination=destination,
            **({"query": query} if query is not None else {}),
        )

    def ping(self, source: str, destination: str, *, step: bool = False) -> dict:
        return self.run("ping", source, destination, step=step)

    def ping_all(self, *, step: bool = False) -> dict:
        _check(len(self._hosts) >= 2)
        return self.run("pingall", self._hosts[0], self._hosts[-1], step=step)

    def step(self) -> dict:
        return self.request("step")

    def resume(self) -> dict:
        return self.request("resume")

    def status(self) -> dict:
        return self.request("status")

    def pcap(self) -> bytes:
        """Snapshot the retained frames. Empty bytes mean a quiet tap."""
        return self.request("pcap")["capture"]

    def set_link(self, left: str, right: str, up: bool) -> dict:
        return self.request("link", a=left, b=right, up=up)

    def set_delay(self, left: str, right: str, ms: int) -> dict:
        return self.request("delay", a=left, b=right, value=ms)

    def set_rate(self, left: str, right: str, mbps: int) -> dict:
        """Set full-duplex rate. Zero removes the bandwidth limit."""
        return self.request("rate", a=left, b=right, value=mbps)

    def advance(self, ms: int) -> dict:
        return self.request("advance", ms=ms)


class Sessions:
    """Owned by one single-threaded loopback server. Handles never enter URLs."""

    def __init__(self):
        self._active: dict[str, Session] = {}

    def expire(self):
        now = time.monotonic()
        for key, active in list(self._active.items()):
            if now - active.last_used >= IDLE_SECONDS:
                self._active.pop(key).close()

    def close(self):
        while self._active:
            self._active.popitem()[1].close()

    def dispatch(self, data: dict) -> dict:
        self.expire()
        _check(type(data) is dict and type(data.get("action")) is str)
        op = data["action"]
        if op == "open":
            _check(data.keys() == {"action", "design"})
            if len(self._active) >= MAX_SESSIONS:
                raise SessionError("Close an existing session before opening another.")
            key = secrets.token_urlsafe(24)
            active = Session(data["design"])
            self._active[key] = active
            return {"session": key, **active.initial}
        _check(data.keys() == {"action", "session", "revision", "fields"})
        key, revision, fields = data["session"], data["revision"], data["fields"]
        _check(type(key) is str and type(revision) is int and type(fields) is dict)
        active = self._active.get(key)
        if not active:
            raise SessionError("Session expired. Open a new simulation.")
        if active.revision != revision:
            raise SessionError("Stale action. The session has advanced.")
        if op == "close" and not fields:
            self._active.pop(key).close()
            return {"phase": "closed"}
        _check("operation" not in fields and "self" not in fields)
        try:
            response = active.request(op, **fields)
            if op == "pcap":
                response["capture"] = base64.b64encode(response["capture"]).decode(
                    "ascii"
                )
            return response
        except SessionError:
            self._active.pop(key).close()
            raise
