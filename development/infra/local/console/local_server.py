"""Loopback-only GUI with a fixed read surface and optional local lab."""

import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from annulon_netlab import COMPONENTS
from evidence import snapshot
from lab_runner import TOPOLOGIES, demo, executable, experiment
from lab_session import SessionError, Sessions
from network_view import network_snapshot, observe_adapter
from packets import MAX_CAPTURE, dissect
from topology_source import build_network
from vpn import vpn_status
from web_review import ResponseReview

HERE = Path(__file__).resolve().parent
ASSETS = {
    "/": ("index.html", "text/html"),
    "/console.css": ("console.css", "text/css"),
    "/packets.js": ("packets.js", "text/javascript"),
    "/packets.css": ("packets.css", "text/css"),
    "/terminal.js": ("terminal.js", "text/javascript"),
    "/hardware.js": ("hardware.js", "text/javascript"),
    "/device.js": ("device.js", "text/javascript"),
    "/parts.js": ("parts.js", "text/javascript"),
    "/studio.js": ("studio.js", "text/javascript"),
    "/simulation.js": ("simulation.js", "text/javascript"),
    "/simulation.css": ("simulation.css", "text/css"),
    "/network.js": ("network.js", "text/javascript"),
    "/review.js": ("review.js", "text/javascript"),
    "/studio.css": ("studio.css", "text/css"),
    "/console.js": ("console.js", "text/javascript"),
}


def server(
    root: Path,
    report: Path | None,
    port: int,
    enable_lab: bool,
    enable_network: bool = False,
    observe_interface: str | None = None,
    transport: bool = False,
    site_report: Path | None = None,
    local_report: bool = False,
) -> HTTPServer:
    review = ResponseReview() if enable_lab else None
    sessions = Sessions()
    scope_key = secrets.token_bytes(32) if enable_network else None

    class ConsoleServer(HTTPServer):
        # Requests are answered one at a time, so a browser fetching the page's
        # scripts together has to wait. With the default of 5 some were reset
        # instead, and the page stalled without them (KF-163).
        request_queue_size = 128

        def service_actions(self):
            sessions.expire()

        def server_close(self):
            try:
                sessions.close()
            finally:
                super().server_close()

    class Handler(BaseHTTPRequestHandler):
        timeout = 3
        server_version = "Annulon"
        sys_version = ""

        def log_message(self, fmt, *args):
            # Log rejected requests without paths, query strings or request bodies.
            if getattr(self, "command", None) not in ("GET", "POST"):
                print("Console rejected unsupported request", flush=True)

        def reply(self, code: int, body: bytes = b"", mime: str = "text/plain"):
            if code >= 400:
                print(f"Console rejected request with status {code}", flush=True)
            self.send_response(code)
            headers = {
                "Content-Type": mime + "; charset=utf-8",
                "Content-Length": str(len(body)),
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Content-Security-Policy": "default-src 'self'; object-src 'none'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            }
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)
            if review and self.path != "/api/review":
                review.observe(self.command, code, mime, len(body), headers)

        def allowed(self, *, api=False) -> bool:
            expected = f"127.0.0.1:{self.server.server_port}"
            if self.headers.get_all("Host") != [expected]:
                return False
            if self.headers.get("Sec-Fetch-Site", "none") not in (
                "same-origin",
                "none",
            ):
                return False
            if api and self.headers.get_all("X-Annulon") != ["console"]:
                return False
            if self.command == "POST" or "Origin" in self.headers:
                return self.headers.get_all("Origin") == [f"http://{expected}"]
            return True

        def do_GET(self):
            if not self.allowed(
                api=self.path in ("/api/overview", "/api/network", "/api/review")
            ):
                return self.reply(403)
            if self.path == "/api/review":
                if review is None:
                    return self.reply(403)
                return self.reply(
                    200, json.dumps(review.snapshot()).encode(), "application/json"
                )
            if self.path in ASSETS:
                file, mime = ASSETS[self.path]
                return self.reply(200, (HERE / file).read_bytes(), mime)
            if self.path == "/api/network":
                if not enable_network:
                    return self.reply(403)
                result = network_snapshot(
                    site_report, local_report=local_report, scope_key=scope_key
                )
                result["vpn"] = vpn_status()
                if result["issues"]:
                    print(
                        f"Network snapshot has {len(result['issues'])} collection warnings",
                        flush=True,
                    )
                return self.reply(200, json.dumps(result).encode(), "application/json")
            if self.path != "/api/overview":
                return self.reply(404)
            data = snapshot(root, report)
            data["network_enabled"] = enable_network
            data["observation_point"] = observe_interface if enable_network else None
            data["transport"] = bool(transport and data["observation_point"])
            data["lab"] = {
                "enabled": enable_lab,
                "installed": bool(executable()),
                "presets": TOPOLOGIES,
                "components": COMPONENTS,
            }
            self.reply(200, json.dumps(data).encode(), "application/json")

        def do_POST(self):
            if not self.allowed(api=True):
                return self.reply(403)
            if self.path == "/api/observe":
                if not enable_network or not observe_interface:
                    return self.reply(403)
                if "Transfer-Encoding" in self.headers or self.headers.get_all(
                    "Content-Length", []
                ) != ["0"]:
                    return self.reply(400)
                result = observe_adapter(observe_interface, transport=transport)
                print(
                    f"Local Ethernet observation ok={'error' not in result}", flush=True
                )
                return self.reply(200, json.dumps(result).encode(), "application/json")
            if not enable_lab:
                return self.reply(403)
            if self.path in (
                "/api/experiment",
                "/api/inspect",
                "/api/build",
                "/api/session",
            ):
                inspect = self.path == "/api/inspect"
                lengths = self.headers.get_all("Content-Length", [])
                limit = MAX_CAPTURE if inspect else 16384
                required_type = (
                    "application/octet-stream" if inspect else "application/json"
                )
                if (
                    "Transfer-Encoding" in self.headers
                    or len(lengths) != 1
                    or self.headers.get_all("Content-Type") != [required_type]
                    or not lengths[0].isascii()
                    or not lengths[0].isdecimal()
                    or len(lengths[0]) > 7
                    or not 1 <= int(lengths[0]) <= limit
                ):
                    return self.reply(400)
                try:
                    raw = self.rfile.read(int(lengths[0]))
                    if len(raw) != int(lengths[0]):
                        return self.reply(400)
                    if inspect:
                        engine = executable()
                        if engine is None:
                            return self.reply(503)
                        decoded = dissect(engine, raw)
                        print(
                            f"Offline inspection ok={'packets' in decoded}", flush=True
                        )
                        return self.reply(
                            200, json.dumps(decoded).encode(), "application/json"
                        )
                    spec = json.loads(raw.decode("utf-8"))
                    if self.path == "/api/session":
                        try:
                            state = sessions.dispatch(spec)
                        except SessionError as exc:
                            print("Netlab session unavailable", flush=True)
                            state = {"error": str(exc)}
                        return self.reply(
                            200, json.dumps(state).encode(), "application/json"
                        )
                    if self.path == "/api/build":
                        if type(spec) is not dict or spec.keys() != {"source"}:
                            return self.reply(400)
                        try:
                            project = build_network(spec["source"]).project()
                            result = {"ok": True, "project": project}
                        except ValueError as exc:
                            result = {"ok": False, "error": str(exc)[:180]}
                        print(f"Topology build ok={result['ok']}", flush=True)
                        return self.reply(
                            200, json.dumps(result).encode(), "application/json"
                        )
                    result = experiment(spec)
                except (ValueError, RecursionError, TimeoutError):
                    return self.reply(400)
                print(
                    f"Netlab {spec['mode']} nodes={len(spec['nodes'])} ok={result['ok']}",
                    flush=True,
                )
                return self.reply(200, json.dumps(result).encode(), "application/json")
            if (
                self.headers.get("Content-Length", "0") != "0"
                or "Transfer-Encoding" in self.headers
            ):
                return self.reply(400)
            if self.path not in {"/api/demo/" + spec for spec in TOPOLOGIES}:
                return self.reply(404)
            topology = self.path.rsplit("/", 1)[1]
            result = demo(topology)
            print(f"Netlab {topology} ok={result['ok']}", flush=True)
            self.reply(200, json.dumps(result).encode(), "application/json")

    # One request at a time also limits the number of concurrent lab processes.
    return ConsoleServer(("127.0.0.1", port), Handler)


def serve(
    root: Path,
    report: Path | None,
    port: int,
    enable_lab: bool,
    enable_network: bool = False,
    observe_interface: str | None = None,
    transport: bool = False,
    site_report: Path | None = None,
    local_report: bool = False,
) -> int:
    try:
        with server(
            root,
            report,
            port,
            enable_lab,
            enable_network,
            observe_interface,
            transport,
            site_report,
            local_report,
        ) as http:
            print(
                f"Annulon  http://127.0.0.1:{http.server_port}/   Ctrl+C to stop",
                flush=True,
            )
            http.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"Console unavailable ({exc.strerror})", file=sys.stderr)
        return 1
    return 0
