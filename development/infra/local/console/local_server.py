"""Loopback-only GUI with a fixed read surface and optional local lab."""

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from evidence import snapshot

HERE = Path(__file__).resolve().parent
TOPOLOGIES = ("linear,4", "single,4", "tree,2,2")
ASSETS = {
    "/": ("index.html", "text/html"),
    "/console.css": ("console.css", "text/css"),
    "/console.js": ("console.js", "text/javascript"),
}


def executable() -> Path | None:
    binary = (
        HERE.parent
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


def demo(topology: str) -> dict:
    binary = executable()
    if binary is None or topology not in TOPOLOGIES:
        return {
            "ok": False,
            "output": "Choose an installed, unprivileged Netlab preset.",
        }
    try:
        proc = subprocess.run(
            [str(binary), "--topo", topology, "--run", "demo", "--run", "stats"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=binary.parent,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "output": "Netlab unavailable or timed out."}
    output = proc.stdout.decode("utf-8", "replace").strip()
    if (
        not output
        or len(output) > 8192
        or any(not (c.isprintable() or c in "\r\n") for c in output)
    ):
        return {"ok": False, "output": "Netlab returned no usable output."}
    return {"ok": proc.returncode == 0, "output": output, "exit_code": proc.returncode}


def server(root: Path, report: Path | None, port: int, enable_lab: bool) -> HTTPServer:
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
            self.send_header("Content-Type", mime + "; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def allowed(self, *, api=False) -> bool:
            expected = f"127.0.0.1:{self.server.server_port}"
            if self.headers.get_all("Host") != [expected]:
                return False
            if self.headers.get("Sec-Fetch-Site", "none") not in (
                "same-origin",
                "none",
            ):
                return False
            if api and self.headers.get("X-Annulon") != "console":
                return False
            if self.command == "POST" or "Origin" in self.headers:
                return self.headers.get_all("Origin") == [f"http://{expected}"]
            return True

        def do_GET(self):
            if not self.allowed(api=self.path == "/api/overview"):
                return self.reply(403)
            if self.path in ASSETS:
                file, mime = ASSETS[self.path]
                return self.reply(200, (HERE / file).read_bytes(), mime)
            if self.path != "/api/overview":
                return self.reply(404)
            data = snapshot(root, report)
            data["lab"] = {
                "enabled": enable_lab,
                "installed": bool(executable()),
                "presets": TOPOLOGIES,
            }
            self.reply(200, json.dumps(data).encode(), "application/json")

        def do_POST(self):
            if not enable_lab or not self.allowed(api=True):
                return self.reply(403)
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
    return HTTPServer(("127.0.0.1", port), Handler)


def serve(root: Path, report: Path | None, port: int, enable_lab: bool) -> int:
    try:
        with server(root, report, port, enable_lab) as http:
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
