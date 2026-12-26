"""Bounded offline decoding through the same installed native lab as the GUI."""

import json
import os
import subprocess
from pathlib import Path

MAX_CAPTURE = 2 * 1024 * 1024


def dissect(binary: Path, raw: bytes) -> dict:
    if len(raw) > MAX_CAPTURE:
        return {"error": "Capture exceeds the 2 MiB inspection limit."}
    try:
        proc = subprocess.run(
            [str(binary), "--inspect"],
            cwd=binary.parent,
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=4,
            check=False,
        )
        if not proc.returncode:
            result = json.loads(proc.stdout)
            if (
                isinstance(result, dict)
                and isinstance(result.get("packets"), list)
                and result["packets"]
            ):
                return result
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return {"error": "Built-in packet reader unavailable or timed out."}
    return {
        "error": "Capture is invalid, empty, unsupported or over the 4096-frame limit."
    }


def inspect_file(binary: Path, path: Path, target: Path) -> int:
    """Generate a local, offline HTML file. No network listener or arbitrary file route."""
    if not path.is_file() or path.is_symlink():
        raise ValueError("Expected a regular capture file.")
    with path.open("rb") as source:
        decoded = dissect(binary, source.read(MAX_CAPTURE + 1))
    if "error" in decoded:
        raise ValueError(decoded["error"])
    here = Path(__file__).parent
    payload = json.dumps(decoded, ensure_ascii=True).replace("<", "\\u003c")
    page = (
        '<!doctype html><html lang="en"><meta charset=utf-8>'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'\">"
        "<title>Annulon · Offline capture</title><style>body{background:#09131d;margin:3%}"
        + (here / "packets.css").read_text(encoding="utf-8")
        + "</style>"
        '<main class="packets"></main><script>'
        + (here / "packets.js").read_text(encoding="utf-8")
        + '\npacketPanel(document.querySelector("main"),'
        + payload
        + ");</script></html>"
    )
    with open(
        target, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)
    ) as out:
        out.write(page)
    return len(decoded["packets"])
