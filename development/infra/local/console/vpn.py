"""User-session VPN manager. Only the terminal can request a state change."""

import os
import re
import sys
from pathlib import Path
from uuid import UUID

from network_view import _linux, _read, _windows

_SCUTIL = "/usr/sbin/scutil"
_MAC_SERVICE = re.compile(r"^\s*\*?\s*\((\w+)\)\s+([A-Fa-f0-9-]{36})\s+(\S+)")
_STATES = {
    "connected": "connected",
    "disconnected": "disconnected",
    "activated": "connected",
    "deactivated": "disconnected",
}
_ERRORS = (OSError, ValueError, KeyError, TypeError)


def _mac_profiles(raw):
    lines = raw.splitlines()
    if not lines or "network connection services" not in lines[0].lower():
        raise ValueError("Unexpected service listing.")
    for line in lines[1:]:
        match = _MAC_SERVICE.match(line)
        if not match:
            raise ValueError("Unexpected service row.")
        state, identifier, kind = match.groups()
        if kind == "VPN":
            yield str(UUID(identifier)).upper(), state


def _profiles():
    if sys.platform == "darwin":
        yield from _mac_profiles(_read(_SCUTIL, "--nc", "list"))
    elif sys.platform.startswith("linux"):
        raw = _linux("nmcli", "-t", "-f", "UUID,TYPE,STATE", "connection", "show")
        for line in raw.splitlines():
            identifier, kind, state = line.split(":", 2)
            if kind in ("vpn", "wireguard"):
                yield str(UUID(identifier)), state or "disconnected"
    elif sys.platform == "win32":
        for row in _windows("vpn"):
            yield row["Name"], row["ConnectionStatus"]
    else:
        raise OSError("Unsupported system VPN manager.")


def inventory():
    profiles = {}
    for identifier, state in _profiles():
        if (
            type(identifier) is not str
            or not identifier.isprintable()
            or not 1 <= len(identifier) <= 256
            or identifier.startswith(("/", "-"))
            or identifier in profiles
            or type(state) is not str
        ):
            raise ValueError("Unusable profile listing.")
        profiles[identifier] = _STATES.get(state.lower(), "unknown")
    return profiles


def vpn_status():
    """Expose counts only. A connected profile does not establish traffic coverage."""
    try:
        states = list(inventory().values())
    except _ERRORS:
        return {"available": False}
    return {
        "available": True,
        "profiles": len(states),
        "connected": states.count("connected"),
        "unknown": states.count("unknown"),
    }


def vpn_command(action: str, profile: str | None = None) -> dict:
    if action == "status" and profile is None:
        return vpn_status()
    try:
        profiles = inventory()
        if action == "list" and profile is None:
            return {"profiles": profiles}
        if action not in ("connect", "disconnect") or profile not in profiles:
            return {"error": "Select an existing profile from vpn list."}
        target = "connected" if action == "connect" else "disconnected"
        if profiles[profile] == target:
            return {"state": target, "requested": False}
        if profiles[profile] == "unknown":
            return {"error": "Profile state is unknown or changing. Check vpn status."}
        connect = action == "connect"
        if sys.platform == "darwin":
            _read(_SCUTIL, "--nc", "start" if connect else "stop", profile)
        elif sys.platform.startswith("linux"):
            _linux(
                "nmcli",
                "--wait",
                "0",
                "connection",
                "up" if connect else "down",
                "uuid",
                profile,
            )
        elif sys.platform == "win32":
            command = str(Path(os.environ["SystemRoot"]) / "System32" / "rasdial.exe")
            _read(command, profile, *([] if connect else ["/disconnect"]))
        else:
            raise OSError("Unsupported manager.")
    except _ERRORS:
        return {
            "error": "VPN manager unavailable or request unconfirmed. Check state before retrying."
        }
    return {
        "requested": True,
        "target": target,
        "message": "Check vpn status to confirm. Traffic coverage is unverified.",
    }
