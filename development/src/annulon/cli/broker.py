"""The privileged broker as a runnable service.

Wiring only. Every decision this process makes is made by code that is
tested elsewhere; what lives here is argument parsing, configuration loading
and a shutdown path. That split matters because this is the privileged
process: a bug in an entry point should be an operational failure, not a
security one.

The configuration file is broker-owned. Nothing the core sends can change
where policy is read from, which backend is used, or which uid is treated as
the core — those are all decided before the socket is opened.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from datetime import timedelta
from pathlib import Path

from annulon.cli._config import flag, integer, number
from annulon.response.broker import Broker, BrokerConfig, BrokerServer
from annulon.response.enforcement import Enforcer, UnavailableEnforcer
# Imported by module path rather than named in any string: this module is
# held to the privileged-action invariant, which is text-based precisely so
# that a command assembled as a literal is caught even where the call is
# indirect.
from annulon.response import nftables as _packet_filter
from annulon.response.policy import BrokerPolicy, PolicyError
from annulon.response.telemetry import TelemetrySource, UnavailableTelemetry

__all__ = ["main", "build_server"]

DEFAULT_CONFIG = Path("/etc/annulon/broker.json")


def _load(path: Path) -> dict:
    try:
        raw = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"broker configuration unreadable: {exc}")
    if not isinstance(raw, dict):
        raise SystemExit("broker configuration must be an object")
    return raw


#: Backends selectable from configuration, keyed by the backend's own
#: identifier rather than by a literal naming a privileged tool -- this
#: module is held to the privileged-action invariant like every other
#: non-backend module, and naming the tool here would breach it.
_BACKENDS = {
    _packet_filter.NftablesEnforcer.backend_id: _packet_filter.NftablesEnforcer,
    UnavailableEnforcer.backend_id: UnavailableEnforcer,
}

#: The backend chosen when configuration does not say. Derived from the
#: backend itself so this module names no privileged tool.
DEFAULT_BACKEND = _packet_filter.NftablesEnforcer.backend_id


def _enforcer(name: str) -> Enforcer:
    """Pick a backend by name, and refuse an unknown one.

    Falling back to a permissive default here would mean a typo in a config
    file silently produces a broker that authorises actions nothing carries
    out -- which reports success while the host is untouched.
    """
    factory = _BACKENDS.get(name)
    if factory is None:
        raise SystemExit(
            f"unknown enforcement backend {name!r}; "
            f"known: {sorted(_BACKENDS)}")
    try:
        return factory()
    except _packet_filter.NftablesUnavailable as exc:
        raise SystemExit(f"enforcement backend {name!r} unavailable: {exc}")


#: Which settings each stream understands. Anything else in the section
#: -- a typo, or a setting of the other platform's stream -- is refused,
#: not ignored.
_STREAM_KEYS = {
    "bsm_audit": {"state_dir", "sweep_seconds", "max_trail_bytes"},
    "tracefs_network": {"buffer_kb"},
}
DEFAULT_AUDIT_STATE_DIR = "/var/db/annulon-audit"


def _telemetry(raw: object, known_callers: set[str]
               ) -> tuple[TelemetrySource, frozenset[str]]:
    """Build the telemetry stream the configuration asks for.

    No section means no stream and no change to the host. A section that
    cannot be honoured is fatal rather than ignored: an operator who
    asked for kernel telemetry and got a broker without it would find
    out from the absence of findings.
    """
    if raw is None:
        return UnavailableTelemetry(), frozenset()
    if not isinstance(raw, dict):
        raise SystemExit("telemetry must be an object")
    callers = raw.get("callers") or []
    if not isinstance(callers, list) \
            or not all(isinstance(c, str) and c for c in callers):
        raise SystemExit("telemetry.callers must be a list of caller names")
    strangers = set(callers) - known_callers
    if strangers:
        # A name no uid maps to can never be granted anything. Almost
        # certainly a typo, and silently granting nobody would hide it.
        raise SystemExit(
            f"telemetry.callers names {sorted(strangers)}, which no "
            f"caller_uids entry maps to")
    stream = raw.get("stream")
    if not isinstance(stream, str) or stream not in _STREAM_KEYS:
        raise SystemExit(f"unknown telemetry stream {stream!r}; "
                         f"known: {sorted(_STREAM_KEYS)}")
    foreign = set(raw) - {"stream", "callers"} - _STREAM_KEYS[stream]
    if foreign:
        raise SystemExit(f"telemetry stream {stream!r} has no setting "
                         f"{sorted(foreign)}")
    if stream == "tracefs_network":
        if not sys.platform.startswith("linux"):
            raise SystemExit(
                f"telemetry stream 'tracefs_network' is the Linux trace "
                f"stream and this host is {sys.platform}")
        from annulon.response.tracefs_provisioning import TracefsTelemetry
        try:
            return TracefsTelemetry(buffer_kb=integer(
                raw, "buffer_kb", 4096, minimum=1)), frozenset(callers)
        except ValueError as exc:
            raise SystemExit(
                f"telemetry stream 'tracefs_network' unusable: {exc}")
    if sys.platform != "darwin":
        raise SystemExit(
            f"telemetry stream 'bsm_audit' is the Darwin kernel audit "
            f"stream and this host is {sys.platform}")
    # Imported here so a broker on another platform never loads them.
    from annulon.response.audit_darwin import (
        AuditKernelUnavailable, LibSystemAuditKernel)
    from annulon.response.audit_provisioning import (
        DEFAULT_MAX_TRAIL_BYTES, AuditProvisioner, BsmAuditTelemetry)
    try:
        provisioner = AuditProvisioner(
            LibSystemAuditKernel(),
            state_dir=Path(str(raw.get("state_dir")
                               or DEFAULT_AUDIT_STATE_DIR)),
            max_trail_bytes=integer(raw, "max_trail_bytes",
                                    DEFAULT_MAX_TRAIL_BYTES, minimum=1))
        source = BsmAuditTelemetry(
            provisioner,
            sweep_interval=number(raw, "sweep_seconds", 5.0, minimum=0.05))
    except (AuditKernelUnavailable, TypeError, ValueError) as exc:
        raise SystemExit(f"telemetry stream 'bsm_audit' unusable: {exc}")
    return source, frozenset(callers)


def build_server(config_path: Path) -> tuple[Broker, BrokerServer]:
    raw = _load(config_path)
    policy_path = raw.get("policy_file")
    if policy_path:
        try:
            policy = BrokerPolicy.load(Path(policy_path))
        except PolicyError as exc:
            # An unreadable policy yields a broker that denies, never one
            # that allows by default -- but starting at all with no policy
            # would hide the misconfiguration, so this is fatal.
            raise SystemExit(f"broker policy unusable: {exc}")
    else:
        policy = BrokerPolicy()

    callers = {}
    for uid, name in (raw.get("caller_uids") or {}).items():
        try:
            callers[int(uid)] = str(name)
        except (TypeError, ValueError):
            raise SystemExit(f"caller_uids key {uid!r} is not a uid")

    telemetry, telemetry_callers = _telemetry(raw.get("telemetry"),
                                              set(callers.values()))

    config = BrokerConfig(
        host_id=str(raw.get("host_id") or os.uname().nodename),
        boot_id=str(raw.get("boot_id") or _boot_id()),
        socket_path=str(raw.get("socket_path") or "/run/annulon/broker.sock"),
        journal_path=Path(raw.get("journal_path")
                          or "/var/lib/annulon/actions.jsonl"),
        caller_uids=callers,
        telemetry_callers=telemetry_callers,
        socket_group=_socket_group(raw.get("socket_group")),
        require_privilege=flag(raw, "require_privilege", True))

    broker = Broker(config, policy,
                    enforcer=_enforcer(str(raw.get("backend",
                                                       DEFAULT_BACKEND))),
                    telemetry=telemetry)
    server = BrokerServer(broker, config,
                          sweep_interval=number(raw, "sweep_seconds", 1.0,
                                                minimum=0.05))
    return broker, server


def _socket_group(raw: object) -> int | None:
    """The group allowed to reach the socket: a gid or a group name.

    Absent means the broker's own group. A name that does not resolve is
    fatal: the alternative is a broker that starts and that its core can
    never reach.
    """
    if raw is None:
        return None
    if type(raw) is int and raw >= 0:
        return raw
    if isinstance(raw, str) and raw:
        import grp
        try:
            return grp.getgrnam(raw).gr_gid
        except KeyError:
            raise SystemExit("socket_group names a group that does not exist")
    raise SystemExit("socket_group must be a group name or a gid")


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return "unknown-boot"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="annulon-broker", description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--check", action="store_true",
                        help="load the configuration and exit without serving")
    args = parser.parse_args(argv)

    broker, server = build_server(args.config)
    if args.check:
        print(json.dumps(broker.status(), indent=2, sort_keys=True))
        return 0

    server.start()
    # Reconcile before serving: state left by a previous process must be
    # accounted for before new actions are accepted (ADR-048).
    for note in broker.reconcile():
        print(f"[reconcile] {note}", file=sys.stderr)
    print(f"[telemetry] {json.dumps(broker.telemetry_status(), sort_keys=True)}",
          file=sys.stderr)

    def _stop(_signum, _frame) -> None:
        # A flag only. The teardown runs below, on this thread, after the
        # request in progress has finished and released the broker's lock.
        server.request_stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.stop()
        for failure in server.telemetry_restore_failures:
            print(f"[telemetry] NOT RESTORED: {failure}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
