"""The unprivileged core as a runnable service.

Wiring only, and deliberately powerless: this process holds no capability to
change the host. It observes, attributes, detects, proposes, and reports
what the broker decided. If the broker is absent it says
`ENFORCEMENT_UNAVAILABLE` and carries on observing.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from datetime import timedelta
from pathlib import Path

from annulon.agent.host_agent import AgentConfig, HostAgent
from annulon.cli._config import flag, integer, number
from annulon.collectors.proc_connector import ProcConnectorSensor
from annulon.detect.attribution import WorkloadResolver
from annulon.detect.egress_policy import (
    EgressAllowlist, EgressPolicyDetector, WorkloadRule,
)
from annulon.detect.process_table import ProcessTable
from annulon.finding import AssessmentOutcome
from annulon.network.liveness import (
    NetworkLivenessMonitor, network_collection_health,
)
from annulon.network.normalize import NetworkNormalizer
from annulon.network.tracefs import (
    BROKER_STREAM, TracefsNetworkSensor, TracefsUnavailable,
)
from annulon.response.client import BrokerClient, TelemetryRefused
from annulon.response.from_finding import ContainmentPolicy

__all__ = ["main", "Agent"]

DEFAULT_CONFIG = Path("/etc/annulon/agent.json")


class Agent:
    """Sensor, resolver, detector, proposal — one turn at a time."""

    def __init__(self, config: dict) -> None:
        self.host_id = str(config.get("host_id") or os.uname().nodename)
        self.boot_id = str(config.get("boot_id") or "unknown-boot")
        # Where the kernel stream comes from (ADR-067). Stated in the
        # configuration and never inferred from the uid: an unprivileged
        # core that was not told to ask the broker fails naming this
        # setting, and a root core that was told to ask does not quietly
        # provision tracefs itself.
        self.telemetry_from_broker = flag(config, "telemetry_from_broker",
                                          False)
        self.client = BrokerClient(
            str(config.get("broker_socket") or "/run/annulon/broker.sock"))
        self.sensor = None if self.telemetry_from_broker else \
            TracefsNetworkSensor(
                buffer_kb=integer(config, "buffer_kb", 4096, minimum=1))
        self.monitor = NetworkLivenessMonitor()
        self.normalizer = NetworkNormalizer()
        self.resolver = WorkloadResolver(host_id=self.host_id,
                                         boot_id=self.boot_id)
        # The process tier, if this host and this privilege level allow it.
        # Attribution without it is late by construction: `/proc` is read
        # after the connection, so a short-lived process is already gone
        # (measured 34 resolved against 30 already-exited, KF-49) and a pid
        # that still resolves may have been reused. The table is fed while
        # processes are alive, which is the only moment their identity can
        # be captured.
        self.process_source, self.table, self._tier = \
            self._wire_process_tier(config)
        self.detector = EgressPolicyDetector(
            _allowlist(config), host_id=self.host_id, boot_id=self.boot_id)
        self.policy = ContainmentPolicy(
            host_id=self.host_id, boot_id=self.boot_id,
            duration=timedelta(seconds=integer(
                config, "containment_seconds", 300, minimum=1)))
        # Strict: the string "false" used to switch this ON (KF-135).
        self.propose = flag(config, "propose_containment", False)
        # Liveness has to be PROVED, not assumed, and nothing in this
        # process was proving it. See `maybe_prove_liveness`.
        self.liveness_interval = number(
            config, "liveness_interval_seconds", 300.0, minimum=0.0)
        # Disabling the probe is SAFE in the only direction that matters:
        # with no probe the monitor stays `NEVER_PROBED`, absence is not
        # trustworthy, and the detector refuses to conclude. It makes the
        # agent more conservative, never less, which is why it is allowed
        # to be a plain flag rather than a guarded one.
        self.liveness_enabled = flag(config, "liveness_enabled", True)
        self._liveness_due = 0.0

    def start_sensor(self) -> None:
        """Start the network sensor, obtaining its descriptor from the
        broker when configured to.

        Raises :class:`TracefsUnavailable` either way, with the reason,
        so the caller has one failure to report and the agent never runs
        without a sensor while claiming to watch.
        """
        if not self.telemetry_from_broker:
            self.sensor.start()
            return
        if self.sensor is not None:
            raise TracefsUnavailable("the network sensor is already started")
        try:
            grant = self.client.request_telemetry_descriptor(BROKER_STREAM)
        except TelemetryRefused as exc:
            raise TracefsUnavailable(
                f"the broker did not provide the {BROKER_STREAM} "
                f"descriptor: {exc}") from None
        events = grant.configuration.get("events")
        if not isinstance(events, list) \
                or not all(isinstance(e, str) for e in events):
            events = []
        try:
            sensor = TracefsNetworkSensor(
                descriptor=grant.descriptor, kernel_loss=self._kernel_loss,
                enabled_events=tuple(events[:16]))
            sensor.start()
        except BaseException:
            try:
                os.close(grant.descriptor)
            except OSError:
                pass
            raise
        self.sensor = sensor

    def _kernel_loss(self) -> tuple[int, int, int] | None:
        """The ring buffer's loss counters, from the only process that can
        read them. ``None`` -- unknown -- for any failure; the sensor
        turns that into "completeness not attested"."""
        try:
            counters = self.client.request_telemetry_counters(BROKER_STREAM)
        except TelemetryRefused:
            return None
        try:
            return (counters["overrun"], counters["commit_overrun"],
                    counters["dropped"])
        except KeyError:
            return None

    def _wire_process_tier(self, config: dict):
        """Start the process sensor and table, or say exactly why not.

        Three outcomes, and all three are reported rather than inferred:
        disabled by configuration, unavailable on this host, or running. A
        fourth outcome -- quietly not wiring it and leaving a report that
        looks the same either way -- is what KF-65 was.

        This never raises. The network tier stands on its own and an agent
        that refuses to observe because the *stronger* attribution tier is
        unavailable would trade all visibility for some confidence. What it
        must not do is keep quiet about which tier it got, because
        `PID_ONLY` and `CORRELATED` are the difference between a finding
        that can name a workload and one that cannot.
        """
        if not flag(config, "process_table", True):
            return None, None, ("disabled: process_table is false in the "
                                "configuration, so attribution cannot "
                                "exceed PID_ONLY")
        sensor = ProcConnectorSensor(host_id=self.host_id,
                                     boot_id=self.boot_id)
        ok, detail = sensor.preflight()
        if not ok:
            # Named, not swallowed. `requires_root` is True because joining
            # CN_IDX_PROC needs CAP_NET_ADMIN, so an unprivileged core lands
            # here -- which is a deployment fact the operator has to see,
            # not a detail to bury.
            return None, None, (f"unavailable: {detail}; attribution cannot "
                                f"exceed PID_ONLY")
        source = HostAgent(sensor, config=AgentConfig(
            enrich=True,
            # argv can carry secrets and nothing in attribution needs it.
            capture_argv=False,
            queue_size=integer(config, "process_queue_size", 8192, minimum=1)))
        try:
            source.start()
        except Exception as exc:                  # noqa: BLE001
            return None, None, (f"unavailable: process sensor failed to "
                                f"start: {exc}; attribution cannot exceed "
                                f"PID_ONLY")
        table = ProcessTable(host_id=self.host_id, boot_id=self.boot_id)
        return source, table, ("process_table: fed by the netlink process "
                               "connector while processes are alive, so a "
                               "table hit is CORRELATED and sufficient to "
                               "name a workload")

    def _pump(self) -> list:
        """One step of the ordinary pipeline, for the liveness probe.

        The probe is only meaningful if it travels the same path as real
        traffic, so this is the same drain and the same normaliser rather
        than a second reader beside them.
        """
        return self.normalizer.normalize_all(self.sensor.drain())

    def maybe_prove_liveness(self, *, now: float | None = None) -> bool:
        """Fire a liveness probe if one is due. Returns whether it ran.

        **Nothing in the shipped agent proved the network path.** The
        monitor was constructed and `consider()` was called on every
        observation, but `run()` -- the method that actually fires a probe
        and waits for it to come back -- was never called. So
        `monitor.status()` stayed `NEVER_PROBED` for the life of the
        process, `network_collection_health` recorded "the network path has
        never been proved", `trustworthy_absence` was false forever, and
        every finding came out INCONCLUSIVE. The agent could not propose
        containment for anything, ever (KF-103).

        Measured on REF-VM before this existed: a nine-second run with a
        working sensor produced 18 observations, 12 attributed from the
        process table, and `findings: 0` with
        `trustworthy_absence: false`. The detector was right to refuse --
        it was blind by its own measure -- and the blindness was the
        agent's own omission, not the host's.

        A failed probe is not treated as a reason to conclude anything. It
        removes the right to treat silence as meaningful, in both
        directions.
        """
        if not self.liveness_enabled:
            return False
        moment = time.monotonic() if now is None else now
        if moment < self._liveness_due:
            return False
        self._liveness_due = moment + self.liveness_interval
        try:
            self.monitor.run(self._pump, self.sensor.loss)
        except OSError:
            # A probe that cannot even open a socket is a failed probe, and
            # the monitor records that. It must not take the agent down:
            # the alternative is an agent that stops observing because its
            # self-check could not run.
            return False
        return True

    def turn(self) -> dict:
        """Drain, attribute, detect, and optionally propose. Returns a report."""
        self.maybe_prove_liveness()
        normalized = self.normalizer.normalize_all(self.sensor.drain())
        used_table = self.process_source is not None and self.table is not None
        if used_table:
            # Process events first, in the same turn: a connection made by a
            # process that exec'd moments earlier only resolves if the exec
            # is already in the table when the lookup happens.
            for event in self.process_source.drain(limit=20000):
                self.table.ingest(event)
            observations = self.table.resolve_all(normalized)
        else:
            observations = [self.resolver.resolve(o) for o in normalized]
        for observation in observations:
            self.monitor.consider(observation)
        health = network_collection_health(self.sensor.health(), self.monitor)
        result = self.detector.evaluate(
            observations, trustworthy_absence=health.trustworthy_absence,
            health_detail=health.blind_spot)

        outcomes = []
        for finding in result.findings:
            if finding.assessments[-1].outcome is not AssessmentOutcome.SUPPORTED:
                continue
            if not self.propose:
                outcomes.append({"finding": finding.finding_id,
                                 "action": "observe_only"})
                continue
            proposal = self.policy.propose(finding)
            if proposal.request is None:
                outcomes.append({"finding": finding.finding_id,
                                 "action": proposal.outcome})
                continue
            decision = self.client.send(proposal.request)
            outcomes.append({"finding": finding.finding_id,
                             "action": decision.outcome.value,
                             "reasons": [r.value for r in decision.reasons]})
        return {"observations": len(observations),
                "findings": len(result.findings),
                "trustworthy_absence": health.trustworthy_absence,
                # The proof behind the line above, stated separately. A
                # consumer that sees only `false` cannot tell a blind
                # sensor from one that has simply not been probed yet.
                "liveness": self.monitor.status(),
                # Stated every turn, not inferred from the absence of a
                # complaint. This agent wires the late-/proc resolver and no
                # process table, so a pid is read after the fact and reuse
                # cannot be ruled out: attribution tops out at PID_ONLY and
                # findings are INCONCLUSIVE rather than SUPPORTED. The
                # 40-of-40 attribution figure was measured with a table fed
                # by the experiment harness, which is not this path (KF-65).
                "attribution_tier": self.attribution_tier,
                # Keyed off what actually ran this turn, not a second copy
                # of the condition above. Re-deriving it let a half-wired
                # agent resolve through late `/proc` while reporting the
                # table's own health -- a report naming a tier that had not
                # run, which is KF-65 reappearing one line lower.
                "attribution": (self.table.health() if used_table
                                else self.resolver.stats.to_dict()),
                # What normalisation could not turn into an observation. The
                # normaliser counted this all along, and nothing read it, so
                # a connection discarded on the way in left no trace in any
                # report -- while `trustworthy_absence` stayed true (KF-86).
                # Stated here because a drop the operator cannot see is
                # indistinguishable from a quiet host.
                "normalization": self.normalizer.stats.to_dict(),
                "outcomes": outcomes}

    @property
    def attribution_tier(self) -> str:
        """What this agent has actually established, not what it wired.

        This was a constant string asserting no table was wired. A constant
        is right exactly once: it was right before the table existed and
        would have been silently wrong afterwards, the same shape as the
        hard-coded profile label of KF-52.

        Reporting what `_wire_process_tier` achieved was still not enough,
        and the first run on a real kernel proved it. The table was wired,
        the sensor was delivering 150 events for 50 processes, and the
        table recorded `observed_starts: 0` because `ingest` was reading
        the wrong attribute -- while this property said the table was "fed
        by the netlink process connector" (KF-100, KF-101). A statement
        about wiring is not a statement about a working feed, and the
        difference is the whole claim.

        So the measured feed is appended. A wired-but-unfed table reads as
        degraded here, because a report in which a blind tier is
        indistinguishable from a working one is the failure this project
        keeps finding.
        """
        if self.table is None:
            return self._tier
        stats = self.table.stats
        if stats.observed_starts == 0:
            return (f"{self._tier}; MEASURED: 0 process starts ingested, so "
                    f"no table hit is possible and attribution is falling "
                    f"back to late /proc -- treat this as PID_ONLY-grade "
                    f"until starts appear "
                    f"({stats.ingest_uninterpretable} event(s) could not be "
                    f"interpreted)")
        return (f"{self._tier}; MEASURED: {stats.observed_starts} start(s) "
                f"ingested, {stats.resolved_from_table} resolution(s) from "
                f"the table, {stats.resolved_from_proc} from late /proc")

    def stop(self) -> None:
        """Release the process sensor. Safe to call when none was wired."""
        if self.process_source is not None:
            self.process_source.stop()


def _allowlist(config: dict) -> EgressAllowlist:
    rules = []
    for entry in config.get("workloads") or []:
        rules.append(WorkloadRule(
            uid=int(entry["uid"]), service_name=str(entry.get("service", "")),
            permitted_destinations=tuple(entry.get("permitted_destinations", [])),
            permitted_ports=frozenset(int(p) for p in entry.get("permitted_ports", []))))
    return EgressAllowlist(tuple(rules))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="annulon-agent", description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--check", action="store_true",
                        help="report capability and exit without observing")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=1.0)
    args = parser.parse_args(argv)

    try:
        config = json.loads(args.config.read_text()) if args.config.exists() else {}
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"agent configuration unreadable: {exc}")

    if args.check:
        print(json.dumps({
            "sensor_available": TracefsNetworkSensor.available(),
            "missing": list(TracefsNetworkSensor.missing_requirements()),
            "capability": TracefsNetworkSensor.capability}, indent=2))
        return 0

    agent = Agent(config)
    try:
        agent.start_sensor()
    except TracefsUnavailable as exc:
        # Refuse to run blind while claiming to watch.
        hint = ""
        if not agent.telemetry_from_broker and os.geteuid() != 0:
            hint = ("; this process is not root and cannot provision "
                    "tracefs itself -- set \"telemetry_from_broker\": true "
                    "so the broker supplies the stream")
        agent.stop()
        raise SystemExit(f"network sensor unavailable: {exc}{hint}")

    stopping = {"now": False}

    def _stop(_signum, _frame) -> None:
        stopping["now"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        while not stopping["now"]:
            print(json.dumps(agent.turn(), sort_keys=True), flush=True)
            if args.once:
                break
            time.sleep(args.interval)
    finally:
        # Never None here: ``start_sensor`` either set it or raised above.
        agent.sensor.stop()
        agent.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
