"""The security controller: the one place the P4 components are wired together.

It implements :class:`SecurityCore`, so it can be driven by the fake adapter,
by a replay harness, or by a real OS-Ken adapter without changing a line. It
imports no framework (ADR-005) and holds no eventlet (ADR-017).

Design rules it enforces, each recovered from a specific legacy defect:

* A probe that cannot be sent is resolved immediately as UNDELIVERABLE rather
  than left outstanding forever.
* A switch disconnect cancels its probes, drops its ports and links, and
  invalidates movement state anchored to it.
* A stale connection generation cannot resolve a probe issued before a
  reconnect.
* Every detection produces a finding and a policy decision, both recorded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from sdnguard.adapter.contract import (
    LinkObserved,
    PortChanged,
    PortStatus,
    ProbeReplyObserved,
    SwitchCommands,
    SwitchConnected,
    SwitchDisconnected,
)
from sdnguard.clock import Clock, SystemClock
from sdnguard.detection.deterministic import (
    DetectionPolicy,
    HostHijackDetector,
    LinkFabricationDetector,
)
from sdnguard.domain.events import ProbeResult, SecurityFinding
from sdnguard.domain.host import HostIdentity, HostObservation, IPAddress
from sdnguard.domain.identity import PortIdentity
from sdnguard.hosts.movement import ActionKind, MovementStateMachine
from sdnguard.hosts.table import HostTable
from sdnguard.observability.evidence import EvidenceStore
from sdnguard.policy.engine import PolicyEngine
from sdnguard.probes.manager import ProbeManager, ProbeManagerFull, ProbeRejected
from sdnguard.topology.links import LinkRegistry
from sdnguard.topology.ports import ClassificationConflict, PortRegistry
from sdnguard.topology.switches import SwitchRegistry

__all__ = ["ControllerStats", "SecurityController"]


@dataclass
class ControllerStats:
    observations: int = 0
    movements: int = 0
    probes_issued: int = 0
    probes_undeliverable: int = 0
    probes_invalidated: int = 0
    findings: int = 0
    enforcements: int = 0
    dropped_events: int = 0
    probe_replies: int = 0
    probe_replies_unmatched: int = 0
    probes_without_address: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "observations": self.observations,
            "movements": self.movements,
            "probes_issued": self.probes_issued,
            "probes_undeliverable": self.probes_undeliverable,
            "probes_invalidated": self.probes_invalidated,
            "findings": self.findings,
            "enforcements": self.enforcements,
            "dropped_events": self.dropped_events,
            "probe_replies": self.probe_replies,
            "probe_replies_unmatched": self.probe_replies_unmatched,
            "probes_without_address": self.probes_without_address,
        }


@dataclass
class SecurityController:
    commands: SwitchCommands
    clock: Clock = field(default_factory=SystemClock)
    policy: PolicyEngine = field(default_factory=PolicyEngine)
    detection_policy: DetectionPolicy = field(default_factory=DetectionPolicy)
    probe_timeout: timedelta = timedelta(seconds=3)

    ports: PortRegistry = field(default_factory=PortRegistry)
    switches: SwitchRegistry = field(default_factory=SwitchRegistry)
    links: LinkRegistry = field(default_factory=LinkRegistry)
    hosts: HostTable = field(default_factory=HostTable)
    movement: MovementStateMachine = field(default_factory=MovementStateMachine)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)
    stats: ControllerStats = field(default_factory=ControllerStats)

    def __post_init__(self) -> None:
        self.probes = ProbeManager(clock=self.clock, timeout=self.probe_timeout)
        self.hijack = HostHijackDetector(self.detection_policy)
        self.fabrication = LinkFabricationDetector(self.detection_policy)

    # -- inbound: SecurityCore ------------------------------------------

    def on_switch_connected(self, event: SwitchConnected) -> None:
        self.switches.connect(event.dpid, event.at)
        for port in event.ports:
            self.ports.register(port)
        # A reconnect makes any probe issued under the old generation
        # unanswerable: the port may now be a different physical link.
        for result in self.probes.cancel_stale_generations(
                event.dpid, event.generation):
            self._resolve_probe(result)

    def on_switch_disconnected(self, event: SwitchDisconnected) -> None:
        self.switches.disconnect(event.dpid, event.at)
        try:
            for result in self.probes.cancel_switch(event.dpid):
                self._resolve_probe(result)
        finally:
            # Even a failed resolution must release the departed switch.
            # Read the ports before clearing the registry (KF-17).
            departed_ports = self.ports.ports_of(event.dpid)
            self.ports.remove_switch(event.dpid)
            self.links.remove_switch(event.dpid)
            for mac in self.movement.on_switch_lost(event.dpid):
                # The questioned location can disappear while the target
                # of its probe is on another, still connected switch.
                if self.probes.cancel(mac, "claiming switch disconnected") is not None:
                    self.stats.probes_invalidated += 1
            for port in departed_ports:
                self.hosts.forget_port(port)

    def on_port_changed(self, event: PortChanged) -> None:
        if event.status in (PortStatus.ADDED, PortStatus.UP):
            self.ports.observe_port_up(event.port)
            return
        # DOWN or REMOVED: record the migration pre-condition for every host
        # currently attached here, before any of them appears elsewhere.
        record = self.ports.observe_port_down(event.port)
        for mac in sorted(record.host_macs):
            state = self.movement.on_port_down(mac, event.port)
            if state is None or not state.has_outstanding_probe:
                continue
            if any(loc is not None and loc.port == event.port
                   for loc in (state.current, state.pending_from)):
                result = self.probes.cancel(mac, "movement endpoint went down")
                if result is not None:
                    self.stats.probes_invalidated += 1
                    self._resolve_probe(result)
        if event.status is PortStatus.REMOVED:
            self.links.remove_port(event.port)

    def on_host_observation(self, observation: HostObservation,
                            generation: int) -> None:
        self.stats.observations += 1
        conflict = self.ports.observe_host(observation.port, observation.mac)
        if conflict is not ClassificationConflict.NONE:
            self._record(self.fabrication.from_conflict(
                conflict, observation.identity, observation.port,
                observation.observed_at))

        # The address the host held *before* this frame. The table takes
        # each frame's IP as the host's latest, so after ``observe`` it is
        # whatever the frame that triggered a move claimed -- and that
        # frame may be the impostor's. A probe asking for the impostor's
        # chosen address is one the real host never answers (KF-147,
        # measured on OVS: the victim received the probe and stayed silent).
        # Not the host table's IP: that takes every frame's claim, including
        # an impostor's (KF-148). The movement state's identity changes only
        # on an uncontested sighting at the host's own location.
        prior = self.movement.get(observation.mac)
        prior_ip = prior.identity.ip if prior is not None else None
        self.hosts.observe(observation)
        _, actions = self.movement.on_observation(
            observation.identity, observation.to_location(), generation)
        self._perform(actions, observation, prior_ip)

    def on_link_observed(self, event: LinkObserved) -> None:
        conflict = self.ports.observe_lldp(event.receiving_port)
        if conflict is not ClassificationConflict.NONE:
            record = self.hosts.hosts_on(event.receiving_port)
            identity = record[0].identity if record else None
            if identity is not None:
                self._record(self.fabrication.from_conflict(
                    conflict, identity, event.receiving_port, event.at))
            return
        if event.claimed_source is not None:
            self.links.observe(event.receiving_port, event.claimed_source, event.at)

    # -- outbound and resolution ----------------------------------------

    def _perform(self, actions: list, observation: HostObservation,
                 prior_ip: IPAddress | None) -> None:
        for action in actions:
            if action.kind is ActionKind.ISSUE_PROBE and action.port is not None:
                self.stats.movements += 1
                self._issue_probe(observation, action.port, prior_ip)

    def _issue_probe(self, observation: HostObservation,
                     target: PortIdentity, prior_ip: IPAddress | None) -> None:
        # Ask for the address the host had at ``target``, never one taken
        # from the frame that raised the question.
        identity = HostIdentity(observation.mac, prior_ip)
        # The observation and the target need not be on the same switch.
        # Generation zero never names an established connection.
        generation = self.switches.generation_of(target.datapath_id) or 0
        try:
            probe = self.probes.issue(identity, target,
                                      generation=generation,
                                      timeout=self.probe_timeout)
        except (ProbeRejected, ProbeManagerFull):
            self.stats.dropped_events += 1
            return
        self.movement.on_probe_issued(observation.mac, probe)
        self.stats.probes_issued += 1

        if (prior_ip is None or prior_ip.version != 4 or prior_ip.is_unspecified
                or prior_ip.address.is_multicast or prior_ip.packed == b"\xff" * 4):
            # An ARP probe with no target address cannot be answered, so its
            # silence would be read as "the host left" -- a conclusion from
            # missing evidence. Resolved as undeliverable: inconclusive,
            # never accepted (KF-147; on OVS such probes went out asking
            # for nothing).
            self.stats.probes_without_address += 1
            self._undeliverable(
                probe.correlation_id,
                "no usable IPv4 address for the previous location; an ARP "
                "probe could not be answered")
            return

        try:
            result = self.commands.send_probe(probe, generation=generation)
        except Exception:
            # Preserve the original failure at the adapter boundary. An
            # exception must never leave a timer that can accept this move.
            self.stats.probes_undeliverable += 1
            self._undeliverable(probe.correlation_id, "adapter send failed")
            raise
        if not result.sent:
            # Never leave an unsendable probe outstanding: that is exactly how
            # the legacy probedPorts map grew without bound.
            self.stats.probes_undeliverable += 1
            self._undeliverable(
                probe.correlation_id, f"{result.outcome.value}: {result.detail}")

    def _undeliverable(self, correlation_id: str, reason: str) -> None:
        result = self.probes.mark_undeliverable(correlation_id, reason)
        if result is not None:
            self._resolve_probe(result)

    def tick(self) -> list[ProbeResult]:
        """Advance expiry. Called by the adapter's timer or by a test."""
        results = self.probes.expire()
        for result in results:
            self._resolve_probe(result)
        return results

    def _resolve_probe(self, result: ProbeResult) -> None:
        mac = self._mac_for(result.correlation_id)
        if mac is None:
            self.stats.dropped_events += 1
            return
        state, actions = self.movement.on_probe_result(mac, result)
        record = self.hosts.get(mac)
        findings = self.hijack.from_resolution(
            state, actions, self.clock.now(),
            concurrent_locations=record.concurrent_locations if record else 1)
        for finding in findings:
            self._record(finding)

    def _mac_for(self, correlation_id: str):
        for probe_id, mac in self.movement.outstanding_probes().items():
            if probe_id == correlation_id:
                return mac
        return None

    def on_probe_reply(self, event: ProbeReplyObserved) -> None:
        """A frame answering one of our probes (KF-137). The reply carries
        no correlation id, so it is matched to the one outstanding probe
        for the replier's MAC; the probe manager then requires the port it
        arrived on to be the port that was probed."""
        self.stats.probe_replies += 1
        entry = self.probes.outstanding_for(event.replier)
        # A reply on a later connection than the probe's is not an answer
        # to it: the port number may now be a different physical link.
        if entry is None or entry.generation != event.generation \
                or entry.request.identity.ip != event.sender_ip \
                or not self.observe_probe_reply(
                    entry.correlation_id, source_port=event.receiving_port,
                    mac=event.replier):
            self.stats.probe_replies_unmatched += 1

    def observe_probe_reply(self, correlation_id: str, *,
                            source_port: PortIdentity, mac) -> bool:
        """An observed frame that may be a probe reply. Returns whether it
        correlated -- an unmatched reply is not an error, just not evidence."""
        result = self.probes.correlate(correlation_id, source_port=source_port,
                                       mac=mac)
        if result is None:
            return False
        self._resolve_probe(result)
        return True

    def _record(self, finding: SecurityFinding | None) -> None:
        if finding is None:
            return
        self.stats.findings += 1
        decision = self.policy.decide(finding, self.clock.now())
        if decision.is_enforcing:
            self.stats.enforcements += 1
        self.evidence.record(finding, decision)

    # -- introspection ---------------------------------------------------

    def health(self) -> dict:
        return {
            "switches_connected": len(self.switches.connected()),
            "ports_tracked": len(self.ports),
            "hosts_tracked": len(self.hosts),
            "probes_outstanding": len(self.probes),
            "findings_recorded": len(self.evidence),
            "enforcement_disabled": self.policy.enforcement_disabled,
            **self.stats.as_dict(),
        }
