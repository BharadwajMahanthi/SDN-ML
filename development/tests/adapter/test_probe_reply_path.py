"""Host-location hijack detection, end to end through the adapter contract.

Three defects stood between the SDN pack and a real detection; each was
reproduced through the real controller and then on Open vSwitch
(``infra/lab/refvm_sdn_hijack_verify.py``):

* KF-137 -- no path from a reply frame to the core. The contract had no
  inbound event for it; ``observe_probe_reply`` was reachable only by a
  test calling it directly.
* KF-146 -- a second frame from the impostor at its own port cancelled
  the probe and accepted the move.
* KF-147 -- the probe asked for the address carried by the frame that
  triggered it, i.e. one the impostor chose, so the real host never
  answered. On OVS the victim received the probe asking for 10.10.0.4
  and stayed silent.

Every test drives the fake adapter's events -- the same events the real
adapter emits -- and never calls into the controller directly.
"""

from __future__ import annotations

import pytest

from sdnguard.adapter.contract import ProbeReplyObserved, SecurityCore
from sdnguard.adapter.fake import FakeAdapter
from sdnguard.adapter.normalize import is_probe_reply, parse_ethernet
from sdnguard.clock import ManualClock
from sdnguard.controller.app import SecurityController
from sdnguard.domain.events import EnforcementAction, FindingKind
from sdnguard.domain.host import HostIdentity, IPAddress, MacAddress
from sdnguard.domain.identity import DatapathId, PortIdentity
from sdnguard.hosts.movement import (
    EVIDENCE_TRUNCATED, MAX_EVIDENCE, MovementState,
)
from sdnguard.policy.engine import PolicyEngine, PolicyMode

DPID = DatapathId(0x0000AABBCCDDEE01)
P1, P2, P4 = (PortIdentity.of(DPID.value, n) for n in (1, 2, 4))
MAC = MacAddress.parse("02:00:00:00:00:01")
VICTIM = HostIdentity.of(MAC, IPAddress.parse("10.10.0.1"))
IMPOSTOR_OWN_IP = HostIdentity.of(MAC, IPAddress.parse("10.10.0.4"))
NO_IP = HostIdentity.of(MAC)
PROBE_MAC = MacAddress.parse("02:ff:ff:ff:ff:fe")


def build(policy=None):
    adapter = FakeAdapter()
    clock = ManualClock(adapter.now)
    controller = SecurityController(
        commands=adapter.commands(), clock=clock,
        **({"policy": policy} if policy else {}))
    adapter.attach(controller)
    adapter.connect_switch(DPID, [1, 2, 4])

    def advance(seconds):
        adapter.advance(seconds)
        clock.advance(seconds)
        controller.tick()

    return adapter, controller, advance


def kinds(controller):
    return [r.finding.kind for r in controller.evidence]


def hijack(controller):
    return [r for r in controller.evidence
            if r.finding.kind is FindingKind.HOST_LOCATION_HIJACK]


# -- KF-137: the reply reaches the core through the contract ------------------

def test_the_contract_carries_probe_replies():
    assert hasattr(SecurityCore, "on_probe_reply")
    assert isinstance(SecurityController(commands=FakeAdapter()), SecurityCore)


def test_a_reply_through_the_adapter_produces_the_hijack_finding():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(VICTIM, P4)                   # impostor
    adapter.probe_reply(P1, MAC)                       # victim answers at home
    assert FindingKind.HOST_LOCATION_HIJACK in kinds(controller)
    assert controller.stats.probe_replies == 1
    assert controller.stats.probe_replies_unmatched == 0


@pytest.mark.parametrize("port,replier", [
    (P2, MAC),                                          # wrong port
    (P4, MAC),                                          # the impostor's own port
    (P1, MacAddress.parse("02:00:00:00:00:09")),        # someone else answers
])
def test_a_reply_that_does_not_match_is_not_evidence(port, replier):
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(VICTIM, P4)
    adapter.probe_reply(port, replier)
    assert hijack(controller) == []
    assert controller.stats.probe_replies_unmatched == 1
    # The real reply still counts afterwards: an unmatched one did not
    # consume the probe.
    adapter.probe_reply(P1, MAC)
    assert len(hijack(controller)) == 1


def test_a_reply_with_no_probe_outstanding_is_ignored_and_counted():
    adapter, controller, _ = build()
    adapter.host_traffic(VICTIM, P1)
    adapter.probe_reply(P1, MAC)
    assert len(controller.evidence) == 0
    assert controller.stats.probe_replies_unmatched == 1


def test_a_reply_after_the_deadline_is_too_late():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(VICTIM, P4)
    advance(5)                                          # probe expired
    adapter.probe_reply(P1, MAC)
    assert hijack(controller) == []
    assert controller.stats.probe_replies_unmatched == 1


def test_a_reply_after_a_reconnect_does_not_resolve_the_old_probe():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(VICTIM, P4)
    adapter.connect_switch(DPID, [1, 2, 4])             # new generation
    adapter.probe_reply(P1, MAC)
    assert hijack(controller) == []


# -- KF-146: the impostor's further frames do not cancel validation -----------

@pytest.mark.parametrize("extra_frames", [1, 2, 10, 500])
def test_an_impostor_that_keeps_sending_is_still_caught(extra_frames):
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    for _ in range(1 + extra_frames):
        adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    assert controller.movement._states[MAC].state is MovementState.VALIDATING
    assert len(controller.probes) == 1
    adapter.probe_reply(P1, MAC)
    found = hijack(controller)
    assert len(found) == 1
    evidence = found[0].finding.evidence
    assert len(evidence) <= MAX_EVIDENCE
    assert sum("while validating" in e for e in evidence) == 1


def test_the_finding_names_the_impostors_port_even_if_the_victim_speaks():
    """The victim's own background traffic during validation must not
    move the finding -- or, enforcing, the quarantine -- onto its port."""
    policy = PolicyEngine(mode=PolicyMode.ENFORCE,
                          rules=PolicyEngine.default_rules())
    adapter, controller, advance = build(policy)
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(VICTIM, P4)
    adapter.host_traffic(VICTIM, P1)                    # victim chatter
    adapter.host_traffic(VICTIM, P4)
    adapter.probe_reply(P1, MAC)
    (record,) = hijack(controller)
    assert str(record.finding.port) == str(P4)
    assert record.decision.action is EnforcementAction.QUARANTINE
    assert record.decision.scope == P4


def test_a_legitimate_move_is_still_accepted_when_the_old_port_is_silent():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    adapter.set_port(P1, False)
    adapter.set_port(P1, True)
    advance(10)
    adapter.host_traffic(VICTIM, P4)
    adapter.host_traffic(VICTIM, P4)                    # it keeps talking
    advance(5)                                          # nobody answers at P1
    assert hijack(controller) == []
    assert controller.movement._states[MAC].state is MovementState.MOVE_ACCEPTED


# -- KF-147: the probe asks for the address the host had ---------------------

def test_the_probe_asks_for_the_victims_address_not_the_impostors():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    (sent,) = adapter.sent
    assert sent.probe.target_port == P1
    assert sent.probe.identity.ip == VICTIM.ip


def test_an_impostor_frame_with_no_address_does_not_blank_the_probe():
    """On OVS the move was triggered by an IPv6 frame with no IPv4
    address, and the probe went out asking for nothing."""
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(NO_IP, P4, source="ipv6")
    (sent,) = adapter.sent
    assert sent.probe.identity.ip == VICTIM.ip


def test_with_no_known_address_the_probe_is_inconclusive_not_silence():
    """A probe nobody can answer must not be read as "the host left"."""
    adapter, controller, advance = build()
    adapter.host_traffic(NO_IP, P1, source="ipv6")
    advance(10)
    adapter.host_traffic(NO_IP, P4, source="ipv6")
    assert adapter.sent == []                           # nothing sent
    assert controller.stats.probes_without_address == 1
    state = controller.movement._states[MAC].state
    assert state is MovementState.INCONCLUSIVE
    assert state is not MovementState.MOVE_ACCEPTED
    advance(10)
    assert controller.movement._states[MAC].state is not MovementState.MOVE_ACCEPTED


# -- the shared recognition rule the real adapter uses -------------------------

def _frame(*, op=2, eth_dst=PROBE_MAC, eth_src=MAC):
    sender = bytes.fromhex(str(eth_src).replace(":", ""))
    target = bytes.fromhex(str(eth_dst).replace(":", ""))
    body = (b"\x00\x01\x08\x00\x06\x04" + op.to_bytes(2, "big") + sender
            + bytes([10, 10, 0, 1]) + target + bytes([0, 0, 0, 0]))
    return parse_ethernet(target + sender + b"\x08\x06" + body)


def test_an_arp_reply_to_the_probe_address_is_a_probe_reply():
    assert is_probe_reply(_frame(), PROBE_MAC) is True


@pytest.mark.parametrize("frame", [
    _frame(op=1),                                       # a request
    _frame(eth_dst=MacAddress.parse("02:00:00:00:00:09")),  # to someone else
    _frame(eth_dst=MacAddress.parse("ff:ff:ff:ff:ff:ff")),  # broadcast
    _frame(op=3),
])
def test_nothing_else_is(frame):
    assert is_probe_reply(frame, PROBE_MAC) is False


def test_the_reply_event_is_a_plain_value():
    event = ProbeReplyObserved(P1, MAC, FakeAdapter().now, 1)
    assert event.receiving_port == P1 and event.replier == MAC
    with pytest.raises(AttributeError):
        event.replier = None


# -- the evidence bound --------------------------------------------------------

def test_evidence_is_capped_with_one_marker():
    from sdnguard.hosts.movement import HostMovementState
    state = HostMovementState.unknown(VICTIM)
    for i in range(MAX_EVIDENCE * 3):
        state = state.with_evidence(f"line {i}")
    assert len(state.evidence) == MAX_EVIDENCE
    assert state.evidence[-1] == EVIDENCE_TRUNCATED
    assert state.evidence.count(EVIDENCE_TRUNCATED) == 1
    assert state.evidence[0] == "line 0"


# -- KF-148: after a detection, the victim is never the one accused ------------

def detected(policy=None):
    """The sequence measured on OVS up to the first, correct, finding."""
    adapter, controller, advance = build(policy)
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    for _ in range(5):
        adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    adapter.probe_reply(P1, MAC)
    return adapter, controller, advance


def test_after_detection_the_host_is_believed_where_it_answered():
    _, controller, _ = detected()
    state = controller.movement.get(MAC)
    assert state.state is MovementState.SUSPICIOUS_MOVE
    assert state.current.port == P1 and state.suspect == P4


def test_the_measured_sequence_never_accuses_the_victims_port():
    """On OVS: the victim kept talking at P1, the impostor at P4; the old
    controller read the victim as moving back, probed P4 asking for the
    impostor's address, got the impostor's answer, and accused P1."""
    policy = PolicyEngine(mode=PolicyMode.ENFORCE,
                          rules=PolicyEngine.default_rules())
    adapter, controller, advance = detected(policy)
    probes_before = len(adapter.sent)
    for _ in range(20):
        adapter.host_traffic(VICTIM, P1)                # victim chatter
        adapter.host_traffic(IMPOSTOR_OWN_IP, P4)       # impostor keeps going
        adapter.probe_reply(P4, MAC)                    # impostor answers anything
        advance(1)
    assert len(adapter.sent) == probes_before           # no ping-pong probes
    found = hijack(controller)
    assert len(found) == 1                              # one incident, one finding
    assert all(str(r.finding.port) == str(P4) for r in controller.evidence)
    assert all(r.decision.scope in (None, P4) for r in controller.evidence)


def test_the_impostors_address_never_becomes_the_victims():
    adapter, controller, advance = detected()
    for _ in range(5):
        adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    assert controller.movement.get(MAC).identity.ip == VICTIM.ip


def test_the_victim_can_still_move_legitimately_after_an_incident():
    adapter, controller, advance = detected()
    adapter.set_port(P1, False)
    adapter.set_port(P1, True)
    adapter.host_traffic(VICTIM, P2)                    # a third port
    probe = adapter.sent[-1].probe
    assert probe.target_port == P1 and probe.identity.ip == VICTIM.ip
    advance(5)                                          # nobody at P1 now
    state = controller.movement.get(MAC)
    assert state.state is MovementState.MOVE_ACCEPTED
    assert state.current.port == P2


def test_an_address_is_learned_only_at_the_hosts_own_uncontested_port():
    adapter, controller, advance = build()
    adapter.host_traffic(NO_IP, P1, source="ipv6")
    assert controller.movement.get(MAC).identity.ip is None
    adapter.host_traffic(VICTIM, P1)                    # same port, with an IP
    assert controller.movement.get(MAC).identity.ip == VICTIM.ip
    adapter.host_traffic(NO_IP, P1, source="ipv6")      # no IP does not erase it
    assert controller.movement.get(MAC).identity.ip == VICTIM.ip


# -- mutation survivors in today's code ----------------------------------------

def test_evidence_at_exactly_the_cap_is_kept_whole():
    from sdnguard.hosts.movement import HostMovementState
    state = HostMovementState.unknown(VICTIM)
    for i in range(MAX_EVIDENCE):
        state = state.with_evidence(f"line {i}")
    assert len(state.evidence) == MAX_EVIDENCE
    assert EVIDENCE_TRUNCATED not in state.evidence
    assert state.evidence[-1] == f"line {MAX_EVIDENCE - 1}"


def test_the_suspect_port_is_recorded_once_however_long_the_impostor_talks():
    adapter, controller, _ = detected()
    for _ in range(50):
        adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    evidence = controller.movement.get(MAC).evidence
    assert sum("seen again at suspect port" in e for e in evidence) == 1


def test_an_impostor_returning_after_the_victim_moved_on_is_caught_again():
    """The incident ends when the host's location is next settled; the
    old suspect port is then an ordinary port, and a frame there is a new
    move to validate -- not a repeat to ignore."""
    adapter, controller, advance = detected()
    adapter.set_port(P1, False)
    adapter.set_port(P1, True)
    adapter.host_traffic(VICTIM, P2)                    # victim moves on
    advance(5)
    assert controller.movement.get(MAC).state is MovementState.MOVE_ACCEPTED
    sent_before = len(adapter.sent)
    adapter.host_traffic(IMPOSTOR_OWN_IP, P4)           # impostor returns
    assert len(adapter.sent) == sent_before + 1
    probe = adapter.sent[-1].probe
    assert probe.target_port == P2 and probe.identity.ip == VICTIM.ip
    adapter.probe_reply(P2, MAC)
    assert [str(r.finding.port) for r in hijack(controller)] == [str(P4)] * 2


def test_a_finding_with_no_port_anywhere_is_not_built():
    """No port on the action and no current location: there is nothing
    to name, and a finding must name a port."""
    from datetime import datetime, timezone
    from sdnguard.detection.deterministic import DetectionPolicy, HostHijackDetector
    from sdnguard.hosts.movement import Action, ActionKind, HostMovementState
    state = HostMovementState.unknown(VICTIM)
    action = Action.of(ActionKind.EMIT_FINDING, "host_location_hijack")
    assert action.port is None and state.current is None
    found = HostHijackDetector(DetectionPolicy()).from_resolution(
        state, [action], datetime(2026, 12, 27, tzinfo=timezone.utc))
    assert found == []
