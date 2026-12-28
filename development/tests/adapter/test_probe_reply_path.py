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

The shared contract uses the test adapter. The installed OS-Ken cases
exercise the production handlers and serializers with a test send queue.
"""

from __future__ import annotations

from datetime import UTC, timedelta

import pytest
from sdnguard.adapter.contract import ProbeReplyObserved, SecurityCore, SendOutcome
from sdnguard.adapter.fake import FakeAdapter
from sdnguard.adapter.normalize import is_probe_reply, parse_ethernet
from sdnguard.clock import ManualClock
from sdnguard.controller.app import SecurityController
from sdnguard.domain.events import EnforcementAction, FindingKind, ProbeRequest
from sdnguard.domain.host import HostIdentity, IPAddress, MacAddress
from sdnguard.domain.identity import DatapathId, PortIdentity
from sdnguard.hosts.movement import (
    EVIDENCE_TRUNCATED,
    MAX_EVIDENCE,
    MovementState,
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
    adapter, _controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    (sent,) = adapter.sent
    assert sent.probe.target_port == P1
    assert sent.probe.identity.ip == VICTIM.ip


def test_an_impostor_frame_with_no_address_does_not_blank_the_probe():
    """On OVS the move was triggered by an IPv6 frame with no IPv4
    address, and the probe went out asking for nothing."""
    adapter, _controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(NO_IP, P4, source="ipv6")
    (sent,) = adapter.sent
    assert sent.probe.identity.ip == VICTIM.ip


@pytest.mark.parametrize("previous", [
    NO_IP, *(HostIdentity.of(MAC, IPAddress.parse(ip)) for ip in (
        "0.0.0.0", "255.255.255.255", "224.0.0.1", "2001:db8::1")),
])
def test_with_no_known_address_the_probe_is_inconclusive_not_silence(previous):
    """A probe nobody can answer must not be read as "the host left"."""
    adapter, controller, advance = build()
    adapter.host_traffic(previous, P1, source="ipv6" if previous.ip is None else "arp")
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

def _reply_bytes(*, op=2, eth_dst=PROBE_MAC, eth_src=MAC, sender_ip=VICTIM.ip):
    sender = eth_src.to_bytes()
    target = eth_dst.to_bytes()
    body = (b"\x00\x01\x08\x00\x06\x04" + op.to_bytes(2, "big") + sender
            + sender_ip.packed + target + bytes(4))
    return target + sender + b"\x08\x06" + body


def _frame(**kwargs):
    return parse_ethernet(_reply_bytes(**kwargs))


def test_an_arp_reply_to_the_probe_address_is_a_probe_reply():
    assert is_probe_reply(_frame(), PROBE_MAC) is True


def test_every_incomplete_reply_is_rejected_even_when_the_opcode_is_visible():
    raw = _reply_bytes()
    for end in range(14, len(raw)):
        assert not is_probe_reply(parse_ethernet(raw[:end]), PROBE_MAC), end
    assert is_probe_reply(parse_ethernet(raw.ljust(60, b"\x00")), PROBE_MAC)


@pytest.mark.parametrize("offset", [15, 17, 18, 19, 22, 32, 41])
def test_wrong_layout_or_arp_addresses_are_not_probe_evidence(offset):
    # Hardware/protocol types and sizes, sender MAC, target MAC, target IP.
    raw = bytearray(_reply_bytes())
    raw[offset] ^= 1
    assert not is_probe_reply(parse_ethernet(raw), PROBE_MAC)


@pytest.mark.parametrize("source", ["00:00:00:00:00:00", "01:00:00:00:00:01"])
def test_a_non_host_cannot_supply_probe_evidence(source):
    assert not is_probe_reply(_frame(eth_src=MacAddress.parse(source)), PROBE_MAC)


def test_broadcast_cannot_become_a_probe_address():
    broadcast = MacAddress.parse("ff:ff:ff:ff:ff:ff")
    assert not is_probe_reply(_frame(eth_dst=broadcast), broadcast)


def test_wrong_sender_address_does_not_consume_the_probe():
    adapter, controller, advance = build()
    adapter.host_traffic(VICTIM, P1)
    advance(10)
    adapter.host_traffic(IMPOSTOR_OWN_IP, P4)
    adapter.probe_reply(P1, MAC, sender_ip=IMPOSTOR_OWN_IP.ip)
    assert not kinds(controller)
    assert controller.stats.probe_replies_unmatched == 1 and len(controller.probes) == 1
    adapter.probe_reply(P1, MAC)
    assert len(hijack(controller)) == 1


@pytest.fixture
def openflow():
    pytest.importorskip("os_ken")
    from .osken_driver import OpenFlowDriver
    return OpenFlowDriver()


def _sighting(identity):
    return _reply_bytes(eth_dst=MacAddress.parse("ff:ff:ff:ff:ff:ff"),
                        op=1, sender_ip=identity.ip)


def test_osken_packet_in_must_match_the_original_probe(openflow):
    """Real framework messages through both directions of the adapter."""
    dp = openflow.connect_switch(DPID, [1, 4])
    controller = openflow.controller
    openflow.receive(dp, _sighting(VICTIM))
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    outbound = dp.send_msg.call_args.args[0]
    assert isinstance(outbound, dp.ofproto_parser.OFPPacketOut)
    assert [a.port for a in outbound.actions] == [1]
    outbound.serialize()
    request = parse_ethernet(outbound.data)
    assert request.destination_ip == VICTIM.ip and request.source_mac == PROBE_MAC
    openflow.receive(dp, _reply_bytes()[:-1])
    assert controller.stats.probe_replies == 0 and controller.stats.observations == 2
    assert openflow.adapter.probe_replies_rejected == 1
    openflow.receive(dp, _reply_bytes(sender_ip=IMPOSTOR_OWN_IP.ip))
    assert controller.stats.probe_replies_unmatched == 1
    assert not kinds(controller) and len(controller.probes) == 1
    openflow.receive(dp, _reply_bytes())
    assert len(hijack(controller)) == 1 and len(controller.probes) == 0
    assert controller.stats.observations == 2


def test_adapter_timer_and_packet_in_share_the_controller_clock(openflow):
    from sdnguard.adapter.osken import OsKenAdapter, _ProbeTick
    unattached = OsKenAdapter()
    unattached._on_probe_tick(_ProbeTick())
    assert unattached.health()["timer_ticks"] == 0
    dp = openflow.connect_switch(DPID, [1, 4])
    openflow.receive(dp, _sighting(VICTIM))
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    openflow.adapter._on_probe_tick(_ProbeTick())
    assert len(openflow.controller.probes) == 1
    openflow.controller.clock.advance(3)
    openflow.adapter._on_probe_tick(_ProbeTick())
    assert not openflow.controller.probes
    assert openflow.adapter.health()["timer_ticks"] == 2
    assert openflow.controller.movement.state_of(MAC) is MovementState.MOVE_ACCEPTED


def test_superseded_connection_cannot_reply_or_disconnect_replacement(openflow):
    old = openflow.connect_switch(DPID, [1, 4])
    current = openflow.connect_switch(DPID, [1, 4])
    openflow.receive(current, _sighting(VICTIM))
    openflow.receive(current, _sighting(IMPOSTOR_OWN_IP), 4)
    openflow.receive(old, _reply_bytes())
    openflow.change(old, old.ofproto.OFPPR_DELETE, openflow.port(1))
    openflow.describe(old, [openflow.port(2)])
    openflow.close(old)
    assert not kinds(openflow.controller) and len(openflow.controller.probes) == 1
    assert openflow.adapter.ports_of(DPID) == (P1, P4)
    assert openflow.controller.ports.get(P1).is_up
    assert openflow.adapter.is_connected(DPID)
    openflow.receive(current, _reply_bytes())
    assert len(hijack(openflow.controller)) == 1


def test_port_changes_and_partial_inventory_control_actual_sends(openflow):
    dp = openflow.features(DPID)
    ofp = dp.ofproto
    probe = ProbeRequest.create(VICTIM, P1, openflow.now, timedelta(seconds=3))

    def send():
        return openflow.adapter.send_probe(probe, generation=1).outcome

    openflow.describe(dp, [openflow.port(1, state=ofp.OFPPS_LINK_DOWN)], more=True)
    assert not openflow.adapter.ports_of(DPID)
    openflow.describe(dp, [openflow.port(4), openflow.port(ofp.OFPP_LOCAL)])
    assert openflow.adapter.ports_of(DPID) == (P1, P4)
    assert openflow.controller.switches.generation_of(DPID) == 1
    assert send() is SendOutcome.PORT_DOWN
    assert not openflow.controller.ports.get(P1).is_up
    openflow.set_port(P1, True)
    assert send() is SendOutcome.SENT
    openflow.change(dp, ofp.OFPPR_DELETE, openflow.port(1))
    assert send() is SendOutcome.NO_SUCH_PORT
    openflow.change(dp, ofp.OFPPR_ADD, openflow.port(1, config=ofp.OFPPC_PORT_DOWN))
    assert send() is SendOutcome.PORT_DOWN
    openflow.set_port(P1, True)
    assert openflow.controller.ports.get(P1).is_up
    dp.send_msg.return_value = False
    assert send() is SendOutcome.TRANSPORT_ERROR


def test_down_port_does_not_turn_into_acceptance_after_timeout(openflow):
    dp = openflow.connect_switch(DPID, [1, 4])
    openflow.receive(dp, _sighting(VICTIM))
    openflow.set_port(P1, False)
    dp.send_msg.reset_mock()
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    openflow.controller.clock.advance(5)
    openflow.controller.tick()
    dp.send_msg.assert_not_called()
    assert openflow.controller.movement.state_of(MAC) is MovementState.INCONCLUSIVE


@pytest.mark.parametrize("lost", [P1, P4])
def test_inflight_probe_loses_either_endpoint(openflow, lost):
    dp = openflow.connect_switch(DPID, [1, 2, 4])
    openflow.receive(dp, _sighting(VICTIM))
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    controller = openflow.controller
    assert len(controller.probes) == 1
    openflow.set_port(P2, False)
    assert len(controller.probes) == 1
    openflow.set_port(lost, False)
    openflow.set_port(lost, True)
    openflow.receive(dp, _reply_bytes())
    controller.clock.advance(5)
    assert not controller.tick()
    assert controller.movement.state_of(MAC) is MovementState.INCONCLUSIVE
    assert controller.health()["probes_invalidated"] == 1
    # The two observed locations remain evidence even though the probe
    # lost its endpoint. Neither observation attests a hijack.
    assert kinds(controller) == [FindingKind.PROBE_UNRESOLVED, FindingKind.HOST_MULTI_LOCATION]


def test_readded_port_is_up_and_replaced_connection_forgets_it(openflow):
    dp = openflow.connect_switch(DPID, [1, 4])
    openflow.change(dp, dp.ofproto.OFPPR_DELETE, openflow.port(1))
    openflow.change(dp, dp.ofproto.OFPPR_ADD, openflow.port(1))
    assert openflow.controller.ports.get(P1).is_up
    openflow.receive(dp, _sighting(VICTIM))
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    replacement = openflow.features(DPID)
    assert not openflow.controller.probes
    assert not openflow.adapter.is_connected(DPID)
    openflow.describe(replacement, [openflow.port(2)])
    assert openflow.controller.ports.get(P1) is None
    assert openflow.adapter.ports_of(DPID) == (P2,)


def test_only_own_full_inventory_is_published_once(openflow):
    from sdnguard.domain.identity import OFPP_MAX
    dp = openflow.features(DPID)
    adapter = openflow.adapter
    ofp = dp.ofproto
    assert dp.inventory_xid is not None
    assert not adapter.ports_of(DPID)
    openflow.describe(dp, [openflow.port(1)], more=True)
    openflow.describe(dp, [openflow.port(2)], xid=dp.inventory_xid + 1)
    openflow.receive(dp, _sighting(VICTIM))
    assert not adapter.is_connected(DPID) and adapter.events_seen == 0
    openflow.change(dp, ofp.OFPPR_DELETE, openflow.port(1))
    openflow.change(dp, ofp.OFPPR_ADD, openflow.port(4))
    openflow.change(dp, ofp.OFPPR_MODIFY, openflow.port(2, state=ofp.OFPPS_LINK_DOWN))
    openflow.describe(dp, [openflow.port(n) for n in (0, 1, 2, OFPP_MAX, ofp.OFPP_LOCAL)])
    openflow.describe(dp, [openflow.port(1)])
    assert adapter.ports_of(DPID) == (P2, P4, PortIdentity.of(DPID.value, OFPP_MAX))
    assert not openflow.controller.ports.get(P2).is_up
    assert adapter.generation_of(DPID) == 1
    assert adapter.stale_events == 2
    for number in (0, ofp.OFPP_LOCAL):
        openflow.change(dp, ofp.OFPPR_ADD, openflow.port(number))
    for number in (1, 2):
        openflow.receive(dp, _sighting(VICTIM), number)
    assert adapter.unavailable_ingress == 3
    assert adapter.events_seen == 2


@pytest.mark.parametrize("results", [[False], [True, False], [True, OSError()]])
def test_failed_setup_cannot_publish_a_connection(openflow, results):
    dp = openflow.features(DPID, queue_results=results)
    openflow.describe(dp, [openflow.port(1)])
    assert openflow.adapter.inventory_errors == 1
    assert not openflow.adapter.is_connected(DPID)
    assert not openflow.adapter.ports_of(DPID)
    assert openflow.adapter.events_seen == 0
    openflow.connect_switch(DPID, [1])
    assert openflow.adapter.generation_of(DPID) == 1
    assert openflow.controller.switches.generation_of(DPID) == 1


@pytest.mark.parametrize("async_changes", [True, False])
def test_port_capacity_drops_the_whole_pending_snapshot(openflow, monkeypatch, async_changes):
    from sdnguard.adapter import osken
    monkeypatch.setattr(osken, "DEFAULT_MAX_PORTS", 1)
    dp = openflow.features(DPID)
    for number in (1, 2):
        if async_changes:
            openflow.change(dp, dp.ofproto.OFPPR_DELETE, openflow.port(number))
        else:
            openflow.describe(dp, [openflow.port(number)], more=True)
        assert openflow.adapter.inventory_errors == number - 1
    openflow.describe(dp, [])
    assert openflow.adapter.events_seen == 0
    assert not openflow.adapter.is_connected(DPID)


def test_oversize_final_reply_never_publishes_early_ports(openflow, monkeypatch):
    from sdnguard.adapter import osken
    monkeypatch.setattr(osken, "DEFAULT_MAX_PORTS", 1)
    dp = openflow.features(DPID)
    openflow.describe(dp, [openflow.port(1), openflow.port(2)])
    assert not openflow.adapter.events_seen
    assert openflow.controller.health()["switches_connected"] == 0
    assert openflow.adapter.inventory_errors == 1


def test_duplicate_handshake_and_port_churn_preserve_a_single_generation(openflow, monkeypatch):
    from unittest.mock import Mock

    from sdnguard.adapter import osken
    from sdnguard.adapter.contract import PortStatus
    monkeypatch.setattr(osken, "DEFAULT_MAX_PORTS", 1)
    dp = openflow.connect_switch(DPID, [1])
    dp.send_msg.reset_mock()
    openflow.handshake(dp)
    dp.send_msg.assert_not_called()
    record = Mock(wraps=openflow.controller.on_port_changed)
    monkeypatch.setattr(openflow.controller, "on_port_changed", record)
    openflow.change(dp, dp.ofproto.OFPPR_DELETE, openflow.port(1))
    openflow.change(dp, dp.ofproto.OFPPR_ADD, openflow.port(2))
    openflow.set_port(P2, True)
    assert [c.args[0].status for c in record.call_args_list] == [
        PortStatus.REMOVED, PortStatus.ADDED, PortStatus.UP]
    assert openflow.adapter.ports_of(DPID) == (P2,)
    assert openflow.adapter.generation_of(DPID) == 1


def test_pending_and_published_switches_share_a_bound(openflow, monkeypatch):
    from sdnguard.adapter import osken
    monkeypatch.setattr(osken, "DEFAULT_MAX_SWITCHES", 1)
    dp = openflow.features(DPID)
    other = DatapathId(DPID.value + 1)
    openflow.connect_switch(other, [1])
    openflow.describe(dp, [openflow.port(1)])
    assert openflow.adapter.is_connected(DPID)
    assert not openflow.adapter.is_connected(other)
    openflow.close(dp)
    openflow.connect_switch(other, [1])
    assert not openflow.adapter.is_connected(other)
    openflow.connect_switch(DPID, [2])
    assert openflow.adapter.generation_of(DPID) == 2
    assert openflow.adapter.health()["inventory_errors"] == 2


@pytest.mark.parametrize("flag", ["OFPPC_NO_FWD", "OFPPC_NO_RECV", "OFPPC_NO_PACKET_IN"])
def test_port_restricting_probe_or_reply_cannot_attest_silence(openflow, flag):
    dp = openflow.features(DPID)
    openflow.describe(dp, [openflow.port(1, config=getattr(dp.ofproto, flag))])
    probe = ProbeRequest.create(VICTIM, P1, openflow.now, timedelta(seconds=3))
    dp.send.reset_mock()
    assert openflow.adapter.send_probe(probe, generation=1).outcome is SendOutcome.PORT_DOWN
    dp.send.assert_not_called()


def test_failed_probe_queue_marks_move_inconclusive(openflow):
    dp = openflow.connect_switch(DPID, [1, 4])
    openflow.receive(dp, _sighting(VICTIM))
    dp.send.side_effect = OSError("transport detail")
    openflow.receive(dp, _sighting(IMPOSTOR_OWN_IP), 4)
    assert openflow.controller.stats.probes_undeliverable == 1
    assert not openflow.controller.probes
    assert openflow.controller.movement.state_of(MAC) is MovementState.INCONCLUSIVE


def test_packet_in_filters_before_emitting_events(openflow):
    dp = openflow.connect_switch(DPID, [1])
    start = openflow.adapter.events_seen
    for number in (None, 0, dp.ofproto.OFPP_LOCAL):
        openflow.receive(dp, _sighting(VICTIM), number)
    openflow.receive(dp, b"")
    openflow.receive(dp, bytes(14))
    assert openflow.adapter.events_seen == start
    openflow.receive(dp, bytes(12) + b"\x88\xcc")
    assert openflow.adapter.events_seen == start + 1
    assert openflow.controller.stats.observations == 0


@pytest.mark.parametrize("frame", [
    _frame(op=1),                                       # a request
    _frame(eth_dst=MacAddress.parse("02:00:00:00:00:09")),  # to someone else
    _frame(eth_dst=MacAddress.parse("ff:ff:ff:ff:ff:ff")),  # broadcast
    _frame(op=3),
])
def test_nothing_else_is(frame):
    assert is_probe_reply(frame, PROBE_MAC) is False


def test_the_reply_event_is_a_plain_value():
    event = ProbeReplyObserved(P1, MAC, FakeAdapter().now, 1, VICTIM.ip)
    assert event.receiving_port == P1 and event.replier == MAC
    assert event.sender_ip == VICTIM.ip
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
    adapter, controller, _advance = detected()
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
    adapter, controller, _advance = build()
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
    from datetime import datetime

    from sdnguard.detection.deterministic import DetectionPolicy, HostHijackDetector
    from sdnguard.hosts.movement import Action, ActionKind, HostMovementState
    state = HostMovementState.unknown(VICTIM)
    action = Action.of(ActionKind.EMIT_FINDING, "host_location_hijack")
    assert action.port is None and state.current is None
    found = HostHijackDetector(DetectionPolicy()).from_resolution(
        state, [action], datetime(2026, 12, 27, tzinfo=UTC))
    assert found == []
