"""The real OS-Ken adapter.

This is the **only** module in the project permitted to import ``os_ken`` or
``eventlet`` (ADR-005, ADR-017). Everything it does is translation: framework
event in, domain value out. No security rule lives here, and no decision is
taken here.

Two deliberate choices:

* **Raw bytes, not the framework's dissector.** PacketIn payloads go to our
  own :mod:`sdnguard.adapter.normalize` parser rather than ``os_ken.lib.packet``.
  The parser is then the same code on the lab host and on a laptop, it is
  covered by local fuzzing, and a framework swap does not change how a frame
  is interpreted.
* **Connection generations.** OS-Ken hands out a ``Datapath`` object per
  connection. A reconnect produces a new one, and anything issued under the
  old connection must not be resolved by the new one, so each connection is
  numbered and the number travels with every event.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.event import EventBase
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    DEAD_DISPATCHER,
    MAIN_DISPATCHER,
    set_ev_cls,
    set_ev_handler,
)
from os_ken.ofproto import ofproto_v1_3

from sdnguard.adapter.contract import (
    LinkObserved,
    PortChanged,
    PortStatus,
    ProbeReplyObserved,
    SecurityCore,
    SendOutcome,
    SendResult,
    SwitchConnected,
    SwitchDisconnected,
)
from sdnguard.adapter.normalize import (
    PROBE_SOURCE_IP,
    is_probe_reply,
    parse_ethernet,
    to_observation,
)
from sdnguard.domain.events import ProbeRequest
from sdnguard.domain.host import MacAddress
from sdnguard.domain.identity import OFPP_MAX, DatapathId, PortIdentity, PortNumber
from sdnguard.topology.ports import DEFAULT_MAX_PORTS
from sdnguard.topology.switches import DEFAULT_MAX_SWITCHES

__all__ = ["OsKenAdapter", "build_probe_frame"]

LOG = logging.getLogger("sdnguard.adapter.osken")


def _now() -> datetime:
    return datetime.now(UTC)


def _port_up(port: Any) -> bool:
    """Operational for the full probe exchange, including return Packet-In."""
    unusable = (ofproto_v1_3.OFPPC_PORT_DOWN | ofproto_v1_3.OFPPC_NO_FWD |
                ofproto_v1_3.OFPPC_NO_RECV | ofproto_v1_3.OFPPC_NO_PACKET_IN)
    return not (port.state & ofproto_v1_3.OFPPS_LINK_DOWN or port.config & unusable)


def _queue(datapath: Any, message: Any) -> bool:
    """A queue acknowledgement proves local enqueue only."""
    try:
        return datapath.send_msg(message) is True
    except OSError as exc:
        LOG.warning("queue failure: dpid=%016x message=%s error=%s",
                    datapath.id, type(message).__name__, type(exc).__name__)
        return False


@dataclass
class _Connection:
    """A port snapshot belongs to exactly one OpenFlow connection and request."""

    datapath: Any
    xid: int | None = None
    ready: bool = False
    ports: dict[int, bool] = field(default_factory=dict)
    # Async status wins over an older snapshot, even for a deleted port.
    changed: set[int] = field(default_factory=set)

    def update(self, number: int, up: bool | None, *, asynchronous: bool) -> None:
        if not asynchronous and number in self.changed:
            return
        if asynchronous and not self.ready:
            self.changed.add(number)
        if up is None:
            self.ports.pop(number, None)
        else:
            self.ports[number] = up


def build_probe_frame(probe: ProbeRequest, source_mac: bytes) -> bytes:
    """Build the wire frame for a liveness probe.

    An ARP request is used rather than ICMP (ADR-006): it is link-local, needs
    no routable controller address, and cannot be answered from off-segment.
    The probe's correlation id is *not* carried in the frame -- ARP has nowhere
    safe to put it -- so correlation is by (nonce known to us, probed port,
    probed MAC), which the probe manager enforces.
    """
    target_mac = probe.identity.mac.to_bytes()
    sender_ip = PROBE_SOURCE_IP.packed
    target_ip = probe.identity.ip.packed if probe.identity.ip else b"\x00\x00\x00\x00"

    # Unicast to the host we are probing, so only that host may answer.
    ethernet_header = target_mac + source_mac + b"\x08\x06"
    arp_body = (
        b"\x00\x01"          # hardware type: ethernet
        b"\x08\x00"          # protocol type: ipv4
        b"\x06\x04"          # hlen, plen
        b"\x00\x01"          # opcode: request
        + source_mac + sender_ip
        + target_mac + target_ip
    )
    frame = ethernet_header + arp_body
    return frame.ljust(60, b"\x00")     # pad to the minimum ethernet frame


class _ProbeTick(EventBase):
    """Keep expiry on the same OS-Ken queue as Packet-In and disconnect."""


class OsKenAdapter(app_manager.OSKenApp):
    """Framework side of the adapter contract."""

    OFP_VERSIONS: ClassVar[list[int]] = [ofproto_v1_3.OFP_VERSION]

    #: Set by the launcher before the app starts; see ``run_controller.py``.
    security_core: SecurityCore | None = None
    probe_source_mac: bytes = b"\x02\xff\xff\xff\xff\xfe"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._connections: dict[int, _Connection] = {}
        self._generations: dict[int, int] = {}
        self.events_seen = 0
        self.probe_replies_rejected = 0
        self.stale_events = 0
        self.inventory_errors = 0
        self.unavailable_ingress = 0
        self.timer_ticks = 0

    # -- attachment ------------------------------------------------------

    def attach(self, core: SecurityCore) -> None:
        self.security_core = core

    def commands(self) -> OsKenAdapter:
        return self

    def request_tick(self) -> None:
        self.send_event(self.name, _ProbeTick())

    @set_ev_handler(_ProbeTick)
    def _on_probe_tick(self, ev: _ProbeTick) -> None:
        core = self.security_core
        if core is None:
            LOG.warning("timer dropped: no security core attached")
            return
        core.tick()
        self.timer_ticks += 1

    def health(self) -> dict[str, int]:
        return {
            "timer_ticks": self.timer_ticks,
            "events_seen": self.events_seen,
            "probe_replies_rejected": self.probe_replies_rejected,
            "stale_events": self.stale_events,
            "unavailable_ingress": self.unavailable_ingress,
            "inventory_errors": self.inventory_errors,
        }

    def _emit(self, method: str, *args: Any) -> bool:
        core = self.security_core
        if core is None:
            LOG.warning("event %s dropped: no security core attached", method)
            return False
        self.events_seen += 1
        try:
            getattr(core, method)(*args)
            return True
        except Exception:
            # A defect in the core must not kill the OpenFlow connection: a
            # controller that disconnects on an unexpected event turns a bug
            # into a network outage. Log loudly and keep the channel alive.
            LOG.exception("security core raised handling %s", method)
            return False

    # -- lifecycle -------------------------------------------------------

    def _current(self, datapath: Any) -> _Connection | None:
        connection = self._connections.get(datapath.id)
        if connection is None or connection.datapath is not datapath:
            self.stale_events += 1
            return None
        return connection

    def _disconnect(self, dpid: int) -> None:
        connection = self._connections.pop(dpid)
        if connection.ready:
            self._emit("on_switch_disconnected",
                       SwitchDisconnected(DatapathId(dpid), _now(), self._generations[dpid]))
        LOG.info("switch disconnected: dpid=%016x", dpid)

    def _inventory_failed(self, dpid: int, reason: str) -> None:
        self.inventory_errors += 1
        LOG.warning("inventory rejected: dpid=%016x reason=%s", dpid, reason)
        self._disconnect(dpid)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _on_features(self, ev: Any) -> None:
        datapath = ev.msg.datapath
        dpid = ev.msg.datapath_id
        previous = self._connections.get(dpid)
        if previous is not None:
            if previous.datapath is datapath:
                return
            # The new handshake can precede DEAD on the previous connection.
            self._disconnect(dpid)
        elif (dpid not in self._generations and
              len(self._connections.keys() | self._generations.keys()) >= DEFAULT_MAX_SWITCHES):
            # Reserve space for handshakes too. Keep prior generations so
            # that reconnecting never recycles an already issued number.
            self.inventory_errors += 1
            LOG.warning("switch capacity reached: dpid=%016x", dpid)
            return
        self._connections[dpid] = _Connection(datapath)

        # Send every unmatched packet to the controller. Without this the
        # switch drops them in secure mode and no PacketIn ever arrives.
        parser, ofproto = datapath.ofproto_parser, datapath.ofproto
        flow = parser.OFPFlowMod(
            datapath=datapath, priority=0,
            match=parser.OFPMatch(),
            instructions=[parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                        ofproto.OFPCML_NO_BUFFER)])])
        if not _queue(datapath, flow):
            self._inventory_failed(dpid, "table-miss request not queued")

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _on_state_change(self, ev: Any) -> None:
        datapath = ev.datapath
        connection = self._current(datapath)
        if connection is None:
            return
        if ev.state == DEAD_DISPATCHER:
            self._disconnect(datapath.id)
        elif ev.state == MAIN_DISPATCHER and connection.xid is None:
            # OS-Ken performs its own multipart exchange in CONFIG. Wait for
            # MAIN so no part of our exchange is consumed by the handshake.
            request = datapath.ofproto_parser.OFPPortDescStatsRequest(datapath, 0)
            if not _queue(datapath, request):
                self._inventory_failed(datapath.id, "port request not queued")
                return
            connection.xid = request.xid

    def _update(self, connection: _Connection, number: int, up: bool | None,
                *, asynchronous: bool) -> bool:
        connection.update(number, up, asynchronous=asynchronous)
        if max(len(connection.ports), len(connection.changed)) > DEFAULT_MAX_PORTS:
            self._inventory_failed(connection.datapath.id, "port capacity exceeded")
            return False
        return True

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def _on_port_desc(self, ev: Any) -> None:
        msg = ev.msg
        connection = self._current(msg.datapath)
        if connection is None:
            return
        if connection.ready or connection.xid is None or msg.xid != connection.xid:
            self.stale_events += 1
            return
        for port in msg.body:
            if (1 <= port.port_no <= OFPP_MAX and
                    not self._update(connection, port.port_no, _port_up(port), asynchronous=False)):
                return
        if msg.flags & ofproto_v1_3.OFPMPF_REPLY_MORE:
            return
        connection.changed.clear()
        connection.ready = True
        dpid = msg.datapath.id
        generation = self._generations.get(dpid, 0) + 1
        self._generations[dpid] = generation
        identity = DatapathId(dpid)
        ports = self.ports_of(identity)
        if not self._emit("on_switch_connected",
                          SwitchConnected(identity, ports, _now(), generation)):
            self._inventory_failed(dpid, "core rejected inventory")
            return
        for port_id in ports:
            if not connection.ports[port_id.port.value]:
                self._emit("on_port_changed",
                           PortChanged(port_id, PortStatus.DOWN, _now(), generation))
        LOG.info("switch ready: dpid=%016x generation=%d ports=%d", dpid, generation, len(ports))

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _on_port_status(self, ev: Any) -> None:
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        port = msg.desc
        connection = self._current(datapath)
        if connection is None or not 1 <= port.port_no <= OFPP_MAX:
            return
        if msg.reason == ofproto.OFPPR_DELETE:
            status = PortStatus.REMOVED
            up = None
        elif msg.reason in (ofproto.OFPPR_ADD, ofproto.OFPPR_MODIFY):
            up = _port_up(port)
            status = PortStatus.UP if up else PortStatus.DOWN
            if msg.reason == ofproto.OFPPR_ADD and up:
                status = PortStatus.ADDED
        else:
            self._inventory_failed(datapath.id, "unknown port change")
            return
        if not self._update(connection, port.port_no, up, asynchronous=True) or not connection.ready:
            return

        identity = PortIdentity(DatapathId(datapath.id), PortNumber(port.port_no))
        self._emit("on_port_changed",
                   PortChanged(identity, status, _now(),
                               self._generations[datapath.id]))
        LOG.info("port status: %s %s (reason=%d state=0x%x)",
                 identity, status.value, msg.reason, port.state)

    # -- packet in -------------------------------------------------------

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _on_packet_in(self, ev: Any) -> None:
        msg = ev.msg
        datapath = msg.datapath
        connection = self._current(datapath)
        if connection is None:
            return
        in_port = msg.match.get("in_port")
        if not connection.ready or not connection.ports.get(in_port):
            self.unavailable_ingress += 1
            return

        frame = parse_ethernet(bytes(msg.data))
        if frame is None:
            return

        port = PortIdentity(DatapathId(datapath.id), PortNumber(in_port))
        generation = self._generations[datapath.id]
        moment = _now()

        if frame.is_lldp:
            self._emit("on_link_observed",
                       LinkObserved(port, None, moment, generation))
            return

        probe_mac = MacAddress.from_bytes(self.probe_source_mac)
        if frame.is_arp and frame.destination_mac == probe_mac:
            # The dedicated probe address never learns hosts. An invalid
            # response must not fall through as a new movement observation.
            if not is_probe_reply(frame, probe_mac):
                self.probe_replies_rejected += 1
                return
            # An answer to one of our probes. Delivered as a probe reply
            # and *not* as a host sighting: it is traffic the controller
            # solicited, and reading it as the host appearing would feed
            # the movement machine an event the host did not choose to
            # send (KF-137). Before this, nothing reached the core's
            # reply path at all.
            self._emit("on_probe_reply",
                       ProbeReplyObserved(port, frame.source_mac, moment,
                                           generation, frame.source_ip))
            return

        observation = to_observation(frame, port, moment)
        if observation is None:
            return
        self._emit("on_host_observation", observation, generation)

    # -- SwitchCommands --------------------------------------------------

    def send_probe(self, probe: ProbeRequest, *, generation: int) -> SendResult:
        dpid = probe.target_port.datapath_id.value
        connection = self._connections.get(dpid)
        if connection is None or not connection.ready:
            return SendResult.failed(SendOutcome.NO_SUCH_SWITCH,
                                     f"{probe.target_port.datapath_id}")
        datapath = connection.datapath
        if self._generations.get(dpid) != generation:
            return SendResult.failed(
                SendOutcome.STALE_GENERATION,
                f"probe issued under generation {generation}, switch is at "
                f"{self._generations.get(dpid)}")
        port_no = probe.target_port.port.value
        if port_no not in connection.ports:
            return SendResult.failed(SendOutcome.NO_SUCH_PORT, str(probe.target_port))
        if not connection.ports[port_no]:
            return SendResult.failed(SendOutcome.PORT_DOWN, str(probe.target_port))

        parser, ofproto = datapath.ofproto_parser, datapath.ofproto
        data = build_probe_frame(probe, self.probe_source_mac)
        packet = parser.OFPPacketOut(
            datapath=datapath, buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=[parser.OFPActionOutput(port_no)], data=data)
        if not _queue(datapath, packet):
            return SendResult.failed(SendOutcome.TRANSPORT_ERROR, "PacketOut not queued")
        LOG.info("probe %s queued for %s", probe.correlation_id[:8], probe.target_port)
        return SendResult.ok(f"probe {probe.correlation_id[:8]} out {probe.target_port}")

    def ports_of(self, dpid: DatapathId) -> tuple[PortIdentity, ...]:
        connection = self._connections.get(dpid.value)
        if connection is None or not connection.ready:
            return ()
        return tuple(PortIdentity(dpid, PortNumber(n))
                     for n in sorted(connection.ports))

    def is_connected(self, dpid: DatapathId) -> bool:
        connection = self._connections.get(dpid.value)
        return connection is not None and connection.ready

    def generation_of(self, dpid: DatapathId) -> int:
        return self._generations.get(dpid.value, 0)
