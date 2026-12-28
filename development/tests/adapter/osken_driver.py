"""Drive the installed adapter with OS-Ken 1.3 events. Only transport is mocked."""

from unittest.mock import Mock

# Import the adapter first. OS-Ken 5 needs app_manager loaded before the
# controller modules to initialise its circular dependency.
from sdnguard.adapter.osken import OsKenAdapter
from sdnguard.clock import ManualClock
from sdnguard.controller.app import SecurityController

# isort: split
from os_ken.controller import controller, ofp_event
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER
from os_ken.ofproto import ofproto_protocol
from os_ken.ofproto import ofproto_v1_3 as ofp
from os_ken.ofproto import ofproto_v1_3_parser as parser


class OpenFlowDriver:
    def __init__(self):
        self.adapter = OsKenAdapter()
        clock = ManualClock()
        self.now = clock.now()
        self.controller = SecurityController(commands=self.adapter, clock=clock)
        self.adapter.attach(self.controller)
        self.connections = {}

    def commands(self):
        return self.adapter.commands()

    def features(self, dpid, *, queue_results=None):
        dp = ofproto_protocol.ProtocolDesc(ofp.OFP_VERSION)
        dp.id = dpid.value
        dp.xid = 0
        dp.set_xid = controller.Datapath.set_xid.__get__(dp)
        dp.send = Mock(return_value=True, side_effect=queue_results)
        dp.send_msg = Mock(wraps=controller.Datapath.send_msg.__get__(dp))
        self.connections[dpid] = dp
        self.handshake(dp)
        # A rejected connection has no request. Its replies must be ignored.
        dp.inventory_xid = dp.xid
        return dp

    def handshake(self, dp):
        msg = parser.OFPSwitchFeatures(dp, datapath_id=dp.id)
        self.adapter._on_features(ofp_event.EventOFPSwitchFeatures(msg))
        self.state_change(dp, MAIN_DISPATCHER)

    @staticmethod
    def port(number, *, state=0, config=0):
        return parser.OFPPort(number, "02:00:00:00:00:01", b"port", config, state,
                              0, 0, 0, 0, 0, 0)

    def describe(self, dp, ports, *, more=False, xid=None):
        msg = parser.OFPPortDescStatsReply(dp, body=ports, flags=ofp.OFPMPF_REPLY_MORE if more else 0)
        msg.set_xid(dp.inventory_xid if xid is None else xid)
        self.adapter._on_port_desc(ofp_event.EventOFPPortDescStatsReply(msg))

    def connect_switch(self, dpid, numbers):
        dp = self.features(dpid)
        self.describe(dp, [self.port(n) for n in numbers])
        return dp

    def change(self, dp, reason, port):
        msg = parser.OFPPortStatus(dp, reason=reason, desc=port)
        self.adapter._on_port_status(ofp_event.EventOFPPortStatus(msg))

    def set_port(self, port, up):
        desc = self.port(port.port.value, state=0 if up else ofp.OFPPS_LINK_DOWN)
        self.change(self.connections[port.datapath_id], ofp.OFPPR_MODIFY, desc)

    def state_change(self, dp, state):
        event = ofp_event.EventOFPStateChange(dp)
        event.state = state
        self.adapter._on_state_change(event)

    def close(self, dp):
        self.state_change(dp, DEAD_DISPATCHER)

    def disconnect_switch(self, dpid):
        self.close(self.connections[dpid])

    def receive(self, dp, data, number=1):
        match = parser.OFPMatch() if number is None else parser.OFPMatch(in_port=number)
        msg = parser.OFPPacketIn(dp, match=match, data=data)
        self.adapter._on_packet_in(ofp_event.EventOFPPacketIn(msg))
