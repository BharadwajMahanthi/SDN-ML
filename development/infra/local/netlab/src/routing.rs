//! Connected and static IPv4 routes on SVIs and independent router interfaces.
//! ARP runs on the same virtual links as traffic. No OS routes or neighbors.
use crate::{
    host::{Host, validated_cidr},
    topology::{Bindings, Node, Topology},
    traffic::Probe,
    vlan::{Vid, vlan},
};
use anyhow::{Context, Result, ensure};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress as Mac, EthernetFrame, EthernetProtocol,
    Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpProtocol, Ipv4Address as Ip, Ipv4Cidr,
    Ipv4Packet, Ipv4Repr,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

#[derive(Clone, Copy)]
struct Interface {
    cidr: IpCidr,
    mac: Mac,
}
impl Interface {
    fn ip(self) -> Ip {
        let IpAddress::Ipv4(ip) = self.cidr.address();
        ip
    }
    fn arp(self, target: Ip, dest: Option<Mac>) -> Rc<[u8]> {
        let repr = ArpRepr::EthernetIpv4 {
            operation: if dest.is_some() {
                ArpOperation::Reply
            } else {
                ArpOperation::Request
            },
            source_hardware_addr: self.mac,
            source_protocol_addr: self.ip(),
            target_hardware_addr: dest.unwrap_or(Mac([0; 6])),
            target_protocol_addr: target,
        };
        let mut buf = vec![0; 14 + repr.buffer_len()];
        let mut packet = EthernetFrame::new_unchecked(&mut buf[..]);
        packet.set_dst_addr(dest.unwrap_or(Mac::BROADCAST));
        packet.set_src_addr(self.mac);
        packet.set_ethertype(EthernetProtocol::Arp);
        repr.emit(&mut ArpPacket::new_unchecked(packet.payload_mut()));
        buf.into()
    }
}

pub struct Output {
    pub domain: Vid,
    pub reason: &'static str,
    pub frame: Option<Rc<[u8]>>,
}
impl Output {
    fn new(vlan: Vid, reason: &'static str, frame: Option<Rc<[u8]>>) -> Self {
        Self {
            domain: vlan,
            reason,
            frame,
        }
    }
}
struct Route {
    network: Ipv4Cidr,
    port: u16,
    next_hop: Ip,
}

type Neighbor = (Node, Vid, Ip);
struct QueuedFrame {
    data: Vec<u8>,
    reason: &'static str,
}

// Only one command runs at a time. An unrelated echo cannot finish a probe.
struct RouterPing {
    node: Node,
    local: Ip,
    probe: Probe,
    received: bool,
}
// The router must re-resolve idle neighbors. Otherwise it can keep sending to
// a host after the host has forgotten the gateway, losing the first automatic
// ICMP reply while resolving the return path. Use a 30 s virtual lifetime.
const NEIGHBOR_MS: i64 = 30_000;

#[derive(Default)]
pub struct Routing {
    interfaces: BTreeMap<(Node, Vid), Interface>,
    assigned: BTreeSet<IpAddress>,
    routes: BTreeMap<Node, Vec<Route>>,
    gateways: BTreeMap<Node, Ip>,
    learned: BTreeMap<Neighbor, (Mac, i64)>,
    now: i64,
    // One first packet per unresolved next hop. A new command cannot release an old packet.
    pending: BTreeMap<Neighbor, QueuedFrame>,
    ping: Option<RouterPing>,
}

impl Routing {
    pub fn set_time(&mut self, now: i64) {
        self.now = now;
    }

    pub fn configure(
        &mut self,
        ports: &Topology,
        hosts: &mut BTreeMap<Node, Host>,
        svis: &[String],
        gateways: &[String],
    ) -> Result<()> {
        ensure!(svis.len() <= 64, "too many VLAN interfaces");
        self.assigned = hosts.values().map(|h| h.ip).collect();
        for cfg in svis {
            let (iface, raw) = cfg.split_once('=').context("use s1.10=IPv4/prefix")?;
            let (sw, id) = iface.split_once('.').context("expected switch.vlan")?;
            let node = sw.parse()?;
            let Node::Switch(n) = node else {
                anyhow::bail!("invalid VLAN interface")
            };
            let vid = vlan(id)?;
            let cidr = validated_cidr(raw)?;
            ensure!(
                ports.0.contains_key(&node) && self.assigned.insert(cidr.address()),
                "invalid VLAN interface or duplicate IPv4 address"
            );
            self.add_interface(node, vid, cidr, 1, n)?;
        }
        for cfg in gateways {
            let (name, raw) = cfg.split_once('=').context("use h1=IPv4")?;
            let node = name.parse()?;
            let host = hosts.get_mut(&node).context("invalid gateway host")?;
            let ip: Ip = raw.parse()?;
            let network = host.interface.ip_addrs()[0];
            let target = validated_cidr(&format!("{ip}/{}", network.prefix_len()))?;
            ensure!(
                network.contains_addr(&target.address()) && target.address() != host.ip,
                "gateway must be on the host subnet"
            );
            ensure!(
                self.gateways.insert(node, ip).is_none(),
                "duplicate host gateway"
            );
            host.interface
                .routes_mut()
                .add_default_ipv4_route(ip)
                .map_err(|_| anyhow::anyhow!("gateway table full"))?;
        }
        Ok(())
    }

    fn add_interface(
        &mut self,
        node: Node,
        vid: Vid,
        cidr: IpCidr,
        family: u8,
        n: u8,
    ) -> Result<()> {
        for (&(other, _), old) in &self.interfaces {
            ensure!(
                other != node
                    || (!old.cidr.contains_addr(&cidr.address())
                        && !cidr.contains_addr(&old.cidr.address())),
                "overlapping connected routes"
            );
        }
        let [hi, lo] = vid.to_be_bytes();
        let iface = Interface {
            cidr,
            mac: Mac([2, 0, family, n, hi, lo]),
        };
        ensure!(
            self.interfaces.insert((node, vid), iface).is_none(),
            "duplicate interface"
        );
        Ok(())
    }

    pub fn configure_routers(
        &mut self,
        bindings: &Bindings,
        addresses: &[String],
        routes: &[String],
    ) -> Result<()> {
        ensure!(
            addresses.len() <= 126 && routes.len() <= 128,
            "too many router settings"
        );
        for cfg in addresses {
            let (iface, raw) = cfg.split_once('=').context("use r1.1=IPv4/prefix")?;
            let (owner, num) = iface.split_once('.').context("expected router.port")?;
            let node = owner.parse()?;
            let Node::Router(n) = node else {
                anyhow::bail!("invalid router interface")
            };
            let port = num.parse::<u16>()?;
            ensure!(
                port.to_string() == num && bindings.peer(node, port).is_some(),
                "invalid router interface"
            );
            let cidr = validated_cidr(raw)?;
            ensure!(
                self.assigned.insert(cidr.address()),
                "duplicate IPv4 address"
            );
            self.add_interface(node, port, cidr, 2, n)?;
        }
        for cfg in routes {
            let (owner, raw) = cfg
                .split_once('=')
                .context("expected router=prefix,next-hop")?;
            let node = owner.parse()?;
            ensure!(
                matches!(node, Node::Router(_)),
                "invalid static route owner"
            );
            let (net, via) = raw.split_once(',').context("expected prefix,next-hop")?;
            let network: Ipv4Cidr = net
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid route network"))?;
            ensure!(
                network.network().to_string() == net,
                "invalid route network"
            );
            let next_hop: Ip = via.parse()?;
            let (port, iface) = self
                .connected(node, next_hop)
                .context("next hop must be directly connected")?;
            ensure!(iface.ip() != next_hop, "next hop cannot be a local address");
            validated_cidr(&format!("{next_hop}/{}", iface.cidr.prefix_len()))?;
            let table = self.routes.entry(node).or_default();
            ensure!(
                !table.iter().any(|r| r.network == network),
                "duplicate static route"
            );
            table.push(Route {
                network,
                port,
                next_hop,
            });
        }
        Ok(())
    }

    fn connected(&self, node: Node, ip: Ip) -> Option<(u16, Interface)> {
        self.interfaces
            .iter()
            .find(|((owner, _), v)| *owner == node && v.cidr.contains_addr(&IpAddress::Ipv4(ip)))
            .map(|(&(_, port), &iface)| (port, iface))
    }

    fn lookup(&self, node: Node, dest: Ip) -> Option<(u16, Interface, Ip)> {
        let direct = self.connected(node, dest);
        // Connected wins ties. A static default cannot shadow a local subnet.
        let best = self
            .routes
            .get(&node)
            .into_iter()
            .flatten()
            .filter(|r| {
                r.network.contains_addr(&dest)
                    && direct
                        .is_none_or(|(_, iface)| r.network.prefix_len() > iface.cidr.prefix_len())
            })
            .max_by_key(|r| r.network.prefix_len());
        match best {
            Some(r) => Some((r.port, self.interfaces[&(node, r.port)], r.next_hop)),
            None => direct.map(|(port, iface)| (port, iface, dest)),
        }
    }

    pub fn begin(&mut self) {
        self.pending.clear();
        self.ping = None;
    }

    pub fn router_address(&self, ip: Ip) -> Option<Node> {
        self.interfaces.iter().find_map(|(&(n, _), iface)| {
            (matches!(n, Node::Router(_)) && iface.ip() == ip).then_some(n)
        })
    }

    pub fn port_address(&self, owner: Node, port: Vid) -> Result<Ip> {
        Ok(self
            .interfaces
            .get(&(owner, port))
            .context("WireGuard needs addresses on both connected router ports")?
            .ip())
    }

    pub fn start_echo(&mut self, node: Node, probe: Probe) -> Option<Output> {
        let (port, iface, via) = self.lookup(node, probe.peer)?;
        let local = iface.ip();
        self.ping = Some(RouterPing {
            node,
            local,
            probe,
            received: false,
        });
        let data = echo_frame(local, probe.peer, probe.request());
        Some(self.transmit((node, port, via), data, "echo-request"))
    }

    pub fn echo_received(&self) -> bool {
        self.ping.as_ref().is_some_and(|p| p.received)
    }

    fn local_echo(&mut self, node: Node, ingress: Vid, ip: &Ipv4Packet<&[u8]>) -> Output {
        let drop = |why| Output::new(ingress, why, None);
        if ip.next_header() != IpProtocol::Icmp || ip.more_frags() || ip.frag_offset() != 0 {
            return drop("local-destination");
        }
        let Ok(packet) = Icmpv4Packet::new_checked(ip.payload()) else {
            return drop("invalid-icmp");
        };
        let Ok(echo) = Icmpv4Repr::parse(&packet, &ChecksumCapabilities::default()) else {
            return drop("invalid-icmp");
        };
        let source = ip.src_addr();
        if let Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        } = echo
        {
            // Return from the exact address queried, even if the route back
            // uses another port. Never shortcut the lookup using ingress MACs.
            let Some((port, _, via)) = self.lookup(node, source) else {
                return drop("no-route");
            };
            let reply = Icmpv4Repr::EchoReply {
                ident,
                seq_no,
                data,
            };
            let data = echo_frame(ip.dst_addr(), source, reply);
            return self.transmit((node, port, via), data, "echo-reply");
        }
        if let Some(ping) = &mut self.ping
            && ping.node == node
            && ping.local == ip.dst_addr()
            && ping.probe.matches(source, echo)
        {
            ping.received = true;
            return drop("echo-received");
        }
        drop("local-destination")
    }
    pub fn can_send(&self, n: Node, host: &Host, dest: IpAddress) -> bool {
        host.interface.ip_addrs()[0].contains_addr(&dest) || self.gateways.contains_key(&n)
    }
    pub fn neighbors(&self) -> Vec<serde_json::Value> {
        self.learned
            .iter()
            .filter(|(_, (_, expires))| *expires > self.now)
            .map(|((node, port, ip), (mac, expires))| {
                serde_json::json!({
                    "node": node.to_string(), "port": port, "ip": ip.to_string(),
                    "mac": mac.to_string(), "remaining_ms": expires - self.now
                })
            })
            .collect()
    }

    pub fn show(&self) {
        for ((sw, vid), iface) in &self.interfaces {
            let IpCidr::Ipv4(net) = iface.cidr;
            if matches!(sw, Node::Router(_)) {
                println!("{sw} connected {} Gi0/{vid}", net.network());
            } else {
                println!("{sw} connected {} vlan {vid}", net.network());
            }
        }
        for (node, routes) in &self.routes {
            for route in routes {
                println!(
                    "{node} static {} via {} Gi0/{}",
                    route.network, route.next_hop, route.port
                );
            }
        }
        for (host, gateway) in &self.gateways {
            println!("{host} default via {gateway}");
        }
    }

    // A consumed frame is never also bridged. Broadcast ARP is offered to
    // the SVI and continues through the ordinary VLAN flood path.
    pub fn receive(
        &mut self,
        sw: Node,
        vid: Vid,
        bytes: &[u8],
        port_up: impl Fn(Vid) -> bool,
    ) -> Result<(bool, Option<Output>)> {
        let Some(&local) = self.interfaces.get(&(sw, vid)) else {
            if matches!(sw, Node::Router(_)) {
                return Ok((true, Some(Output::new(vid, "unconfigured-port", None))));
            }
            return Ok((false, None));
        };
        let frame = EthernetFrame::new_checked(bytes)?;
        let mine = frame.dst_addr() == local.mac;
        if frame.ethertype() == EthernetProtocol::Arp && (mine || frame.dst_addr().is_broadcast()) {
            let arp = ArpPacket::new_checked(frame.payload())?;
            let ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr: mac,
                source_protocol_addr: source,
                target_hardware_addr: dst,
                target_protocol_addr: target,
            } = ArpRepr::parse(&arp)?
            else {
                return Ok((mine, None));
            };
            if target != local.ip()
                || mac != frame.src_addr()
                || !mac.is_unicast()
                || !local.cidr.contains_addr(&IpAddress::Ipv4(source))
            {
                return Ok((mine, None));
            }
            let key = (sw, vid, source);
            if operation == ArpOperation::Request {
                self.learned.insert(key, (mac, self.now + NEIGHBOR_MS));
                return Ok((
                    mine,
                    Some(Output::new(
                        vid,
                        "gateway-reply",
                        Some(local.arp(source, Some(mac))),
                    )),
                ));
            }
            if mine
                && dst == local.mac
                && operation == ArpOperation::Reply
                && let Some(QueuedFrame { mut data, reason }) = self.pending.remove(&key)
            {
                self.learned.insert(key, (mac, self.now + NEIGHBOR_MS));
                EthernetFrame::new_unchecked(&mut data[..]).set_dst_addr(mac);
                return Ok((true, Some(Output::new(vid, reason, Some(data.into())))));
            }
            return Ok((mine, None));
        }
        if !mine {
            return Ok((false, None));
        }
        let drop = |why| Ok((true, Some(Output::new(vid, why, None))));
        if frame.ethertype() != EthernetProtocol::Ipv4 {
            return drop("unsupported-protocol");
        }
        let ip = Ipv4Packet::new_checked(frame.payload())?;
        if !ip.verify_checksum() {
            return drop("bad-checksum");
        }
        let dest = ip.dst_addr();
        if let Some((port, iface)) = self.connected(sw, dest)
            && iface.ip() == dest
        {
            if !matches!(sw, Node::Router(_)) {
                return drop("local-destination");
            }
            if !port_up(port) {
                return Ok((true, Some(Output::new(port, "link-down", None))));
            }
            return Ok((true, Some(self.local_echo(sw, vid, &ip))));
        }
        if ip.hop_limit() <= 1 {
            return drop("ttl-expired");
        }
        let Some((out, _, next_hop)) = self.lookup(sw, dest) else {
            return drop(if matches!(sw, Node::Router(_)) {
                "no-route"
            } else {
                "no-connected-route"
            });
        };
        if out == vid && !matches!(sw, Node::Router(_)) {
            return drop("local-destination");
        }
        let mut data = bytes.to_vec();
        let mut ethernet = EthernetFrame::new_unchecked(&mut data[..]);
        let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        packet.set_hop_limit(ip.hop_limit() - 1);
        packet.fill_checksum();
        Ok((
            true,
            Some(self.transmit((sw, out, next_hop), data, "routed")),
        ))
    }

    fn transmit(&mut self, key: Neighbor, mut data: Vec<u8>, reason: &'static str) -> Output {
        let (node, out, next_hop) = key;
        let iface = self.interfaces[&(node, out)];
        let mut ethernet = EthernetFrame::new_unchecked(&mut data[..]);
        ethernet.set_src_addr(iface.mac);
        if let Some(&(mac, expires)) = self.learned.get(&key)
            && self.now < expires
        {
            ethernet.set_dst_addr(mac);
            Output::new(out, reason, Some(data.into()))
        } else {
            self.pending
                .entry(key)
                .or_insert(QueuedFrame { data, reason });
            Output::new(out, "resolve-next-hop", Some(iface.arp(next_hop, None)))
        }
    }
}

fn echo_frame(src_addr: Ip, dst_addr: Ip, echo: Icmpv4Repr<'_>) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let header = Ipv4Repr {
        src_addr,
        dst_addr,
        next_header: IpProtocol::Icmp,
        payload_len: echo.buffer_len(),
        hop_limit: 64, // same initial TTL as lab hosts
    };
    let mut data =
        vec![0; EthernetFrame::<&[u8]>::buffer_len(header.buffer_len() + header.payload_len)];
    let mut frame = EthernetFrame::new_unchecked(&mut data[..]);
    frame.set_ethertype(EthernetProtocol::Ipv4);
    let mut ip = Ipv4Packet::new_unchecked(frame.payload_mut());
    header.emit(&mut ip, &checksums);
    echo.emit(
        &mut Icmpv4Packet::new_unchecked(ip.payload_mut()),
        &checksums,
    );
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_intact_matching_reply_completes_the_current_router_ping() {
        let mut routing = Routing::default();
        let node = Node::Router(1);
        let local = Ip::new(10, 0, 12, 1);
        let peer = Ip::new(10, 0, 12, 2);
        routing
            .add_interface(node, 7, validated_cidr("10.0.12.1/30").unwrap(), 2, 1)
            .unwrap();
        let probe = Probe::new(peer, 10);
        let Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        } = probe.request()
        else {
            unreachable!()
        };
        let reply = Icmpv4Repr::EchoReply {
            ident,
            seq_no,
            data,
        };
        let frame = echo_frame(peer, local, reply);
        let offer = |routing: &mut Routing, bytes: &[u8]| {
            let ethernet = EthernetFrame::new_checked(bytes).unwrap();
            let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
            routing.local_echo(node, 7, &ip).reason
        };
        routing.start_echo(node, probe).unwrap();
        let mut damaged = frame.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(offer(&mut routing, &damaged), "invalid-icmp");
        let other = Ip::new(10, 0, 1, 1);
        for mismatch in [
            echo_frame(other, local, reply),
            echo_frame(peer, other, reply),
            echo_frame(
                peer,
                local,
                Icmpv4Repr::EchoReply {
                    ident: ident + 1,
                    seq_no,
                    data,
                },
            ),
            echo_frame(
                peer,
                local,
                Icmpv4Repr::EchoReply {
                    ident,
                    seq_no: seq_no + 1,
                    data,
                },
            ),
            echo_frame(
                peer,
                local,
                Icmpv4Repr::EchoReply {
                    ident,
                    seq_no,
                    data: b"other",
                },
            ),
        ] {
            assert_eq!(offer(&mut routing, &mismatch), "local-destination");
            assert!(!routing.echo_received());
        }
        assert_eq!(offer(&mut routing, &frame), "echo-received");
        assert!(routing.echo_received());
        routing.begin();
        assert_eq!(offer(&mut routing, &frame), "local-destination");
        assert!(!routing.echo_received());
    }
}
