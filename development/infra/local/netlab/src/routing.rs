//! Connected and static IPv4 routes on SVIs and independent router interfaces.
//! ARP runs on the same virtual links as traffic. No OS routes or neighbors.
use crate::{
    host::{Host, validated_cidr},
    topology::{Bindings, Node, Topology},
    vlan::{Vid, vlan},
};
use anyhow::{Context, Result, ensure};
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress as Mac, EthernetFrame, EthernetProtocol,
    IpAddress, IpCidr, Ipv4Address as Ip, Ipv4Cidr, Ipv4Packet,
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
#[derive(Default)]
pub struct Routing {
    interfaces: BTreeMap<(Node, Vid), Interface>,
    assigned: BTreeSet<IpAddress>,
    routes: BTreeMap<Node, Vec<Route>>,
    gateways: BTreeMap<Node, Ip>,
    learned: BTreeMap<Neighbor, Mac>,
    // One first packet per unresolved next hop. A new command cannot release an old packet.
    pending: BTreeMap<Neighbor, Vec<u8>>,
}

impl Routing {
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
    }
    pub fn can_send(&self, n: Node, host: &Host, dest: IpAddress) -> bool {
        host.interface.ip_addrs()[0].contains_addr(&dest) || self.gateways.contains_key(&n)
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
    pub fn receive(&mut self, sw: Node, vid: Vid, bytes: &[u8]) -> Result<(bool, Option<Output>)> {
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
                self.learned.insert(key, mac);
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
                && let Some(mut data) = self.pending.remove(&key)
            {
                self.learned.insert(key, mac);
                EthernetFrame::new_unchecked(&mut data[..]).set_dst_addr(mac);
                return Ok((true, Some(Output::new(vid, "routed", Some(data.into())))));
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
        if ip.hop_limit() <= 1 {
            return drop("ttl-expired");
        }
        let dest = ip.dst_addr();
        if self
            .connected(sw, dest)
            .is_some_and(|(_, iface)| iface.ip() == dest)
        {
            return drop("local-destination");
        }
        let Some((out, iface, next_hop)) = self.lookup(sw, dest) else {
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
        ethernet.set_src_addr(iface.mac);
        let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        packet.set_hop_limit(ip.hop_limit() - 1);
        packet.fill_checksum();
        let key = (sw, out, next_hop);
        let output = if let Some(&mac) = self.learned.get(&key) {
            ethernet.set_dst_addr(mac);
            Output::new(out, "routed", Some(data.into()))
        } else {
            self.pending.entry(key).or_insert(data);
            Output::new(out, "resolve-next-hop", Some(iface.arp(next_hop, None)))
        };
        Ok((true, Some(output)))
    }
}
