//! Deterministic Ethernet forwarding. Clock units are virtual milliseconds.
use std::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
};

use anyhow::{Context, Result, ensure};
use smoltcp::wire::{EthernetAddress, EthernetFrame};

use crate::{
    capture::Capture,
    host::Host,
    routing::{Output, Routing},
    topology::{Bindings, Edge, Node, Topology, edge},
    tunnel::Peer,
    vlan::{Switching, Vid},
};

pub struct Link {
    pub up: bool,
    pub delay: i64,
    pub sent: u64,
    pub dropped: u64,
    pub mbps: Option<u16>,
    // Each direction serializes independently, at one bit per microsecond per Mbps.
    busy_until_us: [i64; 2],
}

impl Link {
    fn arrival(&mut self, now: i64, reverse: bool, size: usize) -> i64 {
        let Some(rate) = self.mbps else {
            return now + self.delay;
        };
        let free = &mut self.busy_until_us[usize::from(reverse)];
        let duration = (size as u64 * 8).div_ceil(u64::from(rate));
        *free = (*free).max(now * 1000) + duration as i64;
        (*free + 999) / 1000 + self.delay
    }
}

struct Transit {
    from: Node,
    to: Node,
    data: Rc<[u8]>,
}

pub struct Lab {
    pub hosts: BTreeMap<Node, Host>,
    pub links: BTreeMap<Edge, Link>,
    pub now: i64,
    pub emitted: u64,
    pub service_port: u16,
    pub ports: Topology,
    pub bindings: Bindings,
    pub switching: Switching,
    pub routing: Routing,
    tunnels: BTreeMap<(Node, Node), Peer>,
    pub trace: bool,
    pub stepping: bool,
    events: usize,
    learned: BTreeMap<(Node, Vid, EthernetAddress), Node>,
    pending: BTreeMap<i64, VecDeque<Transit>>,
    pub capture: Option<Capture>,
}

impl Lab {
    pub fn new(ports: Topology, delay: i64) -> Self {
        let mut hosts = BTreeMap::new();
        let mut links = BTreeMap::new();
        for (&node, neighbours) in &ports.0 {
            if let Node::Host(id) = node {
                hosts.insert(node, Host::new(id));
            }
            for &other in neighbours.range(node..) {
                links.insert(
                    (node, other),
                    Link {
                        up: true,
                        delay,
                        sent: 0,
                        dropped: 0,
                        mbps: None,
                        busy_until_us: [0; 2],
                    },
                );
            }
        }
        Self {
            hosts,
            links,
            now: 0,
            emitted: 0,
            service_port: crate::traffic::DEFAULT_SERVICE_PORT,
            ports,
            bindings: Bindings::default(),
            switching: Switching::default(),
            routing: Routing::default(),
            tunnels: BTreeMap::new(),
            trace: false,
            stepping: false,
            events: 0,
            learned: BTreeMap::new(),
            pending: BTreeMap::new(),
            capture: None,
        }
    }

    pub fn host(&mut self, n: Node) -> Result<&mut Host> {
        self.hosts
            .get_mut(&n)
            .with_context(|| format!("unknown host {n}"))
    }

    pub fn link(&mut self, pair: Edge) -> Result<&mut Link> {
        self.links.get_mut(&pair).context("unknown link")
    }

    pub fn enable_tunnel(&mut self, (a, b): Edge) -> Result<()> {
        ensure!(
            matches!((a, b), (Node::Router(_), Node::Router(_)))
                && self.links.contains_key(&(a, b))
                && !self.tunnels.contains_key(&(a, b)),
            "WireGuard requires a distinct direct router link"
        );
        let local = self.routing.port_address(a, self.bindings.number(a, b))?;
        let remote = self.routing.port_address(b, self.bindings.number(b, a))?;
        let (left, right) = Peer::pair(local, remote);
        self.tunnels.insert((a, b), left);
        self.tunnels.insert((b, a), right);
        Ok(())
    }

    pub fn set_up(&mut self, pair: Edge, up: bool) -> Result<()> {
        self.link(pair)?.up = up;
        if !up {
            // Discard queued datagrams as well as in-flight Ethernet frames.
            if self.tunnels.remove(&pair).is_some() {
                self.tunnels.remove(&(pair.1, pair.0));
                self.enable_tunnel(pair)?;
            }
            // Only entries learned on the unplugged ports are invalid.
            self.learned
                .retain(|&(switch, _, _), peer| edge(switch, *peer) != pair);
            // A down/up cycle must never resurrect frames still on this link.
            let link = self.links.get_mut(&pair).unwrap();
            link.busy_until_us = [0; 2];
            for frames in self.pending.values_mut() {
                frames.retain(|f| {
                    let drop = edge(f.from, f.to) == pair;
                    if drop {
                        link.dropped += 1;
                    }
                    !drop
                });
            }
        }
        Ok(())
    }

    pub fn attachment(&self, host: Node) -> Edge {
        edge(host, *self.ports.0[&host].first().unwrap())
    }

    pub fn pending_count(&self) -> usize {
        self.pending.values().map(VecDeque::len).sum()
    }

    pub fn event(
        &mut self,
        node: Node,
        peer: Node,
        vid: Vid,
        why: &str,
        data: Option<&[u8]>,
    ) -> Result<()> {
        if self.stepping {
            crate::session::pause(self, node, peer, vid, why, data)?;
        }
        // Keep trace output within the console's 128 KiB response budget.
        const MAX_EVENTS: usize = 384;
        if !self.trace || self.events > MAX_EVENTS {
            return Ok(());
        }
        if self.events == MAX_EVENTS {
            println!("trace truncated");
        } else {
            println!("event {} {node} {peer} {vid} {why}", self.now);
        }
        self.events += 1;
        Ok(())
    }

    fn send(&mut self, from: Node, to: Node, data: Rc<[u8]>) -> Result<()> {
        let pair = edge(from, to);
        let link = self.links.get_mut(&pair).unwrap();
        let origin = matches!(from, Node::Host(_));
        if origin {
            self.emitted += 1;
            if let Some(capture) = &mut self.capture
                && capture.tap.is_none()
            {
                capture.record(self.now, &data)?;
            }
        }
        if !link.up {
            link.dropped += 1;
            self.event(from, to, 0, "link-down", Some(&data))?;
            return Ok(());
        }
        if let Some(capture) = &mut self.capture
            && capture.tap == Some(pair)
        {
            capture.record(self.now, &data)?;
        }
        link.sent += 1;
        let arrival = link.arrival(self.now, from > to, data.len());
        self.pending
            .entry(arrival)
            .or_default()
            .push_back(Transit { from, to, data });
        Ok(())
    }

    pub fn send_router(&mut self, router: Node, out: Output) -> Result<()> {
        let peer = self
            .bindings
            .peer(router, out.domain)
            .context("unbound router interface")?;
        self.event(router, peer, 0, out.reason, out.frame.as_deref())?;
        if let Some(frame) = out.frame {
            if self.links[&edge(router, peer)].up
                && let Some(tunnel) = self.tunnels.get_mut(&(router, peer))
                && let Some(outer) = tunnel.encapsulate(&frame)?
            {
                self.event(router, peer, 0, "wireguard-send", Some(&outer))?;
                return self.send(router, peer, outer);
            }
            self.send(router, peer, frame)?;
        }
        Ok(())
    }

    fn deliver(&mut self, transit: Transit) -> Result<()> {
        let Transit { from, to, mut data } = transit;
        if let Some(host) = self.hosts.get_mut(&to) {
            host.port.incoming.push_back(data.to_vec());
            self.event(to, from, self.switching.access(to), "received", Some(&data))?;
            return Ok(());
        }

        if matches!(to, Node::Router(_)) {
            if let Some(tunnel) = self.tunnels.get_mut(&(to, from)) {
                let received = tunnel.receive(data)?;
                for reply in received.outbound {
                    self.event(to, from, 0, "wireguard-send", Some(&reply))?;
                    self.send(to, from, reply)?;
                }
                let Some(frame) = received.inner else {
                    return Ok(());
                };
                if received.authenticated {
                    self.event(to, from, 0, "wireguard-received", Some(&frame))?;
                }
                data = frame;
            }
            // A routed port is a separate Ethernet segment. Never learn or flood across it.
            let port = self.bindings.number(to, from);
            self.event(to, from, 0, "ingress", Some(&data))?;
            let (_, output) = self.routing.receive(to, port, &data, |p| {
                self.bindings
                    .peer(to, p)
                    .is_some_and(|peer| self.links[&edge(to, peer)].up)
            })?;
            if let Some(out) = output {
                self.send_router(to, out)?;
            }
            return Ok(());
        }
        let Some((vid, data)) = self.switching.ingress(to, from, data.clone()) else {
            self.link(edge(to, from))?.dropped += 1;
            self.event(
                to,
                from,
                crate::vlan::tag(&data).map_or(0, |t| t.vlan_id.value()),
                "ingress-denied",
                Some(&data),
            )?;
            return Ok(());
        };
        let header = EthernetFrame::new_checked(&data[..]).context("invalid lab frame")?;
        ensure!(header.src_addr().is_unicast(), "invalid Ethernet source");
        self.learned.insert((to, vid, header.src_addr()), from);
        self.event(to, from, vid, "ingress", Some(&data))?;
        let (consumed, output) = self.routing.receive(to, vid, &data, |_| true)?;
        if let Some(out) = output {
            self.event(to, from, out.domain, out.reason, out.frame.as_deref())?;
            if let Some(frame) = out.frame {
                self.bridge(to, None, out.domain, frame)?;
            }
        }
        if !consumed {
            self.bridge(to, Some(from), vid, data)?;
        }
        Ok(())
    }
    fn bridge(&mut self, sw: Node, source: Option<Node>, vid: Vid, data: Rc<[u8]>) -> Result<()> {
        let mac = EthernetFrame::new_checked(&data[..])?.dst_addr();
        let learned = self.learned.get(&(sw, vid, mac)).copied();
        for next in self.ports.0[&sw].clone() {
            if Some(next) == source || learned.is_some_and(|port| port != next) {
                continue;
            }
            if let Some(frame) = self.switching.egress(sw, next, vid, &data) {
                self.event(
                    sw,
                    next,
                    vid,
                    if learned.is_some() {
                        "forward"
                    } else {
                        "flood"
                    },
                    Some(&frame),
                )?;
                self.send(sw, next, frame)?;
            } else {
                self.event(sw, next, vid, "vlan-excluded", Some(&data))?;
            }
        }
        Ok(())
    }
    pub fn forwarding_table(&self) {
        for ((switch, vid, mac), peer) in &self.learned {
            if *vid == 1 {
                println!("learned {switch} {mac} {peer}");
            } else {
                println!("learned {switch} {mac} {peer} vlan {vid}");
            }
        }
    }

    pub fn step(&mut self) -> Result<()> {
        // A paused operator may cut another link at this same timestamp.
        // Keep all remaining arrivals visible to set_up until consumed.
        while let Some(frame) = self
            .pending
            .get_mut(&self.now)
            .and_then(VecDeque::pop_front)
        {
            self.deliver(frame)?;
        }
        self.pending.remove(&self.now);
        let mut outputs = Vec::new();
        for (&node, host) in &mut self.hosts {
            host.poll(self.now);
            outputs.extend(host.port.outgoing.drain(..).map(|frame| (node, frame)));
        }
        for (node, frame) in outputs {
            self.event(
                node,
                self.attachment(node).1,
                self.switching.access(node),
                "sent",
                Some(&frame),
            )?;
            self.send(node, self.attachment(node).1, frame.into())?;
        }
        self.now += 1;
        self.routing.set_time(self.now);
        Ok(())
    }
}
