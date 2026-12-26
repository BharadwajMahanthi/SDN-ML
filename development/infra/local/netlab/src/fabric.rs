//! Deterministic Ethernet forwarding. Clock units are virtual milliseconds.
use std::{collections::BTreeMap, rc::Rc};

use anyhow::{Context, Result, ensure};
use smoltcp::wire::{EthernetAddress, EthernetFrame};

use crate::{
    capture::Capture,
    host::Host,
    topology::{Edge, Node, Topology, edge},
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
    ports: Topology,
    learned: BTreeMap<(Node, EthernetAddress), Node>,
    pending: BTreeMap<i64, Vec<Transit>>,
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

    pub fn set_up(&mut self, pair: Edge, up: bool) -> Result<()> {
        self.link(pair)?.up = up;
        if !up {
            self.learned.clear();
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
            .push(Transit { from, to, data });
        Ok(())
    }

    fn deliver(&mut self, transit: Transit) -> Result<()> {
        let Transit { from, to, data } = transit;
        if let Some(host) = self.hosts.get_mut(&to) {
            host.port.incoming.push_back(data.to_vec());
            return Ok(());
        }

        let header = EthernetFrame::new_checked(&data[..]).context("invalid lab frame")?;
        ensure!(header.src_addr().is_unicast(), "invalid Ethernet source");
        self.learned.insert((to, header.src_addr()), from);
        if let Some(&next) = self.learned.get(&(to, header.dst_addr())) {
            if next != from {
                self.send(to, next, data)?;
            }
        } else {
            // The topology validator excludes cycles, so flooding terminates.
            for next in self.ports.0[&to].clone() {
                if next != from {
                    self.send(to, next, Rc::clone(&data))?;
                }
            }
        }
        Ok(())
    }

    pub fn forwarding_table(&self) {
        for ((switch, mac), peer) in &self.learned {
            println!("learned {switch} {mac} {peer}");
        }
    }

    pub fn step(&mut self) -> Result<()> {
        if let Some(frames) = self.pending.remove(&self.now) {
            for frame in frames {
                self.deliver(frame)?;
            }
        }
        let mut outputs = Vec::new();
        for (&node, host) in &mut self.hosts {
            host.poll(self.now);
            outputs.extend(host.port.outgoing.drain(..).map(|frame| (node, frame)));
        }
        for (node, frame) in outputs {
            self.send(node, self.attachment(node).1, frame.into())?;
        }
        self.now += 1;
        Ok(())
    }
}
