//! Sequential, bounded application flows between lab endpoints only.
use anyhow::{Context, Result, ensure};
use smoltcp::{
    iface::SocketSet,
    phy::ChecksumCapabilities,
    socket::{icmp, tcp, udp},
    wire::{Icmpv4Packet, Icmpv4Repr, IpAddress, Ipv4Address as Ip},
};

use crate::{fabric::Lab, topology::Node};

const DATA: &[u8] = b"annulon-netlab";
pub const DEFAULT_SERVICE_PORT: u16 = 8080;
const CLIENT: u16 = 49152;
const TIMEOUT_MS: i64 = 2000;
pub const MAX_TRANSFER: usize = 1024 * 1024;
pub const DEFAULT_TRANSFER: usize = 64 * 1024;

#[derive(Debug)]
pub struct FlowError;

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("lab traffic failed")
    }
}

#[derive(Clone, Copy)]
pub enum Flow {
    Ping,
    Datagram,
    Stream(usize),
}

// The same request and reply checks apply to host sockets and router ports.
#[derive(Clone, Copy)]
pub struct Probe {
    pub peer: Ip,
    ident: u16,
    seq_no: u16,
}
impl Probe {
    pub(crate) fn new(peer: Ip, now: i64) -> Self {
        // Keep the existing initial identifier, advancing it on sequence wrap.
        Self {
            peer,
            ident: ((now >> 16) as u16).wrapping_add(1),
            seq_no: now as u16,
        }
    }
    pub fn request(self) -> Icmpv4Repr<'static> {
        Icmpv4Repr::EchoRequest {
            ident: self.ident,
            seq_no: self.seq_no,
            data: DATA,
        }
    }
    pub fn matches(self, source: Ip, reply: Icmpv4Repr<'_>) -> bool {
        source == self.peer
            && reply
                == (Icmpv4Repr::EchoReply {
                    ident: self.ident,
                    seq_no: self.seq_no,
                    data: DATA,
                })
    }
}

impl Lab {
    pub fn ping_target(&mut self, a: Node, target: &str) -> Result<bool> {
        let Ok(ip) = target.parse::<Ip>() else {
            return self.exchange(a, target.parse()?, Flow::Ping);
        };
        let b = self
            .hosts
            .iter()
            .find_map(|(&n, h)| (h.ip == IpAddress::Ipv4(ip)).then_some(n))
            .or_else(|| self.routing.router_address(ip))
            .context("choose an assigned lab host or router address")?;
        self.exchange_to(a, b, IpAddress::Ipv4(ip), Flow::Ping)
    }

    pub fn exchange(&mut self, a: Node, b: Node, flow: Flow) -> Result<bool> {
        let peer = self.host(b)?.ip;
        self.exchange_to(a, b, peer, flow)
    }

    fn exchange_to(&mut self, a: Node, b: Node, peer: IpAddress, flow: Flow) -> Result<bool> {
        ensure!(a != b, "select two different devices");
        let router = matches!(a, Node::Router(_)) && matches!(flow, Flow::Ping);
        if router {
            ensure!(self.ports.0.contains_key(&a), "unknown router");
        } else {
            self.host(a)?;
        }
        if let Flow::Stream(size) = flow {
            ensure!(
                (1..=MAX_TRANSFER).contains(&size),
                "TCP transfer must be 1..{MAX_TRANSFER} bytes"
            );
        }
        self.routing.begin();
        if !router && !self.routing.can_send(a, &self.hosts[&a], peer) {
            self.event(a, b, self.switching.access(a), "no-route");
            println!("No route on {a} for {b}");
        }
        let start = self.now;
        let result = match flow {
            Flow::Ping => {
                let IpAddress::Ipv4(ip) = peer;
                let probe = Probe::new(ip, self.now);
                if router {
                    self.router_ping(a, b, probe)
                } else {
                    self.ping(a, probe)
                }
            }
            Flow::Datagram => self.datagram(a, b),
            Flow::Stream(bytes) => self.stream(a, b, bytes),
        };
        // Each command owns its sockets. Interfaces and neighbour caches persist.
        for n in [a, b] {
            if let Some(host) = self.hosts.get_mut(&n) {
                host.sockets = SocketSet::new(vec![]);
            }
        }
        if let Ok(received) = result {
            let status = if received { "delivered" } else { "timeout" };
            let name = match flow {
                Flow::Ping => "ICMP".into(),
                Flow::Datagram => "UDP".into(),
                Flow::Stream(bytes) => format!("TCP {bytes} bytes"),
            };
            let target = if matches!(b, Node::Router(_)) {
                format!("{b} ({peer})")
            } else {
                b.to_string()
            };
            println!(
                "{a} -> {target}  {name}  {status}  {} virtual ms",
                self.now - start
            );
        }
        result.context(FlowError)
    }

    fn router_ping(&mut self, a: Node, b: Node, probe: Probe) -> Result<bool> {
        let Some(out) = self.routing.start_echo(a, probe) else {
            self.event(a, b, 0, "no-route");
            println!("No route on {a} for {}", probe.peer);
            return Ok(false);
        };
        self.send_router(a, out)?;
        for _ in 0..TIMEOUT_MS {
            self.step()?;
            if self.routing.echo_received() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ping(&mut self, a: Node, probe: Probe) -> Result<bool> {
        let buffer = || icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY], vec![0; 128]);
        let mut socket = icmp::Socket::new(buffer(), buffer());
        socket.bind(icmp::Endpoint::Ident(probe.ident))?;
        let request = probe.request();
        let mut bytes = vec![0; request.buffer_len()];
        let checksums = ChecksumCapabilities::default();
        request.emit(&mut Icmpv4Packet::new_unchecked(&mut bytes[..]), &checksums);
        socket.send_slice(&bytes, IpAddress::Ipv4(probe.peer))?;
        let handle = self.host(a)?.sockets.add(socket);
        for _ in 0..TIMEOUT_MS {
            self.step()?;
            let socket = self.host(a)?.sockets.get_mut::<icmp::Socket>(handle);
            if socket.can_recv() {
                let (bytes, source) = socket.recv()?;
                let reply = Icmpv4Repr::parse(&Icmpv4Packet::new_checked(bytes)?, &checksums)?;
                let IpAddress::Ipv4(ip) = source;
                if probe.matches(ip, reply) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn datagram(&mut self, a: Node, b: Node) -> Result<bool> {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 128]);
        let mut sender = udp::Socket::new(buffer(), buffer());
        let mut receiver = udp::Socket::new(buffer(), buffer());
        let port = self.service_port;
        receiver.bind(port)?;
        sender.bind(CLIENT)?;
        let source = self.host(a)?.ip;
        sender.send_slice(DATA, (self.host(b)?.ip, port))?;
        self.host(a)?.sockets.add(sender);
        let handle = self.host(b)?.sockets.add(receiver);
        for _ in 0..TIMEOUT_MS {
            self.step()?;
            let socket = self.host(b)?.sockets.get_mut::<udp::Socket>(handle);
            if socket.can_recv() {
                let (bytes, meta) = socket.recv()?;
                ensure!(
                    meta.endpoint == (source, CLIENT).into() && bytes == DATA,
                    "UDP mismatch"
                );
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn stream(&mut self, a: Node, b: Node, size: usize) -> Result<bool> {
        let buffer = || tcp::SocketBuffer::new(vec![0; 32768]);
        let mut client = tcp::Socket::new(buffer(), buffer());
        let mut server = tcp::Socket::new(buffer(), buffer());
        let peer = self.host(b)?.ip;
        let port = self.service_port;
        server.listen(port)?;
        client.connect(self.host(a)?.interface.context(), (peer, port), CLIENT)?;
        let sender = self.host(a)?.sockets.add(client);
        let receiver = self.host(b)?.sockets.add(server);
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (mut sent, mut received) = (0, 0);
        let mut buf = [0; 8192];
        let mut closing = false;
        for _ in 0..(15 * TIMEOUT_MS) {
            self.step()?;
            let client = self.host(a)?.sockets.get_mut::<tcp::Socket>(sender);
            if sent < size && client.can_send() {
                sent += client.send_slice(&data[sent..])?;
                if sent == size {
                    client.close();
                }
            }
            let server = self.host(b)?.sockets.get_mut::<tcp::Socket>(receiver);
            while server.can_recv() {
                let n = server.recv_slice(&mut buf)?;
                ensure!(
                    n > 0 && data.get(received..received + n) == Some(&buf[..n]),
                    "TCP payload mismatch"
                );
                received += n;
            }
            if !closing && received == size && server.state() == tcp::State::CloseWait {
                server.close();
                closing = true;
            }
            if closing && server.state() == tcp::State::Closed {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
