//! Sequential, bounded application flows between lab endpoints only.
use anyhow::{Context, Result, ensure};
use smoltcp::{
    iface::SocketSet,
    phy::ChecksumCapabilities,
    socket::{icmp, tcp, udp},
    wire::{Icmpv4Packet, Icmpv4Repr, IpAddress, Ipv4Address as Ip},
};

use crate::{dns, fabric::Lab, topology::Node};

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
    Http { by_name: bool },
}

// Each direction verifies bytes as they arrive, including partial reads.
#[derive(Default)]
struct Transfer {
    data: Vec<u8>,
    sent: usize,
    received: usize,
}
impl Transfer {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            ..Self::default()
        }
    }
    fn send(&mut self, socket: &mut tcp::Socket<'_>) -> Result<bool> {
        if self.sent < self.data.len() && socket.can_send() {
            self.sent += socket.send_slice(&self.data[self.sent..])?;
        }
        Ok(self.sent == self.data.len())
    }
    fn receive(&mut self, socket: &mut tcp::Socket<'_>) -> Result<bool> {
        while socket.can_recv() {
            let bytes = socket.recv(|chunk| (chunk.len(), chunk))?;
            let end = self.received + bytes.len();
            ensure!(
                !bytes.is_empty() && self.data.get(self.received..end) == Some(bytes),
                "TCP payload mismatch"
            );
            self.received = end;
        }
        Ok(self.received == self.data.len())
    }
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
            self.event(a, b, self.switching.access(a), "no-route", None)?;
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
            Flow::Datagram => self
                .datagram(a, b, self.service_port, DATA, None)
                .map(|r| r.is_some()),
            Flow::Stream(bytes) => {
                let payload = (0..bytes).map(|i| (i % 251) as u8).collect();
                self.stream(a, b, Transfer::new(payload), Transfer::default())
            }
            Flow::Http { by_name } => {
                let authority = if by_name {
                    format!("{b}.test")
                } else {
                    peer.to_string()
                };
                let get = format!(
                    "GET / HTTP/1.1\r\nHost: {authority}:{}\r\nConnection: close\r\n\r\n",
                    self.service_port
                );
                let body = format!("Annulon Netlab: {b} ({peer})\n");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                self.stream(
                    a,
                    b,
                    Transfer::new(get.into_bytes()),
                    Transfer::new(reply.into_bytes()),
                )
            }
        };
        self.close_sockets(a, b);
        if let Ok(received) = result {
            let status = if received { "delivered" } else { "timeout" };
            let name = match flow {
                Flow::Ping => "ICMP".into(),
                Flow::Datagram => "UDP".into(),
                Flow::Stream(bytes) => format!("TCP {bytes} bytes"),
                Flow::Http { .. } if received => "HTTP GET / 200 OK".into(),
                Flow::Http { .. } => "HTTP GET /".into(),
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
            self.event(a, b, 0, "no-route", None)?;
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

    fn close_sockets(&mut self, a: Node, b: Node) {
        // Each command owns its sockets. Interfaces and neighbour caches persist.
        for n in [a, b] {
            if let Some(host) = self.hosts.get_mut(&n) {
                host.sockets = SocketSet::new(vec![]);
            }
        }
    }

    pub fn lookup(&mut self, a: Node, server: Node, name: &str, web: bool) -> Result<bool> {
        ensure!(a != server, "choose a separate DNS server");
        self.host(a)?;
        self.host(server)?;
        let zone: dns::Zone = self
            .hosts
            .iter()
            .map(|(node, h)| {
                let IpAddress::Ipv4(ip) = h.ip;
                (format!("{node}.test"), ip)
            })
            .collect();
        let query = dns::query(name, self.now as u16)?;
        self.routing.begin();
        let start = self.now;
        let result = self.datagram(a, server, dns::PORT, &query, Some(&zone));
        self.close_sockets(a, server);
        let answer = match result.context(FlowError)? {
            None => None,
            Some(bytes) => Some(dns::answer(&query, &bytes, &zone).context(FlowError)?),
        };
        let status = match answer {
            Some(Some(ip)) => ip.to_string(),
            Some(None) => "NXDOMAIN".into(),
            None => "timeout".into(),
        };
        println!(
            "{a} -> {server}  DNS A {name}  {status}  {} virtual ms",
            self.now - start
        );
        let Some(Some(ip)) = answer else {
            return Ok(false);
        };
        if !web {
            return Ok(true);
        }
        let target = self
            .hosts
            .iter()
            .find_map(|(&n, h)| (h.ip == IpAddress::Ipv4(ip)).then_some(n))
            .context("unassigned DNS answer")?;
        ensure!(target != a, "choose another host for HTTP");
        self.exchange(a, target, Flow::Http { by_name: true })
    }

    fn datagram(
        &mut self,
        a: Node,
        b: Node,
        port: u16,
        data: &[u8],
        zone: Option<&dns::Zone>,
    ) -> Result<Option<Vec<u8>>> {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY], vec![0; 512]);
        let mut sender = udp::Socket::new(buffer(), buffer());
        let mut receiver = udp::Socket::new(buffer(), buffer());
        receiver.bind(port)?;
        sender.bind(CLIENT)?;
        let source = self.host(a)?.ip;
        let server = self.host(b)?.ip;
        sender.send_slice(data, (server, port))?;
        let client = self.host(a)?.sockets.add(sender);
        let handle = self.host(b)?.sockets.add(receiver);
        for _ in 0..TIMEOUT_MS {
            self.step()?;
            let socket = self.host(b)?.sockets.get_mut::<udp::Socket>(handle);
            if socket.can_recv() {
                let (bytes, meta) = socket.recv()?;
                ensure!(
                    meta.endpoint == (source, CLIENT).into() && bytes == data,
                    "UDP mismatch"
                );
                let Some(zone) = zone else {
                    return Ok(Some(Vec::new()));
                };
                let reply = dns::respond(bytes, zone)?;
                socket.send_slice(&reply, meta.endpoint)?;
            }
            if zone.is_some() {
                let socket = self.host(a)?.sockets.get_mut::<udp::Socket>(client);
                if socket.can_recv() {
                    let (bytes, meta) = socket.recv()?;
                    ensure!(
                        meta.endpoint == (server, port).into(),
                        "unexpected DNS source"
                    );
                    return Ok(Some(bytes.to_vec()));
                }
            }
        }
        Ok(None)
    }

    fn stream(
        &mut self,
        a: Node,
        b: Node,
        mut request: Transfer,
        mut response: Transfer,
    ) -> Result<bool> {
        let buffer = || tcp::SocketBuffer::new(vec![0; 32768]);
        let mut client = tcp::Socket::new(buffer(), buffer());
        let mut server = tcp::Socket::new(buffer(), buffer());
        let peer = self.host(b)?.ip;
        let port = self.service_port;
        server.listen(port)?;
        client.connect(self.host(a)?.interface.context(), (peer, port), CLIENT)?;
        let sender = self.host(a)?.sockets.add(client);
        let receiver = self.host(b)?.sockets.add(server);
        let mut sent = false;
        let mut closing = false;
        for _ in 0..(15 * TIMEOUT_MS) {
            self.step()?;
            let client = self.host(a)?.sockets.get_mut::<tcp::Socket>(sender);
            if !sent && request.send(client)? {
                client.close();
                sent = true;
            }
            let verified = response.receive(client)?;
            let server = self.host(b)?.sockets.get_mut::<tcp::Socket>(receiver);
            if !closing
                && request.receive(server)?
                && server.state() == tcp::State::CloseWait
                && response.send(server)?
            {
                server.close();
                closing = true;
            }
            if closing && verified && server.state() == tcp::State::Closed {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
