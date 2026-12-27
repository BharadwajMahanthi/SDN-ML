//! Sequential, bounded application flows between named lab hosts only.
use anyhow::{Context, Result, ensure};
use smoltcp::{
    iface::SocketSet,
    phy::ChecksumCapabilities,
    socket::{icmp, tcp, udp},
    wire::{Icmpv4Packet, Icmpv4Repr},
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

impl Lab {
    pub fn exchange(&mut self, a: Node, b: Node, flow: Flow) -> Result<bool> {
        ensure!(a != b, "select two different hosts");
        self.host(a)?;
        self.host(b)?;
        if let Flow::Stream(size) = flow {
            ensure!(
                (1..=MAX_TRANSFER).contains(&size),
                "TCP transfer must be 1..{MAX_TRANSFER} bytes"
            );
        }
        self.routing.begin();
        if !self.routing.can_send(a, &self.hosts[&a], self.hosts[&b].ip) {
            self.event(a, b, self.switching.access(a), "no-route");
            println!("No route on {a} for {b}");
        }
        let start = self.now;
        let result = match flow {
            Flow::Ping => self.ping(a, b),
            Flow::Datagram => self.datagram(a, b),
            Flow::Stream(bytes) => self.stream(a, b, bytes),
        };
        // Each command owns its sockets. Interfaces and neighbour caches persist.
        for n in [a, b] {
            self.host(n)?.sockets = SocketSet::new(vec![]);
        }
        if let Ok(received) = result {
            let status = if received { "delivered" } else { "timeout" };
            let name = match flow {
                Flow::Ping => "ICMP".into(),
                Flow::Datagram => "UDP".into(),
                Flow::Stream(bytes) => format!("TCP {bytes} bytes"),
            };
            println!(
                "{a} -> {b}  {name}  {status}  {} virtual ms",
                self.now - start
            );
        }
        result.context(FlowError)
    }

    fn ping(&mut self, a: Node, b: Node) -> Result<bool> {
        let buffer = || icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY], vec![0; 128]);
        let mut socket = icmp::Socket::new(buffer(), buffer());
        let peer = self.host(b)?.ip;
        let ident = 1;
        let seq_no = self.now as u16;
        socket.bind(icmp::Endpoint::Ident(ident))?;
        let request = Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data: DATA,
        };
        let mut bytes = vec![0; request.buffer_len()];
        let checksums = ChecksumCapabilities::default();
        request.emit(&mut Icmpv4Packet::new_unchecked(&mut bytes[..]), &checksums);
        socket.send_slice(&bytes, peer)?;
        let handle = self.host(a)?.sockets.add(socket);
        for _ in 0..TIMEOUT_MS {
            self.step()?;
            let socket = self.host(a)?.sockets.get_mut::<icmp::Socket>(handle);
            if socket.can_recv() {
                let (bytes, source) = socket.recv()?;
                let reply = Icmpv4Repr::parse(&Icmpv4Packet::new_checked(bytes)?, &checksums)?;
                if source == peer
                    && reply
                        == (Icmpv4Repr::EchoReply {
                            ident,
                            seq_no,
                            data: DATA,
                        })
                {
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
