//! Per-run WireGuard peers on isolated router links. The existing fabric
//! transports every handshake and data packet. No host route or OS socket.
use anyhow::{Result, bail, ensure};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use etherparse::PacketBuilder;
use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, UdpPacket};
use std::{net::Ipv4Addr, rc::Rc};

// WireGuard's standard example port on our point-to-point virtual underlay.
const PORT: u16 = 51820;
// Lab Ethernet frames carry at most one 1500-byte IP packet. Leave room
// for WireGuard transport overhead and handshake messages.
const BUFFER: usize = 2048;
type Frame = Rc<[u8]>;

pub struct Peer {
    tunnel: Tunn,
    local: Ipv4Addr,
    remote: Ipv4Addr,
}
#[derive(Default)]
pub struct Received {
    pub inner: Option<Frame>,
    pub outbound: Vec<Frame>,
    pub authenticated: bool,
}

impl Peer {
    pub fn pair(a: Ipv4Addr, b: Ipv4Addr) -> (Self, Self) {
        let left = StaticSecret::random_from_rng(rand_core::OsRng);
        let right = StaticSecret::random_from_rng(rand_core::OsRng);
        let left_id = PublicKey::from(&left);
        let right_id = PublicKey::from(&right);
        (
            Self {
                tunnel: Tunn::new(left, right_id, None, None, 1, None),
                local: a,
                remote: b,
            },
            Self {
                tunnel: Tunn::new(right, left_id, None, None, 2, None),
                local: b,
                remote: a,
            },
        )
    }

    fn outer(&self, src: [u8; 6], dst: [u8; 6], datagram: &[u8]) -> Result<Frame> {
        let builder = PacketBuilder::ethernet2(src, dst)
            .ipv4(self.local.octets(), self.remote.octets(), 64)
            .udp(PORT, PORT);
        let mut bytes = Vec::with_capacity(builder.size(datagram.len()));
        builder.write(&mut bytes, datagram)?;
        Ok(bytes.into())
    }

    // Only underlay ARP is eligible for unencrypted delivery.
    pub fn encapsulate(&mut self, bytes: &[u8]) -> Result<Option<Frame>> {
        let frame = EthernetFrame::new_checked(bytes)?;
        if frame.ethertype() == EthernetProtocol::Arp {
            return Ok(None);
        }
        ensure!(
            frame.ethertype() == EthernetProtocol::Ipv4 && frame.payload().len() <= BUFFER - 32,
            "invalid tunnel payload"
        );
        let mut buf = [0u8; BUFFER];
        match self.tunnel.encapsulate(frame.payload(), &mut buf) {
            TunnResult::WriteToNetwork(payload) => Ok(Some(self.outer(
                frame.src_addr().0,
                frame.dst_addr().0,
                payload,
            )?)),
            _ => bail!("WireGuard failed to encapsulate the packet"),
        }
    }

    pub fn receive(&mut self, bytes: Frame) -> Result<Received> {
        let frame = EthernetFrame::new_checked(&bytes[..])?;
        if frame.ethertype() == EthernetProtocol::Arp {
            return Ok(Received {
                inner: Some(bytes),
                ..Received::default()
            });
        }
        ensure!(
            frame.ethertype() == EthernetProtocol::Ipv4,
            "unexpected tunnel frame"
        );
        let ip = Ipv4Packet::new_checked(frame.payload())?;
        ensure!(
            ip.src_addr() == self.remote
                && ip.dst_addr() == self.local
                && ip.next_header() == IpProtocol::Udp
                && ip.verify_checksum(),
            "invalid tunnel endpoint"
        );
        let udp = UdpPacket::new_checked(ip.payload())?;
        ensure!(
            udp.src_port() == PORT
                && udp.dst_port() == PORT
                && !udp.payload().is_empty()
                && udp.payload().len() <= BUFFER,
            "invalid tunnel datagram"
        );
        let mut payload = udp.payload();
        let mut result = Received::default();
        let mut buf = [0u8; BUFFER];
        // Drain handshake responses and queued packets per BoringTun's API.
        // A bounded drain also protects the simulation clock.
        for _ in 0..=256 {
            match self
                .tunnel
                .decapsulate(Some(self.remote.into()), payload, &mut buf)
            {
                TunnResult::Done => return Ok(result),
                TunnResult::WriteToNetwork(reply) => {
                    result.outbound.push(self.outer(
                        frame.dst_addr().0,
                        frame.src_addr().0,
                        reply,
                    )?);
                    payload = &[];
                }
                TunnResult::WriteToTunnelV4(inner, _) => {
                    let mut plain = vec![0; EthernetFrame::<&[u8]>::buffer_len(inner.len())];
                    let mut eth = EthernetFrame::new_unchecked(&mut plain[..]);
                    eth.set_src_addr(frame.src_addr());
                    eth.set_dst_addr(frame.dst_addr());
                    eth.set_ethertype(EthernetProtocol::Ipv4);
                    eth.payload_mut().copy_from_slice(inner);
                    result.inner = Some(plain.into());
                    result.authenticated = true;
                    return Ok(result);
                }
                _ => bail!("WireGuard rejected a datagram"),
            }
        }
        bail!("WireGuard queue limit reached")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_ipv4_cannot_be_received_on_a_protected_wire() {
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        let (_, mut peer) = Peer::pair(a, b);
        let mut bytes = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(a.octets(), b.octets(), 64)
            .udp(1024, 2048)
            .write(&mut bytes, &[0; 48])
            .unwrap();
        for n in 0..=bytes.len() {
            assert!(peer.receive(Rc::from(&bytes[..n])).is_err());
        }
    }
}
