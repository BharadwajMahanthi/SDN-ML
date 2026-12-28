//! Bounded, offline capture reader. Preserve unknown and truncated packet bytes.
use anyhow::{Context, Result, bail, ensure};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_file::{
    DataLink,
    pcap::PcapReader,
    pcapng::{Block, PcapNgReader},
};
use serde_json::{Value, json};
use std::{fmt::Write, io::Read, time::Duration};

pub(crate) const LIMIT: usize = 2 * 1024 * 1024;
pub(crate) const MAX_FRAMES: usize = 4096;

fn describe(link: DataLink, data: &[u8], lab: bool) -> Value {
    let mut frame = json!({"src":"","dst":"","protocol":"Unknown","sport":"","dport":"","layers":format!("{link:?}")});
    let sliced = match link {
        DataLink::ETHERNET => SlicedPacket::from_ethernet(data),
        DataLink::RAW => SlicedPacket::from_ip(data),
        _ => return frame,
    };
    let Ok(p) = sliced else {
        frame["protocol"] = json!("Undecoded");
        return frame;
    };
    let mut layers = vec![format!("{link:?}")];
    if let Some(etherparse::LinkSlice::Ethernet2(e)) = &p.link {
        let mac = |a: [u8; 6]| a.map(|n| format!("{n:02x}")).join(":");
        frame["src"] = json!(mac(e.source()));
        frame["dst"] = json!(mac(e.destination()));
    }
    if link == DataLink::ETHERNET
        && let Some(tag) = crate::vlan::tag(data)
    {
        let id = tag.vlan_id.value();
        frame["vlan"] = json!(id);
        layers.push(format!("802.1Q VLAN {id}"));
    } else if !p.link_exts.is_empty() {
        layers.push(format!("{} link extensions", p.link_exts.len()));
    }
    match &p.net {
        Some(NetSlice::Ipv4(ip)) => {
            layers.push("IPv4".into());
            frame["ttl"] = json!(ip.header().ttl());
            frame["src"] = json!(ip.header().source_addr().to_string());
            frame["dst"] = json!(ip.header().destination_addr().to_string());
        }
        Some(NetSlice::Ipv6(ip)) => {
            layers.push("IPv6".into());
            frame["src"] = json!(ip.header().source_addr().to_string());
            frame["dst"] = json!(ip.header().destination_addr().to_string());
        }
        Some(NetSlice::Arp(_)) => layers.push("ARP".into()),
        None => {
            if let Some(payload) = p.ether_payload() {
                layers.push(format!("EtherType {:#06x}", payload.ether_type.0))
            }
        }
    }
    let ports = match &p.transport {
        Some(TransportSlice::Tcp(t)) => {
            let flags = [
                (t.syn(), "SYN"),
                (t.ack(), "ACK"),
                (t.fin(), "FIN"),
                (t.rst(), "RST"),
                (t.psh(), "PSH"),
                (t.urg(), "URG"),
                (t.ece(), "ECE"),
                (t.cwr(), "CWR"),
                (t.ns(), "NS"),
            ];
            frame["flags"] = json!(
                flags
                    .iter()
                    .filter(|(on, _)| *on)
                    .map(|(_, name)| *name)
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            frame["sequence"] = json!(t.sequence_number());
            if t.ack() {
                frame["ack"] = json!(t.acknowledgment_number());
            }
            frame["payload_size"] = json!(t.payload().len());
            if lab
                && (t.payload().starts_with(b"GET / HTTP/")
                    || t.payload().starts_with(b"HTTP/1.1 "))
                && let Ok(text) = std::str::from_utf8(t.payload())
            {
                frame["message"] = json!(text);
            }
            Some(("TCP", t.source_port(), t.destination_port()))
        }
        Some(TransportSlice::Udp(t)) => {
            frame["payload_size"] = json!(t.payload().len());
            if lab
                && (t.source_port() == crate::dns::PORT || t.destination_port() == crate::dns::PORT)
                && let Some(summary) = crate::dns::summary(t.payload())
            {
                frame["message"] = json!(summary);
                layers.push("UDP".into());
                Some(("DNS", t.source_port(), t.destination_port()))
            } else {
                Some(("UDP", t.source_port(), t.destination_port()))
            }
        }
        Some(TransportSlice::Icmpv4(_)) => {
            layers.push("ICMP".into());
            None
        }
        Some(TransportSlice::Icmpv6(_)) => {
            layers.push("ICMPv6".into());
            None
        }
        None => {
            if let Some(payload) = p.ip_payload() {
                layers.push(format!("IP {}", payload.ip_number.0))
            }
            None
        }
    };
    if let Some((protocol, source, dest)) = ports {
        layers.push(protocol.into());
        frame["sport"] = json!(source.to_string());
        frame["dport"] = json!(dest.to_string());
    }
    frame["protocol"] = json!(layers.last());
    frame["layers"] = json!(layers.join(":"));
    frame
}

pub fn session_packet(data: &[u8]) -> Result<Value> {
    packet(DataLink::ETHERNET, data, true)
}
fn packet(link: DataLink, data: &[u8], lab: bool) -> Result<Value> {
    let mut f = describe(link, data, lab);
    let mut hex = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(hex, "{byte:02x}")?;
    }
    f["size"] = json!(data.len());
    f["hex"] = json!(hex);
    Ok(f)
}

pub fn decode(source: impl Read) -> Result<Value> {
    let mut bytes = Vec::new();
    source.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= LIMIT, "capture exceeds 2 MiB");
    let mut frames = Vec::new();
    let mut first = None;
    let mut append = |link: DataLink, time: Duration, length: u32, data: &[u8]| -> Result<()> {
        ensure!(frames.len() < MAX_FRAMES, "capture exceeds 4096 frames");
        ensure!(data.len() <= length as usize, "invalid original length");
        let mut f = packet(link, data, false)?;
        let nanos = time.as_nanos() as i128;
        let offset = nanos - *first.get_or_insert(nanos);
        f["time"] = json!(offset as f64 / 1e9);
        f["no"] = json!(frames.len() + 1);
        f["wire"] = json!(length);
        frames.push(f);
        Ok(())
    };
    if bytes.starts_with(&[10, 13, 13, 10]) {
        let mut reader = PcapNgReader::new(bytes.as_slice())?;
        while let Some(block) = reader.next_block() {
            let (block, state) = block?;
            match block {
                Block::EnhancedPacket(packet) => {
                    let link = state
                        .interfaces()
                        .get(packet.interface_id as usize)
                        .context("unknown interface")?
                        .linktype;
                    append(link, packet.timestamp, packet.original_len, &packet.data)?;
                }
                Block::SimplePacket(_) | Block::Packet(_) => {
                    bail!("unsupported legacy packet block")
                }
                _ => (),
            }
        }
    } else {
        let mut reader = PcapReader::new(bytes.as_slice())?;
        let link = reader.header().datalink;
        while let Some(packet) = reader.next_packet() {
            let p = packet?;
            append(link, p.timestamp(), p.orig_len(), p.data())?;
        }
    }
    ensure!(!frames.is_empty(), "empty capture");
    Ok(json!({"packets":frames}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::{
        pcap::{PcapPacket, PcapWriter},
        pcapng::{
            PcapNgWriter,
            blocks::{
                enhanced_packet::EnhancedPacketBlock,
                interface_description::InterfaceDescriptionBlock,
            },
        },
    };
    use std::borrow::Cow;
    const UNKNOWN: &[u8] = &[2, 1, 2, 3, 4, 5, 2, 6, 7, 8, 9, 10, 0x88, 0xb5, 0xbe, 0xef];

    #[test]
    fn complete_bytes_of_an_unknown_protocol_survive_both_formats() {
        let mut ng = PcapNgWriter::new(Vec::new()).unwrap();
        ng.write_block(&Block::InterfaceDescription(
            InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65535),
        ))
        .unwrap();
        ng.write_block(&Block::EnhancedPacket(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_secs(12),
            original_len: 20,
            data: Cow::Borrowed(UNKNOWN),
            options: vec![],
        }))
        .unwrap();
        let mut pc = PcapWriter::new(Vec::new()).unwrap();
        pc.write_packet(&PcapPacket::new(Duration::ZERO, 20, UNKNOWN).unwrap())
            .unwrap();
        for bytes in [ng.into_inner(), pc.into_inner()] {
            let decoded = decode(bytes.as_slice()).unwrap();
            let p = &decoded["packets"][0];
            assert_eq!(p["hex"], "02010203040502060708090a88b5beef");
            assert_eq!(p["size"], 16);
            assert_eq!(p["wire"], 20);
            assert_eq!(p["protocol"], "EtherType 0x88b5");
            assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        }
    }
    #[test]
    fn invalid_empty_and_oversize_input_never_return_a_prefix() {
        assert!(decode(&b"not a capture"[..]).is_err());
        assert!(decode(std::io::repeat(0)).is_err());
        let mut pc = PcapWriter::new(Vec::new()).unwrap();
        for _ in 0..=MAX_FRAMES {
            pc.write_packet(&PcapPacket::new(Duration::ZERO, 16, UNKNOWN).unwrap())
                .unwrap();
        }
        assert!(decode(pc.into_inner().as_slice()).is_err());
    }
}
