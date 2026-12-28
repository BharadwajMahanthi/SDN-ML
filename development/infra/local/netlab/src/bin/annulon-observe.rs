#![forbid(unsafe_code)]
//! Single, bounded local observation. Never passes bytes into Netlab.
use anyhow::{Context, Result, ensure};
use etherparse::{EtherType, Ethernet2Header, LaxSlicedPacket, SingleVlanHeader, TransportSlice};
use pcap::{Capture, Device, Linktype};
use serde_json::{Value, json};
use std::{
    thread,
    time::{Duration, Instant},
};

const MAX_FRAMES: usize = 512;
const SAMPLE: Duration = Duration::from_secs(2);
// Ethernet plus one 802.1Q header. No packet data is retained or exported.
const SNAP: i32 = 18;
// Room for Ethernet, a tag, common IP and TCP options. No raw data leaves this process.
const TRANSPORT_SNAP: i32 = 128;

fn project(raw: &[u8], wire: u32, us: u128) -> Value {
    let mut result = json!({"us":us,"wire":wire,"ether_type":null,"vlan":null});
    if let Ok((ether, rest)) = Ethernet2Header::from_slice(raw) {
        let mut kind = ether.ether_type;
        if kind == EtherType::VLAN_TAGGED_FRAME
            && let Ok((tag, _)) = SingleVlanHeader::from_slice(rest)
        {
            result["vlan"] = json!(tag.vlan_id.value());
            kind = tag.ether_type;
        }
        result["ether_type"] = json!(kind.0);
    }
    result
}
fn transport_summary(raw: &[u8], frame: &mut Value) {
    let parsed = LaxSlicedPacket::from_ethernet(raw).ok();
    let protocol = parsed
        .as_ref()
        .and_then(|p| p.ip_payload())
        .map(|p| p.ip_number.0);
    let ports = match parsed.and_then(|p| p.transport) {
        Some(TransportSlice::Tcp(t)) => Some([t.source_port(), t.destination_port()]),
        Some(TransportSlice::Udp(t)) => Some([t.source_port(), t.destination_port()]),
        _ => None,
    };
    frame["ip_protocol"] = json!(protocol);
    frame["ports"] = json!(ports);
}
fn observe(name: &str, transport: bool) -> Result<Value> {
    let dev = Device::list()?
        .into_iter()
        .find(|d| d.name == name && !d.flags.is_loopback() && d.flags.is_up() && d.name != "any")
        .context("unavailable local interface")?;
    let mut capture = Capture::from_device(dev)?
        .promisc(false)
        .snaplen(if transport { TRANSPORT_SNAP } else { SNAP })
        .timeout(50)
        .open()?
        .setnonblock()?;
    ensure!(
        capture.get_datalink() == Linktype::ETHERNET,
        "Ethernet framing required"
    );
    let start = Instant::now();
    let mut frames = Vec::new();
    while frames.len() < MAX_FRAMES && start.elapsed() < SAMPLE {
        match capture.next_packet() {
            Ok(packet) => {
                let mut frame =
                    project(packet.data, packet.header.len, start.elapsed().as_micros());
                if transport {
                    transport_summary(packet.data, &mut frame);
                }
                frames.push(frame);
            }
            Err(pcap::Error::TimeoutExpired) => thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(e.into()),
        }
    }
    let stats = match capture.stats() {
        Ok(s) => json!({"dropped":s.dropped,"interface_dropped":s.if_dropped}),
        Err(_) => Value::Null,
    };
    Ok(
        json!({"elapsed_ms":start.elapsed().as_millis(),"limited":frames.len()==MAX_FRAMES,"frames":frames,"stats":stats}),
    )
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let name = args.next().context("provide one local adapter name")?;
    let transport = match args.next().as_deref() {
        Some("--transport") if name != "--list" => true,
        None => false,
        _ => anyhow::bail!("expected --transport after adapter name"),
    };
    ensure!(args.next().is_none(), "expected a single adapter");
    if name == "--list" {
        for device in Device::list()? {
            if !device.flags.is_loopback()
                && device.flags.is_up()
                && device.name != "any"
                && !device.name.chars().any(char::is_control)
            {
                println!("{}", device.name);
            }
        }
    } else {
        println!("{}", observe(&name, transport)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_prefix_does_not_export_addresses_or_bytes() {
        let mut raw = Vec::new();
        etherparse::PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
            .udp(8080, 65535)
            .write(&mut raw, &[42; 200])
            .unwrap();
        for len in 0..=TRANSPORT_SNAP as usize {
            let mut frame = project(&raw[..len], raw.len() as u32, 1);
            transport_summary(&raw[..len], &mut frame);
            assert_eq!(frame.as_object().unwrap().len(), 6);
            if len >= 42 {
                assert_eq!(frame["ip_protocol"], 17);
                assert_eq!(frame["ports"], json!([8080, 65535]));
            } else {
                assert!(frame["ports"].is_null());
            }
        }
    }
    #[test]
    fn no_sensitive_bytes_in_projection() {
        let mut packet = vec![0x78; 12];
        packet.extend_from_slice(&[0x81, 0, 0, 10, 0x08, 0]);
        packet.extend_from_slice(b"private");
        assert_eq!(
            project(&packet, 54, 123),
            json!({"us":123,"wire":54,"vlan":10,"ether_type":2048})
        );
        assert_eq!(project(&[0; 8], 8, 0)["ether_type"], Value::Null);
    }
}
