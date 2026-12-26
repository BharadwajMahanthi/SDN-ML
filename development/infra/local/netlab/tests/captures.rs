use pcap_file::pcap::PcapReader;
use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet};
use std::{
    fs::File,
    path::Path,
    process::{Command, Output},
    time::Duration,
};

fn capture(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_annulon-netlab"))
        .current_dir(dir)
        .args(["--capture", "session.pcap", "--topo", "linear,3"])
        .args(args)
        .output()
        .unwrap()
}

#[derive(Default, Debug, PartialEq)]
struct Protocols {
    arp: usize,
    requests: usize,
    replies: usize,
    tcp: usize,
    udp: usize,
}

fn decode(dir: &Path) -> Protocols {
    let mut counts = Protocols::default();
    let mut reader = PcapReader::new(File::open(dir.join("session.pcap")).unwrap()).unwrap();
    let mut previous = Duration::ZERO;
    while let Some(record) = reader.next_packet() {
        let packet = record.unwrap();
        assert!(packet.timestamp() >= previous);
        previous = packet.timestamp();
        let frame = EthernetFrame::new_checked(packet.data()).unwrap();
        match frame.ethertype() {
            EthernetProtocol::Arp => counts.arp += 1,
            EthernetProtocol::Ipv4 => {
                let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
                assert!(ip.verify_checksum());
                match ip.next_header() {
                    IpProtocol::Icmp => match ip.payload()[0] {
                        8 => counts.requests += 1,
                        0 => counts.replies += 1,
                        _ => panic!("unexpected ICMP type"),
                    },
                    IpProtocol::Tcp => counts.tcp += 1,
                    IpProtocol::Udp => counts.udp += 1,
                    _ => panic!("unexpected IP protocol"),
                }
            }
            _ => panic!("unexpected Ethernet type"),
        }
    }
    counts
}

#[test]
fn one_request_lacks_a_reply_during_the_outage() {
    let dir = tempfile::tempdir().unwrap();
    let result = capture(dir.path(), &["--run", "demo"]);
    assert!(result.status.success(), "{result:?}");
    let counts = decode(dir.path());
    assert_eq!(counts.requests, 3);
    assert_eq!(counts.replies, 2);
    assert_eq!(counts.udp, 1);
    assert!(counts.tcp > 3 && counts.arp >= 2);
}

#[test]
fn learning_switch_floods_arp_but_keeps_known_unicast_off_other_ports() {
    let dir = tempfile::tempdir().unwrap();
    let result = capture(dir.path(), &["--tap", "s3-h3", "--run", "h1 ping h2"]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        decode(dir.path()),
        Protocols {
            arp: 1,
            ..Default::default()
        }
    );
}

#[test]
fn interrupted_or_empty_experiment_leaves_no_file_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    for cmd in ["nodes", "bad command", "h1 ping h99"] {
        assert!(!capture(dir.path(), &["--run", cmd]).status.success());
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }
    let first = capture(dir.path(), &["--run", "h1 ping h2"]);
    assert!(first.status.success());
    let before = decode(dir.path());
    assert!(!capture(dir.path(), &["--run", "demo"]).status.success());
    assert_eq!(decode(dir.path()), before);
}

#[test]
fn link_tap_excludes_a_frame_dropped_by_the_disconnected_link() {
    let dir = tempfile::tempdir().unwrap();
    let result = capture(dir.path(), &["--tap", "s3-h3", "--run", "demo"]);
    assert!(result.status.success());
    let counts = decode(dir.path());
    assert_eq!((counts.requests, counts.replies), (2, 2));
}
