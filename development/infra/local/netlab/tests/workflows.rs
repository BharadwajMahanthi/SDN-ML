use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_annulon-netlab"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn output(result: Output) -> String {
    assert!(result.status.success(), "{result:?}");
    String::from_utf8(result.stdout).unwrap()
}

fn session(script: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_annulon-netlab"))
        .args(["--session", "--topo", "single,2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn paused_session_changes_the_exchange_in_progress() {
    let text = output(session(
        "start h1 ping h2\nstatus\nstep\nlink h2 s1 down\nstep\nstep\nresume\nlink h2 s1 up\nh1 ping h2\nquit\n",
    ));
    let states: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|s| s.strip_prefix("@session "))
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(states.len(), 10);
    assert_eq!(states[0]["phase"], "ready");
    assert_eq!(states[1], states[2]);
    assert_eq!(states[1]["event"]["packet"]["protocol"], "ARP");
    let path: Vec<_> = [1, 3, 5, 6]
        .map(|i| &states[i]["event"])
        .iter()
        .map(|e| (e["time"].as_u64().unwrap(), e["reason"].as_str().unwrap()))
        .collect();
    assert_eq!(
        path,
        [(0, "sent"), (1, "ingress"), (1, "flood"), (1, "link-down")]
    );
    assert_eq!(states[3], states[4]);
    assert_eq!(states[7]["delivered"], false);
    assert_eq!(states[9]["delivered"], true);
    assert!(text.contains("timeout  2000 virtual ms"));
    assert!(text.contains("delivered  9 virtual ms"));
}

#[test]
fn a_paused_exchange_exits_on_eof_and_rejects_nested_or_invalid_commands() {
    for stop in ["", "quit\n"] {
        assert!(
            session(&format!("start h1 ping h2\n{stop}"))
                .status
                .success()
        );
    }
    for line in [
        "step",
        "advance 0",
        "advance 60001",
        "start stats",
        "start h1 ping h2\nadvance 1",
        "start h1 tcp h2\nstart h2 udp h1",
        &"x".repeat(1025),
    ] {
        assert!(!session(&format!("{line}\n")).status.success(), "{line}");
    }
}

#[test]
fn http_needs_a_reply_and_the_client_must_receive_it() {
    let text = output(session("h1 http h2\nlink s1 h2 down\nh1 http h2\n"));
    assert_eq!(text.matches("HTTP GET / 200 OK  delivered").count(), 1);
    assert_eq!(text.matches("HTTP GET /  timeout").count(), 1);
}

#[test]
fn routed_triangle_follows_static_next_hop_and_never_bridges_a_loop() {
    let dir = tempfile::tempdir().unwrap();
    let check = |next: &str| {
        run(
            dir.path(),
            &[
                "--topo",
                "links,h1-r1,h2-r3,r1-r2,r2-r3,r1-r3",
                "--port",
                "r1-r2=2",
                "--port",
                "r1-r3=3",
                "--port",
                "r3-r1=3",
                "--address",
                "h1=10.0.1.2/24",
                "--address",
                "h2=10.0.3.2/24",
                "--gateway",
                "h1=10.0.1.1",
                "--gateway",
                "h2=10.0.3.1",
                "--interface",
                "r1.1=10.0.1.1/24",
                "--interface",
                "r3.1=10.0.3.1/24",
                "--interface",
                "r1.2=10.0.12.1/30",
                "--interface",
                "r2.1=10.0.12.2/30",
                "--interface",
                "r2.2=10.0.23.1/30",
                "--interface",
                "r3.2=10.0.23.2/30",
                "--interface",
                "r1.3=10.0.13.1/30",
                "--interface",
                "r3.3=10.0.13.2/30",
                "--route",
                next,
                "--route",
                "r2=10.0.3.0/24,10.0.23.2",
                "--route",
                "r3=10.0.1.0/24,10.0.23.1",
                "--route",
                "r2=10.0.1.0/24,10.0.12.1",
                "--run",
                "link r1 r3 down",
                "--run",
                "pingall",
                "--run",
                "stats",
            ],
        )
    };
    let failed = check("r1=10.0.3.0/24,10.0.13.2");
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        String::from_utf8(failed.stdout)
            .unwrap()
            .contains("ICMP  timeout")
    );
    let rerouted = output(check("r1=10.0.3.0/24,10.0.12.2"));
    assert!(rerouted.contains("pingall 2/2 replies"));
    assert!(rerouted.contains("r1-r3 down 1 ms, unlimited, 0 frames admitted"));
    for invalid in [
        "links,h1-r1,h2-r1,r1-s1,s1-s2,s2-s3,s3-s1",
        "links,h1-r1,h2-r2",
    ] {
        let rejected = run(dir.path(), &["--topo", invalid, "--run", "nodes"]);
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
}

#[test]
fn echo_and_recovery_require_real_replies() {
    let dir = tempfile::tempdir().unwrap();
    let results = output(run(
        dir.path(),
        &["--topo", "tree,2,2", "--run", "pingall", "--run", "demo"],
    ));
    assert!(results.contains("pingall 12/12 replies"));
    assert!(
        results.contains("baseline=true udp=true tcp=true outage_observed=true recovered=true")
    );
}

#[test]
fn severed_link_blocks_each_protocol_and_only_the_cut_path() {
    let dir = tempfile::tempdir().unwrap();
    let result = run(
        dir.path(),
        &[
            "--topo",
            "linear,3",
            "--run",
            "link s2 s3 down",
            "--run",
            "h1 ping h3",
            "--run",
            "h1 tcp h3",
            "--run",
            "h1 udp h3",
            "--run",
            "h1 ping h2",
            "--run",
            "link s3 s2 up",
            "--run",
            "h1 ping h3",
        ],
    );
    assert_eq!(result.status.code(), Some(1));
    let text = String::from_utf8(result.stdout).unwrap();
    assert_eq!(text.matches("timeout").count(), 3);
    assert_eq!(text.matches("delivered").count(), 2);
}

#[test]
fn refuse_external_targets_invalid_topologies_and_out_of_budget_commands() {
    let dir = tempfile::tempdir().unwrap();
    for spec in [
        "single,1",
        "linear,33",
        "tree,256,255",
        "links,h1-s1,h2-s2",
        "links,h1-s1,h2-s1,s1-s2,s2-s3,s3-s1",
        "links,h1-s1,h2-s1,s1-h2",
        "links,h1-s1,h2-s2,h1-s2",
        "links,h1-h2",
        "links,h1-s1,h2-s1,s1-s1",
        "links,h1-s1,h02-s1",
        "links,💥-s1,h1-s1",
    ] {
        assert_eq!(
            run(dir.path(), &["--topo", spec, "--run", "nodes"])
                .status
                .code(),
            Some(1),
            "{spec}"
        );
    }
    for cmd in [
        "h1 ping 127.0.0.1",
        "h1 ping localhost",
        "h1 tcp h1",
        "h1 tcp h2 1048577",
        "s1 udp h1",
        "delay h1 s1 0",
        "rate h1 s1 0",
        "link h1 s9 up",
        "sh date",
    ] {
        assert_eq!(
            run(dir.path(), &["--run", cmd]).status.code(),
            Some(1),
            "{cmd}"
        );
    }
}

#[test]
fn custom_links_consume_virtual_time_and_transfer_the_full_payload() {
    let dir = tempfile::tempdir().unwrap();
    let result = output(run(
        dir.path(),
        &[
            "--topo",
            "links,s7-h4,s7-s1,h3-s1",
            "--run",
            "delay s7 s1 5",
            "--run",
            "rate s1 s7 1",
            "--run",
            "h3 tcp h4 1048576",
        ],
    ));
    let line = result.lines().last().unwrap();
    assert!(line.contains("1048576 bytes  delivered"));
    let ms: u64 = line
        .split_whitespace()
        .rev()
        .nth(2)
        .unwrap()
        .parse()
        .unwrap();
    // The bottleneck can carry at most 1000 payload bits per millisecond.
    assert!(ms * 1000 >= 8 * 1048576);
}

#[test]
fn stdin_scripts_are_repeatable() {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_annulon-netlab"))
        .args(["--topo", "single,2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"h1 ping h2\r\nh2 udp h1\r\nexit\r\nbad command\n")
        .unwrap();
    let text = output(child.wait_with_output().unwrap());
    assert_eq!(text.matches("delivered").count(), 2);
}

#[test]
fn configured_addresses_affect_reachability_and_invalid_configuration_is_rejected() {
    let invoke = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_annulon-netlab"))
            .args(["--topo", "single,2"])
            .args(args)
            .output()
            .unwrap()
    };
    let run = invoke(&[
        "--address",
        "h1=192.0.2.1/24",
        "--address",
        "h2=192.0.2.2/24",
        "--service-port",
        "65535",
        "--run",
        "h1 udp h2",
        "--run",
        "h1 tcp h2",
        "--run",
        "forwarding",
    ]);
    assert!(run.status.success());
    let output = String::from_utf8(run.stdout).unwrap();
    assert_eq!(output.matches("delivered").count(), 2);
    assert_eq!(output.matches("learned s1").count(), 2);
    let mismatch = invoke(&["--address", "h1=192.0.2.1/24", "--run", "h1 ping h2"]);
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stdout).contains("timeout"));
    for bad in [
        "h3=192.0.2.3/24",
        "h1=10.0.0.2/24",
        "h1=192.0.2.255/24",
        "h1=0.0.0.0/0",
        "s1=192.0.2.1/24",
        "h1=127.0.0.2/24",
    ] {
        assert!(
            !invoke(&["--address", bad, "--run", "stats"])
                .status
                .success()
        );
    }
    for invalid in ["0", "65536"] {
        assert!(
            !invoke(&["--service-port", invalid, "--run", "stats"])
                .status
                .success()
        )
    }
}

#[test]
fn denied_vlan_has_a_positive_control_on_the_same_trunk() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec![
        "--topo",
        "links,h1-s1,h2-s2,h3-s1,h4-s2,s1-s2",
        "--trace",
        "--access",
        "h1=10",
        "--access",
        "h2=10",
        "--access",
        "h3=20",
        "--access",
        "h4=20",
        "--trunk",
        "s1-s2=10,20",
        "--trunk",
        "s2-s1=20",
        "--run",
        "h1 ping h2",
        "--run",
        "h3 ping h4",
    ];
    let result = run(dir.path(), &args);
    assert_eq!(result.status.code(), Some(1));
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("s2 s1 10 ingress-denied"));
    assert!(text.contains("h1 -> h2  ICMP  timeout"));
    assert!(text.contains("h3 -> h4  ICMP  delivered"));
    assert!(!text.contains("h2 s2 10 received"));
    *args.iter_mut().find(|x| **x == "s2-s1=20").unwrap() = "s2-s1=10,20";
    let restored = output(run(dir.path(), &args));
    assert_eq!(restored.matches("ICMP  delivered").count(), 2);
}
#[test]
fn routing_requires_gateways_and_connected_networks() {
    let dir = tempfile::tempdir().unwrap();
    let base = [
        "--topo",
        "single,2",
        "--access",
        "h1=10",
        "--access",
        "h2=20",
        "--address",
        "h1=10.0.10.2/24",
        "--address",
        "h2=10.0.20.2/24",
        "--trace",
        "--run",
        "h1 ping h2",
        "--run",
        "stats",
    ];
    let mut args = base.to_vec();
    let fail = |args: &[&str], why: &str| {
        let r = run(dir.path(), args);
        assert_eq!(r.status.code(), Some(1));
        assert!(String::from_utf8(r.stdout).unwrap().contains(why));
    };
    fail(&args, "no-route");
    args.extend([
        "--gateway",
        "h1=10.0.10.1",
        "--gateway",
        "h2=10.0.20.1",
        "--svi",
        "s1.10=10.0.10.1/24",
    ]);
    fail(&args, "no-connected-route");
    args.extend([
        "--svi",
        "s1.20=10.0.20.1/24",
        "--run",
        "h1 udp h2",
        "--run",
        "h1 tcp h2",
    ]);
    let ok = output(run(dir.path(), &args));
    assert!(ok.contains("resolve-next-hop"));
    assert!(ok.contains("routed"));
    assert!(ok.contains("TCP 65536 bytes  delivered"));
    assert!(ok.contains("UDP  delivered"));
}
#[test]
fn malformed_network_settings_are_rejected_before_traffic() {
    let dir = tempfile::tempdir().unwrap();
    for settings in [
        vec!["--access", "h3=10"],
        vec!["--access", "h1=0"],
        vec!["--access", "h1=4095"],
        vec!["--access", "h1=10", "--access", "h1=20"],
        vec!["--trunk", "s1-s2=1,1"],
        vec!["--trunk", "h1-s1=10"],
        vec!["--trunk", "s1-s3=30"],
        vec!["--gateway", "h1=10.0.1.1"],
        vec!["--svi", "s1.10=10.0.0.1/24"],
        vec!["--svi", "s1.10=10.0.9.1/24", "--svi", "s1.20=10.0.9.2/25"],
    ] {
        let mut args = vec!["--topo", "linear,2", "--run", "h1 ping h2"];
        args.extend(settings);
        let r = run(dir.path(), &args);
        assert_eq!(r.status.code(), Some(1), "{args:?}");
        assert!(r.stdout.is_empty());
    }
}

const TWO_ROUTERS: &[&str] = &[
    "--topo",
    "links,h1-s1,s1-r1,r1-r2,r2-s2,h2-s2",
    "--port",
    "r1-s1=1",
    "--port",
    "r1-r2=7",
    "--port",
    "r2-r1=4",
    "--port",
    "r2-s2=2",
    "--access",
    "h1=10",
    "--access",
    "s1-r1=10",
    "--access",
    "h2=20",
    "--access",
    "s2-r2=20",
    "--address",
    "h1=10.0.1.2/24",
    "--address",
    "h2=10.0.2.2/24",
    "--gateway",
    "h1=10.0.1.1",
    "--gateway",
    "h2=10.0.2.1",
    "--interface",
    "r1.1=10.0.1.1/24",
    "--interface",
    "r1.7=10.0.12.1/30",
    "--interface",
    "r2.4=10.0.12.2/30",
    "--interface",
    "r2.2=10.0.2.1/24",
    "--route",
    "r1=10.0.2.0/24,10.0.12.2",
];
const RETURN_ROUTE: &[&str] = &["--route", "r2=10.0.1.0/24,10.0.12.1"];

#[test]
fn two_routers_can_test_one_numbered_cable_without_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let check = |cmd: &str| {
        run(
            dir.path(),
            &[
                "--topo",
                "links,r1-r2",
                "--port",
                "r1-r2=8",
                "--port",
                "r2-r1=3",
                "--interface",
                "r1.8=10.0.12.1/30",
                "--interface",
                "r2.3=10.0.12.2/30",
                "--run",
                cmd,
            ],
        )
    };
    assert!(output(check("r1 ping 10.0.12.2")).contains("ICMP  delivered"));
    for cmd in ["pingall", "demo"] {
        let failed = check(cmd);
        assert_eq!(failed.status.code(), Some(1));
        assert!(
            String::from_utf8(failed.stderr)
                .unwrap()
                .contains("at least two hosts")
        );
    }
}

#[test]
fn router_echo_uses_the_selected_local_address_and_real_return_path() {
    let dir = tempfile::tempdir().unwrap();
    let check = |extra: &[&str]| {
        let mut args = TWO_ROUTERS.to_vec();
        args.push("--trace");
        args.extend(extra);
        run(dir.path(), &args)
    };
    let good = output(check(&[
        RETURN_ROUTE[0],
        RETURN_ROUTE[1],
        "--run",
        "h1 ping 10.0.1.1",
        "--run",
        "h1 ping 10.0.2.1",
        "--run",
        "r1 ping 10.0.12.2",
        "--run",
        "r1 ping h2",
        "--run",
        "r2 ping 10.0.1.2",
    ]));
    assert_eq!(good.matches("ICMP  delivered").count(), 5, "{good}");
    assert_eq!(good.matches("echo-received").count(), 3);
    let missing = check(&["--run", "h1 ping 10.0.2.1"]);
    assert_eq!(missing.status.code(), Some(1));
    let log = String::from_utf8(missing.stdout).unwrap();
    assert!(
        log.contains("r2 r1 0 no-route") && log.contains("ICMP  timeout"),
        "{log}"
    );
    let down = check(&[
        "--run",
        "r1 ping 10.0.2.1",
        "--run",
        "link r2 s2 down",
        "--run",
        "r1 ping 10.0.2.1",
        "--run",
        "link r2 s2 up",
        "--run",
        "r1 ping 10.0.2.1",
    ]);
    assert_eq!(down.status.code(), Some(1));
    let log = String::from_utf8(down.stdout).unwrap();
    assert_eq!(log.matches("ICMP  delivered").count(), 2, "{log}");
    assert_eq!(log.matches("ICMP  timeout").count(), 1);
    assert!(log.contains("r2 s2 0 link-down"));
    for cmd in [
        "r1 ping 10.0.1.1",
        "s1 ping h1",
        "r3 ping h1",
        "h1 ping 10.0.2.90",
        "r1 ping 127.0.0.1",
        "r1 tcp h1",
        "r1 udp h2",
        "h1 ping r2",
    ] {
        let bad = check(&["--run", cmd]);
        assert_eq!(bad.status.code(), Some(1), "{cmd}");
        assert!(!String::from_utf8(bad.stdout).unwrap().contains("event "));
    }
}

#[test]
fn router_forwarding_needs_both_directions_and_a_working_transit_port() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = TWO_ROUTERS.to_vec();
    args.extend(["--trace", "--run", "h1 ping h2"]);
    let missing = run(dir.path(), &args);
    assert_eq!(missing.status.code(), Some(1));
    let text = String::from_utf8(missing.stdout).unwrap();
    assert!(text.contains("h2 s2 20 received"));
    assert!(text.contains("r2 s2 0 no-route"));
    assert!(text.contains("ICMP  timeout"));
    args.extend(RETURN_ROUTE);
    args.extend([
        "--run",
        "show interfaces",
        "--run",
        "show ip route",
        "--run",
        "h1 tcp h2",
        "--run",
        "h2 udp h1",
        "--run",
        "pingall",
    ]);
    let text = output(run(dir.path(), &args));
    for line in [
        "r1 Gi0/7 -> r2",
        "r2 Gi0/4 -> r1",
        "r1 static 10.0.2.0/24 via 10.0.12.2 Gi0/7",
        "pingall 2/2 replies",
        "UDP  delivered",
        "TCP 65536 bytes  delivered",
    ] {
        assert!(text.contains(line), "{line}");
    }
    let outage = run(
        dir.path(),
        &[
            TWO_ROUTERS,
            RETURN_ROUTE,
            &[
                "--run",
                "link r1 r2 down",
                "--run",
                "h1 ping h2",
                "--run",
                "link r1 r2 up",
                "--run",
                "h1 ping h2",
            ],
        ]
        .concat(),
    );
    assert_eq!(outage.status.code(), Some(1));
    let text = String::from_utf8(outage.stdout).unwrap();
    assert_eq!(text.matches("timeout").count(), 1);
    assert_eq!(text.matches("delivered").count(), 1);
}

#[test]
fn captures_show_l3_hops_and_valid_checksums_in_both_directions() {
    use pcap_file::pcap::PcapReader;
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet};
    for (link, expected) in [
        ("s1-r1", [64, 62]),
        ("r1-r2", [63, 63]),
        ("r2-s2", [62, 64]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        output(run(
            dir.path(),
            &[
                TWO_ROUTERS,
                RETURN_ROUTE,
                &[
                    "--capture",
                    "wire.pcap",
                    "--tap",
                    link,
                    "--run",
                    "h1 ping h2",
                ],
            ]
            .concat(),
        ));
        let mut reader =
            PcapReader::new(std::fs::File::open(dir.path().join("wire.pcap")).unwrap()).unwrap();
        let mut hops = Vec::new();
        while let Some(record) = reader.next_packet() {
            let packet = record.unwrap();
            let eth = EthernetFrame::new_checked(packet.data()).unwrap();
            if eth.ethertype() == EthernetProtocol::Arp {
                continue;
            }
            assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
            let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
            assert!(ip.verify_checksum());
            assert_eq!(ip.payload()[0], if hops.is_empty() { 8 } else { 0 });
            hops.push(ip.hop_limit());
        }
        assert_eq!(hops, expected, "{link}");
    }
}

#[test]
fn invalid_bindings_and_static_routes_are_rejected_before_traffic() {
    let dir = tempfile::tempdir().unwrap();
    for (flag, value) in [
        ("--port", "r1-r2=3"),
        ("--port", "r2-h1=3"),
        ("--port", "h1-s1=1"),
        ("--port", "s1-h1=64"),
        ("--port", "s2-r2=0"),
        ("--port", "s2-r2=01"),
        ("--interface", "r1.5=10.9.9.9/24"),
        ("--interface", "s1.1=10.9.9.9/24"),
        ("--route", "s1=0.0.0.0/0,10.0.1.1"),
        ("--route", "r1=10.0.2.0/24,10.0.12.2"),
        ("--route", "r1=0.0.0.0/0,10.0.12.1"),
        ("--route", "r1=10.0.9.1/24,10.0.12.2"),
        ("--route", "r1=0.0.0.0/0,10.0.3.1"),
        ("--route", "r1=0.0.0.0/0,10.0.12.3"),
    ] {
        let result = run(
            dir.path(),
            &[TWO_ROUTERS, &[flag, value, "--run", "h1 ping h2"]].concat(),
        );
        assert_eq!(result.status.code(), Some(1), "{value}");
        assert!(result.stdout.is_empty(), "{value}");
    }
    for ports in [["s1-h1=5", "s1-r1=5"], ["s1-h1=1", "s1-r1=1"]] {
        let result = run(
            dir.path(),
            &[
                TWO_ROUTERS,
                &["--port", ports[0], "--port", ports[1], "--run", "nodes"],
            ]
            .concat(),
        );
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("duplicate port assignment")
        );
    }
}

#[test]
fn three_routers_use_longest_prefix_before_default_and_never_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec![
        "--topo",
        "links,h1-r1,r1-r2,r2-r3,r3-h2",
        "--address",
        "h1=10.0.1.2/24",
        "--address",
        "h2=10.0.3.2/24",
        "--gateway",
        "h1=10.0.1.1",
        "--gateway",
        "h2=10.0.3.1",
        "--interface",
        "r1.1=10.0.1.1/24",
        "--interface",
        "r1.2=10.0.12.1/30",
        "--interface",
        "r2.1=10.0.12.2/30",
        "--interface",
        "r2.2=10.0.23.1/30",
        "--interface",
        "r3.2=10.0.23.2/30",
        "--interface",
        "r3.1=10.0.3.1/24",
        "--route",
        "r1=0.0.0.0/0,10.0.12.2",
        "--route",
        "r3=0.0.0.0/0,10.0.23.1",
        "--route",
        "r2=0.0.0.0/0,10.0.12.1",
        "--trace",
        "--run",
        "pingall",
    ];
    let looped = run(dir.path(), &args);
    assert_eq!(looped.status.code(), Some(1));
    assert!(
        String::from_utf8(looped.stdout)
            .unwrap()
            .contains("ttl-expired")
    );
    args.extend(["--route", "r2=10.0.3.0/24,10.0.23.2"]);
    let text = output(run(dir.path(), &args));
    assert!(text.contains("pingall 2/2 replies"));
    assert!(!text.contains("flood"));
    let unconfigured = run(
        dir.path(),
        &["--topo", "links,h1-r1,h2-r1", "--trace", "--run", "pingall"],
    );
    assert_eq!(unconfigured.status.code(), Some(1));
    let text = String::from_utf8(unconfigured.stdout).unwrap();
    assert!(text.contains("unconfigured-port"));
    assert!(text.contains("pingall 0/2 replies"));
}

#[test]
fn protected_router_link_survives_reconnect_and_rejects_invalid_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let check = |extra: &[&str]| run(dir.path(), &[TWO_ROUTERS, RETURN_ROUTE, extra].concat());
    for bad in [
        &["--tunnel", "s1-r1"][..],
        &["--tunnel", "r1-r2", "--tunnel", "r2-r1"],
        &["--tunnel", "r1-r3"],
    ] {
        let result = check(&[bad, &["--run", "stats"]].concat());
        assert!(!result.status.success());
    }
    let result = check(&[
        "--tunnel",
        "r2-r1",
        "--run",
        "h1 ping h2",
        "--run",
        "link r1 r2 down",
        "--run",
        "h1 ping h2",
        "--run",
        "link r2 r1 up",
        "--run",
        "h2 ping h1",
        "--run",
        "h1 tcp h2",
        "--run",
        "h2 udp h1",
    ]);
    assert_eq!(result.status.code(), Some(1));
    let text = String::from_utf8(result.stdout).unwrap();
    assert_eq!(text.matches("timeout").count(), 1, "{text}");
    assert_eq!(text.matches("delivered").count(), 4, "{text}");
}
