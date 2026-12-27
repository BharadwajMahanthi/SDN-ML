use std::{
    path::Path,
    process::{Command, Output},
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
