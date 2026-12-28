#![forbid(unsafe_code)]

mod capture;
mod dns;
mod fabric;
mod host;
mod inspect;
mod routing;
mod session;
mod topology;
mod traffic;
mod tunnel;
mod vlan;

use anyhow::{Result, bail, ensure};
use capture::Capture;
use clap::Parser;
use fabric::Lab;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use topology::{Topology, edge, parse_edge};
use traffic::{DEFAULT_TRANSFER, Flow, FlowError};

const HELP: &str = "nodes | net | links | stats | forwarding | show interfaces | show vlan brief | show ip route | pingall | demo | exit
h1 ping h2 | r1 ping h2 | h1 ping <lab IPv4> | h1 udp h2 | h1 tcp h2 [bytes] | h1 http h2
h1 dns h2 [h3.test] | h1 web h2 [h3.test] (resolve at h2 then GET)
link h1 s1 up|down | delay h1 s1 <1..10 ms> | rate h1 s1 <1..1000 Mbps|unlimited>";

#[derive(Parser)]
#[command(version, about="Native, isolated Ethernet lab. Without --run, read commands from stdin.", after_help=HELP)]
struct Options {
    /// Read a bounded offline PCAP/PCAPNG from stdin and print JSON.
    #[arg(long, exclusive = true)]
    inspect: bool,
    /// Keep device state and pause at a decision with "start h1 ping h2".
    /// Use step, resume, status, link, show, or quit on stdin.
    #[arg(long, conflicts_with = "trace")]
    session: bool,
    /// single,N | linear,N | tree,DEPTH,FANOUT | links,h1-s1,s1-h2,...
    #[arg(long, default_value = "single,4")]
    topo: String,
    /// Assign one lab host an IPv4 prefix. Repeat for additional hosts.
    #[arg(long)]
    address: Vec<String>,
    /// Local cable end, e.g. r1-h1=1 or r1-r2=2. Repeat for the other end.
    #[arg(long)]
    port: Vec<String>,
    /// Numbered router interface, e.g. r1.2=10.0.12.1/30.
    #[arg(long)]
    interface: Vec<String>,
    /// Static IPv4 route, e.g. r1=10.0.2.0/24,10.0.12.2.
    #[arg(long)]
    route: Vec<String>,
    /// Use ephemeral WireGuard peers on a direct router link, e.g. r1-r2.
    #[arg(long)]
    tunnel: Vec<String>,
    /// Access VLAN, e.g. h1=10 or s1-r1=10.
    #[arg(long)]
    access: Vec<String>,
    /// Local switch trunk and its allowed tags, e.g. s1-s2=10,20. Configure both ends.
    #[arg(long)]
    trunk: Vec<String>,
    /// Routed VLAN interface, e.g. s1.10=10.0.10.1/24.
    #[arg(long)]
    svi: Vec<String>,
    /// Host default gateway, e.g. h1=10.0.10.1.
    #[arg(long)]
    gateway: Vec<String>,
    /// Output the first forwarding decisions for replay.
    #[arg(long)]
    trace: bool,
    /// UDP and TCP destination port inside the isolated lab.
    #[arg(long,default_value_t=traffic::DEFAULT_SERVICE_PORT,value_parser=clap::value_parser!(u16).range(1..))]
    service_port: u16,
    /// One-way delay per link in virtual milliseconds.
    #[arg(long,default_value_t=1,value_parser=clap::value_parser!(i64).range(1..=10))]
    delay: i64,
    /// Write a new PCAP of host transmissions, or use --tap to observe one link.
    #[arg(long, group = "sink")]
    capture: Option<PathBuf>,
    /// Keep a bounded capture in memory for the interactive protocol.
    #[arg(long, requires = "session", group = "sink")]
    buffer: bool,
    /// Report a quiet capture point separately from the traffic outcome. No empty file.
    #[arg(long, requires = "capture")]
    capture_if_traffic: bool,
    /// Observe only frames admitted onto this link in either direction, e.g. s1-s2.
    #[arg(long, requires = "sink")]
    tap: Option<String>,
    /// Run a command. Repeat to script a session.
    #[arg(long)]
    run: Vec<String>,
}

fn main() -> Result<()> {
    let args = Options::parse();
    if args.inspect {
        println!("{}", inspect::decode(io::stdin().lock())?);
        return Ok(());
    }
    let mut lab = Lab::new(Topology::build(&args.topo)?, args.delay);
    lab.bindings = topology::Bindings::build(&lab.ports, &args.port)?;
    lab.service_port = args.service_port;
    let mut configured = std::collections::BTreeSet::new();
    for setting in args.address {
        let (name, cidr) = setting
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("use h1=IPv4/prefix"))?;
        let node = name.parse()?;
        ensure!(configured.insert(node), "duplicate assignment");
        lab.host(node)?.configure(cidr)?;
    }
    let mut unique = std::collections::BTreeSet::new();
    for h in lab.hosts.values() {
        ensure!(unique.insert(h.ip), "duplicate IPv4 address");
    }
    lab.switching
        .configure(&lab.ports, &args.access, &args.trunk)?;
    lab.routing
        .configure(&lab.ports, &mut lab.hosts, &args.svi, &args.gateway)?;
    lab.routing
        .configure_routers(&lab.bindings, &args.interface, &args.route)?;
    lab.trace = args.trace;
    for link in args.tunnel {
        lab.enable_tunnel(parse_edge(&link)?)?;
    }
    let pair = args.tap.as_deref().map(parse_edge).transpose()?;
    if let Some(p) = pair {
        lab.link(p)?;
    }
    if args.buffer {
        lab.capture = Some(Capture::buffered(pair));
    } else if let Some(path) = args.capture {
        lab.capture = Some(Capture::new(&path, pair)?);
    }
    let mut success = true;
    if args.session {
        session::run(&mut lab, &args.run)?;
        if args.buffer {
            return Ok(());
        }
    } else if args.run.is_empty() {
        let interactive = io::stdin().is_terminal();
        if interactive {
            println!("Annulon Netlab | native userspace | virtual clock\n{HELP}");
        }
        let mut input = io::stdin().lock();
        loop {
            if interactive {
                print!("netlab> ");
                io::stdout().flush()?;
            }
            let Some(line) = read_command(&mut input)? else {
                break;
            };
            if matches!(line.trim(), "exit" | "quit") {
                break;
            }
            match command(&mut lab, &line) {
                Ok(delivered) => success &= interactive || delivered,
                // Correct a typo at the prompt, but never continue after a stack or capture error.
                Err(e) if interactive && !e.is::<FlowError>() => eprintln!("{e}"),
                Err(e) => return Err(e),
            }
        }
    } else {
        for line in &args.run {
            success &= command(&mut lab, line)?;
        }
    }
    if let Some(capture) = lab.capture {
        if args.capture_if_traffic && capture.is_empty() {
            println!("No frames at capture point. No file saved.");
        } else {
            capture.finish()?;
        }
    }
    ensure!(success, "one or more traffic checks timed out");
    Ok(())
}

fn read_command(input: &mut impl BufRead) -> Result<Option<String>> {
    let mut line = String::new();
    let size = input.by_ref().take(1025).read_line(&mut line)?;
    ensure!(size <= 1024, "command too long");
    Ok((size != 0).then_some(line))
}

fn command(lab: &mut Lab, line: &str) -> Result<bool> {
    let fields: Vec<_> = line.split_whitespace().collect();
    match fields.as_slice() {
        [] => (),
        ["help"] => println!("{HELP}"),
        ["nodes"] | ["net"] => {
            for (name, host) in &lab.hosts {
                println!(
                    "{name} {} {} -> {}",
                    host.ip,
                    host.interface.hardware_addr(),
                    lab.attachment(*name).1
                );
            }
            links(lab);
        }
        ["links"] => links(lab),
        ["show", "interfaces"] => lab.bindings.show(),
        ["show", "vlan", "brief"] => lab.switching.show(&lab.ports),
        ["show", "ip", "route"] => lab.routing.show(),
        ["show", "arp"] => println!("{}", serde_json::json!(lab.routing.neighbors())),
        ["forwarding"] => lab.forwarding_table(),
        ["stats"] => {
            println!(
                "{} virtual ms, {} frames emitted by hosts",
                lab.now, lab.emitted
            );
            links(lab);
        }
        ["link", a, b, state] => {
            ensure!(matches!(*state, "up" | "down"), "expected up or down");
            lab.set_up(edge(a.parse()?, b.parse()?), *state == "up")?;
            println!("{a}-{b} {state}");
        }
        ["delay", a, b, ms] => {
            let delay = ms.parse::<i64>()?;
            ensure!((1..=10).contains(&delay), "delay must be 1..10 ms");
            lab.link(edge(a.parse()?, b.parse()?))?.delay = delay;
            println!("{a}-{b} {delay} virtual ms");
        }
        ["rate", a, b, "unlimited"] => {
            lab.link(edge(a.parse()?, b.parse()?))?.mbps = None;
            println!("{a}-{b} unlimited");
        }
        ["rate", a, b, speed] => {
            let mbps = speed.parse::<u16>()?;
            ensure!((1..=1000).contains(&mbps), "rate must be 1..1000 Mbps");
            lab.link(edge(a.parse()?, b.parse()?))?.mbps = Some(mbps);
            println!("{a}-{b} {mbps} Mbps");
        }
        [a, "ping", b] => return lab.ping_target(a.parse()?, b),
        [a, "udp", b] => return lab.exchange(a.parse()?, b.parse()?, Flow::Datagram),
        [a, "http", b] => {
            return lab.exchange(a.parse()?, b.parse()?, Flow::Http { by_name: false });
        }
        [a, kind @ ("dns" | "web"), b, rest @ ..] if rest.len() <= 1 => {
            let default = format!("{b}.test");
            let name = rest.first().copied().unwrap_or(&default);
            return lab.lookup(a.parse()?, b.parse()?, name, *kind == "web");
        }
        [a, "tcp", b] => {
            return lab.exchange(a.parse()?, b.parse()?, Flow::Stream(DEFAULT_TRANSFER));
        }
        [a, "tcp", b, size] => {
            return lab.exchange(a.parse()?, b.parse()?, Flow::Stream(size.parse()?));
        }
        ["pingall"] => {
            ensure!(lab.hosts.len() >= 2, "pingall requires at least two hosts");
            let hosts: Vec<_> = lab.hosts.keys().copied().collect();
            let (mut sent, mut received) = (0, 0);
            for &a in &hosts {
                for &b in &hosts {
                    if a != b {
                        sent += 1;
                        if lab.exchange(a, b, Flow::Ping)? {
                            received += 1;
                        }
                    }
                }
            }
            println!("pingall {received}/{sent} replies");
            return Ok(sent == received);
        }
        ["demo"] => return demo(lab),
        _ => bail!("unknown command. Use help for syntax"),
    }
    Ok(true)
}

fn links(lab: &Lab) {
    for ((a, b), link) in &lab.links {
        let state = if link.up { "up" } else { "down" };
        let speed = link
            .mbps
            .map(|rate| format!("{rate} Mbps"))
            .unwrap_or_else(|| "unlimited".into());
        println!(
            "{a}-{b} {state} {} ms, {speed}, {} frames admitted, {} dropped",
            link.delay, link.sent, link.dropped
        );
    }
}

fn demo(lab: &mut Lab) -> Result<bool> {
    ensure!(lab.hosts.len() >= 2, "demo requires at least two hosts");
    let a = *lab.hosts.keys().next().unwrap();
    let b = *lab.hosts.keys().next_back().unwrap();
    let pair = lab.attachment(b);
    ensure!(lab.link(pair)?.up, "demo requires the target link to be up");
    let before = lab.exchange(a, b, Flow::Ping)?;
    let udp = lab.exchange(a, b, Flow::Datagram)?;
    let tcp = lab.exchange(a, b, Flow::Stream(DEFAULT_TRANSFER))?;
    println!("Disconnecting {b}");
    lab.set_up(pair, false)?;
    let dropped = lab.link(pair)?.dropped;
    let outage = lab.exchange(a, b, Flow::Ping);
    lab.set_up(pair, true)?;
    let isolated = !outage? && lab.link(pair)?.dropped > dropped;
    println!("Reconnected {b}");
    let restored = lab.exchange(a, b, Flow::Ping)?;
    println!(
        "baseline={before} udp={udp} tcp={tcp} outage_observed={isolated} recovered={restored}"
    );
    Ok(before && udp && tcp && isolated && restored)
}
