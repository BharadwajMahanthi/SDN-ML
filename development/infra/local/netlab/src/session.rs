//! Interactive mode suspends the existing exchange stack at a decision.
//! No second clock, forwarding path or packet generator.
use crate::{command, fabric::Lab, inspect, read_command, topology::Node, vlan::Vid};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Write};

const HELP: &str = "start h1 ping h2 | step | resume | status | advance <ms> | show arp | quit";

#[derive(Debug)]
struct End;
impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("session ended")
    }
}
impl std::error::Error for End {}

fn input() -> Result<String> {
    match read_command(&mut io::stdin().lock())? {
        Some(line) if !matches!(line.trim(), "exit" | "quit") => Ok(line.trim().to_owned()),
        _ => Err(End.into()),
    }
}

fn snapshot(lab: &mut Lab, event: Option<&Value>, delivered: Option<bool>) -> Result<()> {
    lab.forwarding_table();
    command(lab, "stats")?;
    let phase = if event.is_some() {
        "paused"
    } else if delivered.is_some() {
        "complete"
    } else {
        "ready"
    };
    let state = json!({
        "phase": phase, "event": event, "delivered": delivered, "pending": lab.pending_count(),
        "neighbors": lab.routing.neighbors(),
        "recording":lab.capture.as_ref().map(|c|c.stats()),
    });
    println!("@session {state}");
    io::stdout().flush()?;
    Ok(())
}

fn control(lab: &mut Lab, line: &str) -> Result<bool> {
    match line.split_whitespace().next() {
        Some("status") if line == "status" => (),
        Some("pcap") if line == "pcap" => {
            ensure!(!io::stdout().is_terminal(), "binary output requires a pipe");
            let capture = lab
                .capture
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("capture disabled"))?;
            let bytes = capture.snapshot()?;
            let mut out = io::stdout().lock();
            writeln!(out, "@pcap {}", bytes.len())?;
            out.write_all(&bytes)?;
        }
        Some("help") => println!("{}\n{HELP}", crate::HELP),
        Some(
            "link" | "delay" | "rate" | "show" | "net" | "nodes" | "links" | "stats" | "forwarding",
        ) => {
            command(lab, line)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

pub fn pause(
    lab: &mut Lab,
    node: Node,
    peer: Node,
    vid: Vid,
    why: &str,
    data: Option<&[u8]>,
) -> Result<()> {
    let packet = data.map(inspect::session_packet).transpose()?;
    let event = json!({
        "time": lab.now, "node": node.to_string(), "peer": peer.to_string(),
        "vlan": vid, "reason": why, "packet": packet
    });
    loop {
        snapshot(lab, Some(&event), None)?;
        let line = input()?;
        match line.as_str() {
            "step" => return Ok(()),
            "resume" => {
                lab.stepping = false;
                return Ok(());
            }
            _ => ensure!(control(lab, &line)?, "exchange paused: {HELP}"),
        }
    }
}

fn drive(lab: &mut Lab, setup: &[String]) -> Result<()> {
    for line in setup {
        ensure!(
            control(lab, line)?,
            "session startup takes only control commands"
        );
    }
    let mut delivered = None;
    loop {
        snapshot(lab, None, delivered)?;
        let line = input()?;
        if control(lab, &line)? {
            continue;
        }
        if let Some(ms) = line.strip_prefix("advance ") {
            let ms = ms.parse::<u32>()?;
            ensure!((1..=60000).contains(&ms), "advance 1..60000 virtual ms");
            for _ in 0..ms {
                lab.step()?;
            }
            continue;
        }
        lab.stepping = line.starts_with("start ");
        let traffic = line.strip_prefix("start ").unwrap_or(&line);
        ensure!(is_traffic(traffic), "choose a traffic command");
        delivered = Some(command(lab, traffic)?);
        lab.stepping = false;
    }
}

fn is_traffic(line: &str) -> bool {
    matches!(
        line.split_whitespace().collect::<Vec<_>>().as_slice(),
        [_, "ping" | "udp" | "tcp" | "http" | "dns" | "web", _]
            | [_, "tcp" | "dns" | "web", _, _]
            | ["pingall" | "demo"]
    )
}

pub fn run(lab: &mut Lab, setup: &[String]) -> Result<()> {
    match drive(lab, setup) {
        Err(e) if e.is::<End>() => Ok(()),
        result => result,
    }
}
