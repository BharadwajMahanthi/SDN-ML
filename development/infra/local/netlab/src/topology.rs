//! One connected graph. Each host has one attachment. Switches form a forest.
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

const MAX_HOSTS: u8 = 32;
const MAX_SWITCHES: u8 = 32;
const MAX_LINKS: usize = (MAX_HOSTS + MAX_SWITCHES - 1) as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Node {
    Host(u8),
    Switch(u8),
    Router(u8),
}
use Node::{Host, Router, Switch};

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Host(i) => write!(f, "h{i}"),
            Switch(i) => write!(f, "s{i}"),
            Router(i) => write!(f, "r{i}"),
        }
    }
}

impl FromStr for Node {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let id = s
            .get(1..)
            .and_then(|v| v.parse::<u8>().ok())
            .context("expected hN, sN or rN")?;
        let node = match s.as_bytes()[0] {
            b'h' if (1..=MAX_HOSTS).contains(&id) => Host(id),
            b's' if (1..=MAX_SWITCHES).contains(&id) => Switch(id),
            b'r' if (1..=32).contains(&id) => Router(id),
            _ => bail!("use h1..h{MAX_HOSTS}, s1..s{MAX_SWITCHES} or r1..r32"),
        };
        ensure!(s == node.to_string(), "noncanonical node name");
        Ok(node)
    }
}

pub type Edge = (Node, Node);
pub fn edge(a: Node, b: Node) -> Edge {
    (a.min(b), a.max(b))
}
pub fn parse_edge(s: &str) -> Result<Edge> {
    let (a, b) = s.split_once('-').context("expected a link such as h1-s1")?;
    Ok(edge(a.parse()?, b.parse()?))
}

#[derive(Debug, Clone)]
pub struct Topology(pub BTreeMap<Node, BTreeSet<Node>>);

impl Topology {
    pub fn build(spec: &str) -> Result<Self> {
        ensure!(spec.len() <= 1024, "topology specification too long");
        let mut edges = Vec::new();
        match spec.split(',').collect::<Vec<_>>().as_slice() {
            [kind @ ("single" | "linear"), n] => {
                let count = n.parse::<u8>()?;
                ensure!(
                    (2..=MAX_HOSTS).contains(&count),
                    "expected 2..{MAX_HOSTS} hosts"
                );
                for i in 1..=count {
                    let switch = if *kind == "single" { 1 } else { i };
                    edges.push((Host(i), Switch(switch)));
                    if switch > 1 {
                        edges.push((Switch(i - 1), Switch(i)));
                    }
                }
            }
            ["tree", d, k] => {
                let depth = d.parse::<u32>()?;
                let fanout = k.parse::<u8>()?;
                let count = fanout.checked_pow(depth).context("tree too large")?;
                ensure!(
                    depth > 0 && fanout >= 2 && count <= MAX_HOSTS,
                    "tree requires depth >= 1, fanout >= 2 and at most {MAX_HOSTS} hosts"
                );
                let switches = (count - 1) / (fanout - 1);
                for i in 2..=switches {
                    edges.push((Switch(1 + (i - 2) / fanout), Switch(i)));
                }
                for i in 1..=count {
                    edges.push((
                        Host(i),
                        Switch(switches - count / fanout + 1 + (i - 1) / fanout),
                    ));
                }
            }
            ["links", pairs @ ..] => {
                ensure!(pairs.len() <= MAX_LINKS, "too many links");
                for pair in pairs {
                    edges.push(parse_edge(pair)?);
                }
            }
            _ => bail!("expected single,N | linear,N | tree,DEPTH,FANOUT | links,h1-s1,s1-h2,..."),
        }

        let mut ports = BTreeMap::<Node, BTreeSet<Node>>::new();
        for (a, b) in edges {
            ensure!(
                a != b && !matches!((a, b), (Host(_), Host(_))),
                "invalid link {a}-{b}"
            );
            ensure!(
                ports.entry(a).or_default().insert(b),
                "duplicate link {a}-{b}"
            );
            ports.entry(b).or_default().insert(a);
        }
        for (node, neighbours) in &ports {
            if let Host(_) = node {
                ensure!(neighbours.len() == 1, "{node} needs exactly one attachment");
            }
        }
        ensure!(
            ports
                .keys()
                .filter(|n| matches!(n, Host(_) | Router(_)))
                .count()
                >= 2,
            "at least two hosts or routers required"
        );
        let mut seen = BTreeSet::new();
        let mut todo = vec![*ports.keys().next().unwrap()];
        while let Some(n) = todo.pop() {
            if seen.insert(n) {
                todo.extend(&ports[&n]);
            }
        }
        ensure!(
            seen.len() == ports.len(),
            "links must form one connected network"
        );
        // Only switches flood frames. A router terminates each Ethernet
        // segment, so routed cycles are safe under the existing IPv4 TTL.
        // Check even disabled cables because a later command can enable them.
        let mut switches = BTreeSet::new();
        for &root in ports.keys() {
            if !matches!(root, Switch(_)) || switches.contains(&root) {
                continue;
            }
            let mut pending = vec![(root, None)];
            while let Some((current, parent)) = pending.pop() {
                ensure!(
                    switches.insert(current),
                    "switch-only loop: use a router to separate Ethernet segments"
                );
                for &peer in &ports[&current] {
                    if matches!(peer, Switch(_)) && Some(peer) != parent {
                        pending.push((peer, Some(current)));
                    }
                }
            }
        }
        Ok(Self(ports))
    }
}

/// A port number belongs to one device. A cable has two independent bindings.
#[derive(Default)]
pub struct Bindings {
    numbers: BTreeMap<(Node, Node), u16>,
    peers: BTreeMap<(Node, u16), Node>,
}

impl Node {
    fn range(self) -> std::ops::RangeInclusive<u16> {
        match self {
            Host(_) => 0..=0,
            Switch(_) => 1..=MAX_LINKS as u16,
            Router(_) => 1..=8,
        }
    }
}

impl Bindings {
    pub fn build(topology: &Topology, settings: &[String]) -> Result<Self> {
        let mut bindings = Self::default();
        for setting in settings {
            let (pair, raw) = setting.split_once('=').context("use r1-h1=1")?;
            let (a, b) = pair.split_once('-').context("expected device-peer")?;
            let (local, peer): (Node, Node) = (a.parse()?, b.parse()?);
            let port = raw.parse::<u16>()?;
            ensure!(
                topology.0.get(&local).is_some_and(|p| p.contains(&peer))
                    && local.range().contains(&port)
                    && port.to_string() == raw,
                "invalid port assignment"
            );
            ensure!(
                bindings.numbers.insert((local, peer), port).is_none()
                    && bindings.peers.insert((local, port), peer).is_none(),
                "duplicate port assignment"
            );
        }
        // Explicit choices take precedence over automatic legacy assignments.
        for (&local, peers) in &topology.0 {
            for &peer in peers {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    bindings.numbers.entry((local, peer))
                {
                    let port = local
                        .range()
                        .find(|p| !bindings.peers.contains_key(&(local, *p)))
                        .context("no free ports on device")?;
                    entry.insert(port);
                    bindings.peers.insert((local, port), peer);
                }
            }
        }
        Ok(bindings)
    }

    pub fn number(&self, local: Node, peer: Node) -> u16 {
        self.numbers[&(local, peer)]
    }

    pub fn peer(&self, local: Node, port: u16) -> Option<Node> {
        self.peers.get(&(local, port)).copied()
    }

    pub fn show(&self) {
        for ((device, port), peer) in &self.peers {
            let name = if *port == 0 {
                "eth0".to_owned()
            } else {
                format!("Gi0/{port}")
            };
            println!("{device} {name} -> {peer}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_trees_have_the_requested_leaf_count_at_every_supported_size() {
        for k in 2..=MAX_HOSTS {
            for d in 1..=6 {
                let spec = format!("tree,{d},{k}");
                let result = Topology::build(&spec);
                match k.checked_pow(d) {
                    Some(count) if count <= MAX_HOSTS => {
                        let nodes = result.unwrap().0;
                        assert_eq!(
                            nodes.keys().filter(|n| matches!(n, Host(_))).count(),
                            count as usize
                        );
                        assert_eq!(nodes.len(), (count + (count - 1) / (k - 1)) as usize);
                    }
                    _ => assert!(result.is_err()),
                }
            }
        }
        assert!(Topology::build(&"x".repeat(1025)).is_err());
    }

    #[test]
    fn single_byte_mutations_never_escape_the_topology_contract() {
        // Exhaust the byte substitutions at every offset of a known tree.
        let seed = b"links,h1-s1,s1-s2,h2-s2";
        for offset in 0..seed.len() {
            for replacement in u8::MIN..=u8::MAX {
                let mut candidate = *seed;
                candidate[offset] = replacement;
                let input = String::from_utf8_lossy(&candidate);
                if let Ok(Topology(nodes)) = Topology::build(&input) {
                    assert_eq!(nodes.len(), 4);
                    for (n, ports) in &nodes {
                        assert_eq!(n.to_string().parse::<Node>().unwrap(), *n);
                        for peer in ports {
                            assert!(nodes[peer].contains(n));
                        }
                    }
                }
            }
        }
    }
}
