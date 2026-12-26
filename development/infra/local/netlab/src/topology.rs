//! One Ethernet collision-free tree. Each host has exactly one attachment.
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
}
use Node::{Host, Switch};

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Host(i) => write!(f, "h{i}"),
            Switch(i) => write!(f, "s{i}"),
        }
    }
}

impl FromStr for Node {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let id = s
            .get(1..)
            .and_then(|v| v.parse::<u8>().ok())
            .context("expected hN or sN")?;
        let node = match s.as_bytes()[0] {
            b'h' if (1..=MAX_HOSTS).contains(&id) => Host(id),
            b's' if (1..=MAX_SWITCHES).contains(&id) => Switch(id),
            _ => bail!("use h1..h{MAX_HOSTS} or s1..s{MAX_SWITCHES}"),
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
        let mut hosts = 0;
        for (node, neighbours) in &ports {
            if let Host(_) = node {
                ensure!(neighbours.len() == 1, "{node} needs exactly one switch");
                hosts += 1;
            }
        }
        ensure!(hosts >= 2, "at least two hosts required");
        let mut seen = BTreeSet::new();
        let mut todo = vec![*ports.keys().next().unwrap()];
        while let Some(n) = todo.pop() {
            if seen.insert(n) {
                todo.extend(&ports[&n]);
            }
        }
        let degree: usize = ports.values().map(BTreeSet::len).sum();
        ensure!(
            seen.len() == ports.len() && degree == 2 * (ports.len() - 1),
            "links must form a connected tree without loops"
        );
        Ok(Self(ports))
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
