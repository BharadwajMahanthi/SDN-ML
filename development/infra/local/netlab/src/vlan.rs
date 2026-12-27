//! A host attachment carries untagged traffic. Trunk membership is local to
//! each switch end. An explicit trunk never falls back to a native VLAN.
use crate::topology::{Node, Topology};
use anyhow::{Context, Result, ensure};
use etherparse::{EtherType, SingleVlanHeader, VlanId};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

pub type Vid = u16;
pub fn tag(frame: &[u8]) -> Option<SingleVlanHeader> {
    if frame.get(12..14)? != EtherType::VLAN_TAGGED_FRAME.0.to_be_bytes() {
        return None;
    }
    SingleVlanHeader::from_slice(&frame[14..])
        .ok()
        .map(|(tag, _)| tag)
}
pub fn vlan(raw: &str) -> Result<Vid> {
    let id = raw.parse::<Vid>()?;
    ensure!(
        (1..=4094).contains(&id) && id.to_string() == raw,
        "invalid VLAN ID"
    );
    Ok(id)
}

#[derive(Default)]
pub struct Switching {
    access: BTreeMap<Node, Vid>,
    router_access: BTreeMap<(Node, Node), Vid>,
    trunks: BTreeMap<(Node, Node), BTreeSet<Vid>>,
}

impl Switching {
    pub fn configure(
        &mut self,
        ports: &Topology,
        access: &[String],
        trunks: &[String],
    ) -> Result<()> {
        for cfg in access {
            let (host, value) = cfg.split_once('=').context("use h1=10")?;
            if let Some((sw, peer)) = host.split_once('-') {
                let pair = (sw.parse()?, peer.parse()?);
                ensure!(
                    matches!(pair, (Node::Switch(_), Node::Router(_)))
                        && ports.0.get(&pair.0).is_some_and(|p| p.contains(&pair.1)),
                    "invalid router access port"
                );
                ensure!(
                    self.router_access.insert(pair, vlan(value)?).is_none(),
                    "duplicate access port"
                );
                continue;
            }
            let node = host.parse()?;
            ensure!(
                matches!(node, Node::Host(_)) && ports.0.contains_key(&node),
                "invalid access port"
            );
            ensure!(
                self.access.insert(node, vlan(value)?).is_none(),
                "duplicate access port"
            );
        }
        for cfg in trunks {
            let (port, list) = cfg.split_once('=').context("use s1-s2=10,20")?;
            let (sw, peer) = port.split_once('-').context("expected local switch-peer")?;
            let pair = (sw.parse()?, peer.parse()?);
            ensure!(
                matches!(pair, (Node::Switch(_), Node::Switch(_)))
                    && ports
                        .0
                        .get(&pair.0)
                        .is_some_and(|adj| adj.contains(&pair.1)),
                "invalid trunk port"
            );
            let mut allowed = BTreeSet::new();
            for item in list.split(',') {
                ensure!(
                    allowed.insert(vlan(item)?) && allowed.len() <= 64,
                    "invalid VLAN allow-list"
                );
            }
            ensure!(
                self.trunks.insert(pair, allowed).is_none(),
                "duplicate trunk port"
            );
        }
        Ok(())
    }

    pub fn access(&self, host: Node) -> Vid {
        self.access.get(&host).copied().unwrap_or(1)
    }

    fn access_on(&self, sw: Node, peer: Node) -> Vid {
        self.router_access
            .get(&(sw, peer))
            .copied()
            .unwrap_or_else(|| self.access(peer))
    }

    pub fn show(&self, ports: &Topology) {
        for (&sw, peers) in &ports.0 {
            if !matches!(sw, Node::Switch(_)) {
                continue;
            }
            for &peer in peers {
                if let Some(set) = self.trunks.get(&(sw, peer)) {
                    println!(
                        "{sw} {peer} trunk {}",
                        set.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
                    );
                } else {
                    println!("{sw} {peer} access {}", self.access_on(sw, peer));
                }
            }
        }
    }

    pub fn ingress(&self, sw: Node, from: Node, frame: Rc<[u8]>) -> Option<(Vid, Rc<[u8]>)> {
        let tagged = frame.get(12..14)? == EtherType::VLAN_TAGGED_FRAME.0.to_be_bytes();
        let Some(allowed) = self.trunks.get(&(sw, from)) else {
            return (!tagged).then(|| (self.access_on(sw, from), frame));
        };
        if !tagged {
            return None;
        }
        let tag = tag(&frame)?;
        let id = tag.vlan_id.value();
        if !allowed.contains(&id) || tag.ether_type == EtherType::VLAN_TAGGED_FRAME {
            return None;
        }
        let data = [&frame[..12], &frame[16..]].concat();
        Some((id, data.into()))
    }

    pub fn egress(&self, sw: Node, to: Node, vid: Vid, frame: &Rc<[u8]>) -> Option<Rc<[u8]>> {
        let Some(allowed) = self.trunks.get(&(sw, to)) else {
            return (self.access_on(sw, to) == vid).then(|| frame.clone());
        };
        if !allowed.contains(&vid) || frame.len() < 14 {
            return None;
        }
        let tag = SingleVlanHeader {
            vlan_id: VlanId::try_new(vid).ok()?,
            ether_type: EtherType(u16::from_be_bytes([frame[12], frame[13]])),
            ..Default::default()
        };
        Some(
            [
                &frame[..12],
                &EtherType::VLAN_TAGGED_FRAME.0.to_be_bytes(),
                &tag.to_bytes(),
                &frame[14..],
            ]
            .concat()
            .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_assignable_tag_roundtrips_and_untagged_ingress_is_denied() {
        let ports = Topology::build("linear,2").unwrap();
        let mut cfg = Switching::default();
        let (a, b) = (Node::Switch(1), Node::Switch(2));
        let mut raw = vec![0; 60];
        raw[12] = 8;
        let bytes: Rc<[u8]> = raw.into();
        for id in 1..=4094 {
            let setting = format!("s1-s2={id}");
            cfg.trunks.clear();
            cfg.configure(&ports, &[], &[setting]).unwrap();
            let tagged = cfg.egress(a, b, id, &bytes).unwrap();
            assert_eq!(tagged.len(), bytes.len() + 4);
            assert!(cfg.ingress(b, a, tagged.clone()).is_none());
            assert!(cfg.ingress(a, b, bytes.clone()).is_none());
            assert_eq!(cfg.ingress(a, b, tagged), Some((id, bytes.clone())));
        }
        for len in 0..18 {
            assert!(cfg.ingress(a, b, vec![0; len].into()).is_none());
        }
    }
}
