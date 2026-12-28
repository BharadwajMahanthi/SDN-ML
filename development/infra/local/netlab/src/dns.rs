//! Authoritative IPv4 records for the current isolated topology only.
use anyhow::{Result, ensure};
use simple_dns::{
    CLASS, Name, Packet, PacketFlag, Question, RCODE, ResourceRecord, TYPE, rdata::RData,
};
use std::{collections::BTreeMap, net::Ipv4Addr};

pub const PORT: u16 = 53;
pub type Zone = BTreeMap<String, Ipv4Addr>;

/// Only for generated session traffic. A destination port alone cannot
/// distinguish a DNS question from a generic UDP test on that port.
pub fn summary(bytes: &[u8]) -> Option<String> {
    let packet = Packet::parse(bytes).ok()?;
    let [q] = packet.questions.as_slice() else {
        return None;
    };
    let name = q.qname.to_string();
    if q.qtype != TYPE::A.into() || !name.ends_with(".test") {
        return None;
    }
    if !packet.has_flags(PacketFlag::RESPONSE) {
        return Some(format!("A {name}"));
    }
    match packet.answers.as_slice() {
        [] if packet.rcode() == RCODE::NameError => Some(format!("{name} NXDOMAIN")),
        [rr] => match &rr.rdata {
            RData::A(a) => Some(format!("{name} = {}", Ipv4Addr::from(a.address))),
            _ => None,
        },
        _ => None,
    }
}

pub fn query(name: &str, id: u16) -> Result<Vec<u8>> {
    ensure!(
        name.strip_suffix(".test")
            .is_some_and(|label| (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())),
        "expected a single lowercase lab label in .test"
    );
    let mut packet = Packet::new_query(id);
    packet.questions.push(Question::new(
        Name::new(name)?,
        TYPE::A.into(),
        CLASS::IN.into(),
        false,
    ));
    Ok(packet.build_bytes_vec()?)
}

pub fn respond(request: &[u8], zone: &Zone) -> Result<Vec<u8>> {
    let q = Packet::parse(request)?;
    ensure!(
        !q.has_flags(PacketFlag::RESPONSE) && q.questions.len() == 1 && q.answers.is_empty(),
        "expected one DNS question"
    );
    let question = &q.questions[0];
    ensure!(
        question.qtype == TYPE::A.into() && question.qclass == CLASS::IN.into(),
        "only IN A queries are supported"
    );
    let name = question.qname.clone();
    let mut reply = q.into_reply();
    reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);
    if let Some(&ip) = zone.get(&name.to_string()) {
        // No caching between experiments.
        reply
            .answers
            .push(ResourceRecord::new(name, CLASS::IN, 0, RData::A(ip.into())));
    } else {
        *reply.rcode_mut() = RCODE::NameError;
    }
    Ok(reply.build_bytes_vec()?)
}

pub fn answer(query: &[u8], reply: &[u8], zone: &Zone) -> Result<Option<Ipv4Addr>> {
    let q = Packet::parse(query)?;
    let r = Packet::parse(reply)?;
    ensure!(
        q.questions.len() == 1
            && r.has_flags(PacketFlag::RESPONSE | PacketFlag::AUTHORITATIVE_ANSWER)
            && r.id() == q.id()
            && r.questions.len() == 1
            && r.questions[0].qname == q.questions[0].qname
            && r.questions[0].qtype == q.questions[0].qtype
            && r.questions[0].qclass == q.questions[0].qclass
            && r.questions[0].unicast_response == q.questions[0].unicast_response,
        "DNS response does not match request"
    );
    let name = &q.questions[0].qname;
    let expected = zone.get(&name.to_string());
    if expected.is_none() && r.rcode() == RCODE::NameError && r.answers.is_empty() {
        return Ok(None);
    }
    ensure!(
        r.rcode() == RCODE::NoError && r.answers.len() == 1,
        "expected a single DNS answer"
    );
    let record = &r.answers[0];
    let RData::A(data) = &record.rdata else {
        anyhow::bail!("expected A record")
    };
    let received = Ipv4Addr::from(data.address);
    ensure!(
        record.class == CLASS::IN && record.name == *name && expected == Some(&received),
        "wrong DNS mapping"
    );
    Ok(Some(received))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bytes_match_the_dns_wire_format_and_replies_bind_to_query() {
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let zone = Zone::from([("h2.test".into(), ip)]);
        let q = query("h2.test", 1).unwrap();
        assert_eq!(
            q,
            b"\0\x01\0\0\0\x01\0\0\0\0\0\0\x02h2\x04test\0\0\x01\0\x01"
        );
        let a = respond(&q, &zone).unwrap();
        assert_eq!(answer(&q, &a, &zone).unwrap(), Some(ip));
        for i in 0..q.len() {
            assert!(respond(&q[..i], &zone).is_err());
        }
        for i in 0..a.len() {
            assert!(answer(&q, &a[..i], &zone).is_err());
        }
        assert!(answer(&q, &a, &Zone::new()).is_err());
        assert!(answer(&query("h2.test", 2).unwrap(), &a, &zone).is_err());
        let missing = query("h9.test", 1).unwrap();
        assert!(answer(&missing, &a, &zone).is_err());
        assert_eq!(
            answer(&missing, &respond(&missing, &zone).unwrap(), &zone).unwrap(),
            None
        );
        for name in [
            "",
            "h2.invalid",
            "test",
            ".test",
            "a.b.test",
            "h2.test\n",
            &format!("{}.test", "a".repeat(64)),
        ] {
            assert!(query(name, 1).is_err());
        }
    }
}
