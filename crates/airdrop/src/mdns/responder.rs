//! Select DNS-SD answers independently of packet layout and transport.
use super::dns::*;
use super::{PORT, SERVICE};
use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Instant, Duration};

const HOST_TTL: u32 = 120;
const OTHER_TTL: u32 = 4500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Shape {
    Standard,
    V1,
    Zeroconf,
}

impl Shape {
    pub fn configured() -> Self {
        match crate::util::env("AIRDROP_MDNS_SHAPE").as_deref() {
            Some("v1") => Self::V1,
            Some("zeroconf") => Self::Zeroconf,
            _ => Self::Standard,
        }
    }
}

pub(super) struct Ours {
    shape: Shape,
    records: Vec<Record>,
    last_multicast: Vec<Option<Instant>>,
}

fn nsec(types: &[u16]) -> Data {
    // RFC 6762 §6.1: one window, high bit first, no bit for synthesized NSEC.
    let len = usize::from(types.iter().max().unwrap() / 8 + 1);
    let mut map = vec![0; len + 2];
    map[1] = len as u8;
    for t in types {
        map[2 + usize::from(t / 8)] |= 0x80 >> (t % 8);
    }
    Data::Nsec(map)
}

impl Ours {
    pub fn new(id: &str, port: u16, address: Ipv6Addr, flags: u64, shape: Shape) -> Self {
        let id = id.to_ascii_lowercase();
        let instance = format!("{id}.{SERVICE}");
        let host = format!("{id}.local");
        let flags = format!("flags={flags}");
        let mut txt = vec![flags.len() as u8];
        txt.extend(flags.as_bytes());
        let mut records = vec![];
        let mut add = |name: &str, kind, ttl, data| {
            let class = if kind == T_PTR { CLASS_IN } else { CLASS_IN | HIGH_BIT };
            records.push(Record { name: name.to_owned(), kind, class, ttl, data });
        };
        add(SERVICE, T_PTR, OTHER_TTL, Data::Ptr(instance.clone()));
        add(&instance, T_SRV, HOST_TTL, Data::Srv { priority: 0, weight: 0, port, target: host.clone() });
        add(&instance, T_TXT, OTHER_TTL, Data::Txt(txt));
        add(&host, T_AAAA, HOST_TTL, Data::Aaaa(address));
        if shape != Shape::V1 {
            add(&host, T_NSEC, HOST_TTL, nsec(&[T_AAAA]));
            add(&instance, T_NSEC, HOST_TTL, nsec(&[T_TXT, T_SRV]));
        }
        Self { shape, last_multicast: vec![None; records.len()], records }
    }

    fn instance(&self) -> &str {
        &self.records[1].name
    }

    fn host(&self) -> &str {
        &self.records[3].name
    }

    pub fn probe(&self, qu: bool) -> Vec<u8> {
        let mut p = Packet::new(0, 0, true);
        for name in [self.instance(), self.host()] {
            p.question(name, T_ANY, if qu { HIGH_BIT | CLASS_IN } else { CLASS_IN });
        }
        let mut count = 0;
        for r in &self.records {
            if !matches!(r.kind, T_PTR | T_NSEC) {
                p.record(r, CLASS_IN, r.ttl, false);
                count += 1;
            }
        }
        p.finish([2, 0, count, 0])
    }

    pub fn conflict(&self, m: &Message) -> bool {
        for name in [self.instance(), self.host()] {
            let owned = |r: &&Record| r.name == name && r.class & !HIGH_BIT == CLASS_IN && r.ttl != 0;
            if m.response() {
                if m.records().any(|r| owned(&r)) {
                    return true;
                }
            } else if m.questions.iter().any(|q| q.kind == T_ANY && q.name.eq_ignore_ascii_case(name)) {
                let keys = |records: &[Record]| {
                    let mut keys: Vec<_> = records.iter().filter(owned).filter(|r| r.kind != T_NSEC).map(Record::probe_key).collect();
                    keys.sort_unstable();
                    keys
                };
                if keys(&m.authority) > keys(&self.records) {
                    return true;
                }
            }
        }
        false
    }

    fn matches(&self, q: &Question, r: &Record) -> bool {
        if !matches!(q.class & !HIGH_BIT, CLASS_IN | 255) || !q.name.eq_ignore_ascii_case(&r.name) {
            return false;
        }
        if q.kind == T_ANY {
            return r.kind != T_NSEC;
        }
        if q.kind == r.kind {
            return true;
        }
        if self.shape == Shape::V1 {
            return q.kind == 1 && r.kind == T_AAAA;
        }
        // Only the two unique names have negative answers. Never assert that
        // another type doesn't exist at the shared service name.
        r.kind == T_NSEC && !self.records.iter().any(|other| other.name == r.name && other.kind == q.kind)
    }

    fn related(&self, answer: &Record, r: &Record) -> bool {
        if self.shape == Shape::V1 {
            return r.kind != T_PTR;
        }
        match answer.kind {
            T_PTR => self.shape != Shape::Zeroconf || r.kind != T_NSEC || r.name == self.host(),
            T_SRV => r.name == self.host() || r.kind == T_NSEC,
            T_TXT | T_AAAA => r.kind == T_NSEC && r.name == answer.name,
            _ => false,
        }
    }

    fn response(&self, answers: &[&Record], additional: &[&Record], legacy: Option<&Message>, goodbye: bool) -> Vec<u8> {
        let mut packet = Packet::new(legacy.map_or(0, |m| m.id), RESPONSE, self.shape != Shape::V1);
        let questions = legacy.map_or(&[][..], |m| &m.questions[..]);
        for q in questions {
            packet.question(&q.name, q.kind, q.class);
        }
        for r in answers.iter().chain(additional) {
            let (class, ttl) = if legacy.is_some() { (CLASS_IN, 10) } else { (r.class, if goodbye { 0 } else { r.ttl }) };
            packet.record(r, class, ttl, legacy.is_some());
        }
        packet.finish([questions.len(), answers.len(), 0, additional.len()])
    }

    pub fn announcement(&self, goodbye: bool) -> Vec<u8> {
        let records: Vec<_> = self.records.iter().filter(|r| self.shape != Shape::Zeroconf || r.kind != T_NSEC || r.name == self.host()).collect();
        let split = if goodbye || self.shape == Shape::Zeroconf { records.len() } else { 1 };
        self.response(&records[..split], &records[split..], None, goodbye)
    }

    pub fn announced(&mut self, now: Instant) {
        for (i, r) in self.records.iter().enumerate() {
            if self.shape != Shape::Zeroconf || r.kind != T_NSEC || r.name == self.host() {
                self.last_multicast[i] = Some(now);
            }
        }
    }

    pub fn interested(&self, m: &Message) -> bool {
        m.questions.iter().any(|q| self.records.iter().any(|r| self.matches(q, r)))
    }

    pub fn merge_known(&self, m: &mut Message, more: &[Record]) {
        for known in more {
            if self.records.iter().any(|r| known.same(r) && known.ttl >= r.ttl / 2) && !m.answers.iter().any(|r| known.same(r) && r.ttl >= known.ttl) {
                m.answers.retain(|r| !r.same(known));
                m.answers.push(known.clone());
            }
        }
    }

    /// Separate QM and QU answers. A QM question wins for records requested both ways.
    /// Only the Answer section is a known-answer list, never a probe's Authority.
    pub fn replies(&mut self, m: &Message, from: SocketAddr, group: SocketAddr) -> Vec<(SocketAddr, Vec<u8>)> {
        let legacy = from.port() != PORT;
        let mut multicast = vec![];
        let mut unicast = vec![];
        let fresh = |r: &Record| !legacy && m.answers.iter().any(|known| known.same(r) && known.ttl >= r.ttl / 2);
        let now = Instant::now();
        let probe = !m.authority.is_empty();
        let recent = |i: usize, interval: u64| self.last_multicast[i].is_some_and(|t| now.duration_since(t) < Duration::from_secs(interval));
        for (i, r) in self.records.iter().enumerate() {
            if fresh(r) {
                continue;
            }
            let mut qu = false;
            let mut qm = false;
            for q in &m.questions {
                if self.matches(q, r) {
                    if q.class & HIGH_BIT != 0 {
                        qu = true;
                    } else {
                        qm = true;
                    }
                }
            }
            // RFC 6762 §§5.4, 6. Refresh stale multicast caches, except
            // that a QU probe always gets an immediate unicast defense.
            let stale = self.last_multicast[i].is_some() && !recent(i, u64::from(r.ttl / 4));
            if !legacy && (qm || (qu && stale && !probe)) {
                if probe || !recent(i, 1) {
                    multicast.push(r);
                }
            } else if qu || qm {
                unicast.push(r);
            }
        }
        let mut replies = vec![];
        let mut sent = vec![];
        for (dest, mut answers) in [(group, multicast), (from, unicast)] {
            if answers.is_empty() {
                continue;
            }
            let mut extras: Vec<_> = self
                .records
                .iter()
                .enumerate()
                .filter_map(|(i, r)| {
                    if dest == group && !probe && recent(i, 1) {
                        return None;
                    }
                    (!fresh(r) && !answers.iter().any(|a| a.same(r)) && answers.iter().any(|a| self.related(a, r))).then_some(r)
                })
                .collect();
            if self.shape == Shape::Zeroconf && answers.iter().any(|a| a.kind == T_PTR) {
                answers.append(&mut extras);
            }
            if dest == group {
                sent.extend(answers.iter().chain(&extras).copied());
            }
            replies.push((dest, self.response(&answers, &extras, legacy.then_some(m), false)));
        }
        for (i, r) in self.records.iter().enumerate() {
            if sent.iter().any(|a| a.same(r)) {
                self.last_multicast[i] = Some(now);
            }
        }
        replies
    }
}
