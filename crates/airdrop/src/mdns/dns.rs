//! The subset of DNS used on the link. Offsets are relative to the start of the
//! header, including names inside RDATA and the Authority section of probes.
use std::collections::HashMap;
use std::net::Ipv6Addr;

pub(super) const T_PTR: u16 = 12;
pub(super) const T_TXT: u16 = 16;
pub(super) const T_AAAA: u16 = 28;
pub(super) const T_SRV: u16 = 33;
pub(super) const T_NSEC: u16 = 47;
pub(super) const T_ANY: u16 = 255;
pub(super) const CLASS_IN: u16 = 1;
pub(super) const HIGH_BIT: u16 = 0x8000; // cache flush in records, QU in questions
pub(super) const RESPONSE: u16 = 0x8400; // QR + AA

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Data {
    Ptr(String),
    Srv { priority: u16, weight: u16, port: u16, target: String },
    Aaaa(Ipv6Addr),
    Txt(Vec<u8>), // byte-exact for known-answer matching
    Nsec(Vec<u8>),
    Other(Vec<u8>),
}

#[derive(Clone, Debug)]
pub(super) struct Record {
    pub name: String,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Data,
}

impl Record {
    /// RFC 6762 §8.2 compares uncompressed, canonical RDATA, without TTL or RDLENGTH.
    pub fn probe_key(&self) -> (u16, u16, Vec<u8>) {
        let mut p = Packet::new(0, 0, false);
        p.rdata(self, false);
        (self.class & !HIGH_BIT, self.kind, p.bytes.split_off(12))
    }

    pub fn same(&self, other: &Self) -> bool {
        self.kind == other.kind && self.class & !HIGH_BIT == other.class & !HIGH_BIT && self.name == other.name && self.data == other.data
    }
}

#[derive(Debug)]
pub(super) struct Question {
    pub name: String,
    pub kind: u16,
    pub class: u16,
}

#[derive(Debug, Default)]
pub(super) struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn response(&self) -> bool {
        self.flags & HIGH_BIT != 0
    }

    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers.iter().chain(&self.authority).chain(&self.additional)
    }
}

pub(super) struct Packet {
    bytes: Vec<u8>,
    suffixes: Option<HashMap<String, u16>>,
}

impl Packet {
    pub fn new(id: u16, flags: u16, compress: bool) -> Self {
        let mut bytes = vec![0; 12];
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        bytes[2..4].copy_from_slice(&flags.to_be_bytes());
        Self { bytes, suffixes: compress.then(HashMap::new) }
    }

    fn word(&mut self, value: u16) {
        self.bytes.extend(value.to_be_bytes());
    }

    fn name(&mut self, mut name: &str) {
        while !name.is_empty() {
            if let Some(table) = &mut self.suffixes {
                if let Some(&offset) = table.get(name) {
                    self.word(0xc000 | offset);
                    return;
                }
                if self.bytes.len() < 0x4000 {
                    table.insert(name.to_owned(), self.bytes.len() as u16);
                }
            }
            let (label, rest) = name.split_once('.').unwrap_or((name, ""));
            let label = label.replace("\\046", ".").replace("\\092", "\\");
            self.bytes.push(label.len() as u8);
            self.bytes.extend(label.as_bytes());
            name = rest;
        }
        self.bytes.push(0);
    }

    pub fn question(&mut self, name: &str, kind: u16, class: u16) {
        self.name(name);
        self.word(kind);
        self.word(class);
    }

    fn rdata(&mut self, r: &Record, legacy: bool) {
        match &r.data {
            Data::Ptr(name) => self.name(name),
            Data::Srv { priority, weight, port, target } => {
                self.word(*priority);
                self.word(*weight);
                self.word(*port);
                // RFC 6762 §18.14 exempts legacy unicast SRV targets from compression.
                if legacy {
                    let table = self.suffixes.take();
                    self.name(target);
                    self.suffixes = table;
                } else {
                    self.name(target);
                }
            }
            Data::Aaaa(ip) => self.bytes.extend(ip.octets()),
            Data::Nsec(bitmap) => {
                self.name(&r.name);
                self.bytes.extend(bitmap);
            }
            Data::Txt(bytes) | Data::Other(bytes) => self.bytes.extend(bytes),
        }
    }

    pub fn record(&mut self, r: &Record, class: u16, ttl: u32, legacy: bool) {
        self.name(&r.name);
        self.word(r.kind);
        self.word(class);
        self.bytes.extend(ttl.to_be_bytes());
        let p = self.bytes.len();
        self.word(0);
        self.rdata(r, legacy);
        let len = (self.bytes.len() - p - 2) as u16;
        self.bytes[p..p + 2].copy_from_slice(&len.to_be_bytes());
    }

    pub fn finish(mut self, counts: [usize; 4]) -> Vec<u8> {
        for (field, count) in self.bytes[4..12].as_chunks_mut::<2>().0.iter_mut().zip(counts) {
            field.copy_from_slice(&(count as u16).to_be_bytes());
        }
        self.bytes
    }
}

fn word(msg: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes(msg.get(p..p + 2)?.try_into().ok()?))
}

/// Only backward pointers to earlier names. Bound expanded length as well as hops.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut limit = pos;
    let mut expanded = 1;
    for _ in 0..128 {
        let len = usize::from(*msg.get(pos)?);
        match len {
            0 => return Some((name, end.unwrap_or(pos + 1))),
            1..=63 => {
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                // Do not turn a dot in one label into two different DNS labels
                // when the browser asks a follow-up question.
                name.push_str(&std::str::from_utf8(label).ok()?.replace('\\', "\\092").replace('.', "\\046"));
                expanded += len + 1;
                if expanded > 255 {
                    return None;
                }
                pos += 1 + len;
            }
            192.. => {
                let ptr = usize::from(word(msg, pos)? & 0x3fff);
                if !(12..limit).contains(&ptr) {
                    return None;
                }
                end.get_or_insert(pos + 2);
                limit = ptr;
                pos = ptr;
            }
            _ => return None,
        }
    }
    None
}

fn record(msg: &[u8], pos: &mut usize) -> Option<Record> {
    let (name, p) = read_name(msg, *pos)?;
    let kind = word(msg, p)?;
    let class = word(msg, p + 2)?;
    let ttl = u32::from_be_bytes(msg.get(p + 4..p + 8)?.try_into().ok()?);
    let start = p + 10;
    *pos = start + usize::from(word(msg, p + 8)?);
    let bytes = msg.get(start..*pos)?;
    let target = |offset| {
        let (name, end) = read_name(msg, offset)?;
        (end == *pos).then(|| name.to_ascii_lowercase())
    };
    let data = match kind {
        T_PTR => Data::Ptr(target(start)?),
        T_SRV => Data::Srv { priority: word(bytes, 0)?, weight: word(bytes, 2)?, port: word(bytes, 4)?, target: target(start + 6)? },
        T_AAAA => Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
        T_TXT => Data::Txt(bytes.to_vec()),
        T_NSEC => {
            // RFC 6762 §6.1: ignore an unsupported NSEC, not its whole packet.
            match read_name(msg, start) {
                Some((_, end)) if end <= *pos => Data::Nsec(msg[end..*pos].to_vec()),
                _ => Data::Other(bytes.to_vec()),
            }
        }
        _ => Data::Other(bytes.to_vec()),
    };
    Some(Record { name: name.to_ascii_lowercase(), kind, class, ttl, data })
}

pub(super) fn parse(msg: &[u8]) -> Option<Message> {
    let mut m = Message { id: word(msg, 0)?, flags: word(msg, 2)?, ..Default::default() };
    if m.flags & 0x780f != 0 {
        return None;
    } // unsupported opcode or rcode
    let mut pos = 12;
    for _ in 0..word(msg, 4)? {
        let (name, p) = read_name(msg, pos)?;
        m.questions.push(Question { name, kind: word(msg, p)?, class: word(msg, p + 2)? });
        pos = p + 4;
    }
    for (offset, section) in [(6, &mut m.answers), (8, &mut m.authority), (10, &mut m.additional)] {
        for _ in 0..word(msg, offset)? {
            section.push(record(msg, &mut pos)?);
        }
    }
    Some(m)
}
