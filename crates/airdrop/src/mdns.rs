//! mDNS for `_airdrop._tcp`, pinned to the AWDL interface over IPv6: a small responder
//! (our PTR/SRV/TXT/AAAA) and a browser, written on DNS bytes directly.
//!
//! The socket is bound to `[ff02::fb%awdl0]:5353`, which ties it to awdl0 without root.
mod dns;
mod responder;

use dns::*;
use responder::{Ours, Shape};

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const PORT: u16 = 5353;
const SERVICE: &str = "_airdrop._tcp.local";

fn txt_items(mut bytes: &[u8]) -> Vec<(String, String)> {
    let mut items = vec![];
    while let Some((&len, rest)) = bytes.split_first() {
        let Some((item, tail)) = rest.split_at_checked(len as usize) else { break };
        let text = String::from_utf8_lossy(item);
        let (key, value) = text.split_once('=').unwrap_or((&text, ""));
        if !key.is_empty() {
            items.push((key.to_owned(), value.to_owned()));
        }
        bytes = tail;
    }
    items
}

/// A resolved receiver.
#[derive(Debug, Clone)]
pub struct Found {
    pub name: String,
    pub addr: Ipv6Addr,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

#[derive(Default)]
struct Instance {
    srv: Option<(u16, String)>,
    txt: Vec<(String, String)>,
}

struct Browse {
    tx: mpsc::Sender<Found>,
    ignore: String,
    instances: HashMap<String, Instance>,
    hosts: HashMap<String, Vec<Ipv6Addr>>,
    reported: HashSet<String>,
}

/// Most service instances and host names a browse keeps. Anything on the link can announce
/// records and none of them expire here, and every unresolved instance is asked about again
/// in each query: without a bound a noisy or hostile neighbour grows both without end.
const MAX_BROWSE: usize = 256;
/// Most addresses kept per host name.
const MAX_ADDRS: usize = 8;

impl Browse {
    fn learn(&mut self, message: &Message) {
        for r in message.records().filter(|r| r.class & !HIGH_BIT == CLASS_IN && r.ttl != 0) {
            match &r.data {
                Data::Ptr(target) if r.name == SERVICE && r.ttl > 0 => {
                    let t = target.to_ascii_lowercase();
                    if !t.starts_with(&self.ignore) && (self.instances.len() < MAX_BROWSE || self.instances.contains_key(&t)) {
                        self.instances.entry(t).or_default();
                    }
                }
                Data::Srv { port, target, .. } => {
                    if let Some(i) = self.instances.get_mut(&r.name) {
                        i.srv = Some((*port, target.to_ascii_lowercase()));
                    } else if r.name.ends_with(SERVICE) && !r.name.starts_with(&self.ignore) && self.instances.len() < MAX_BROWSE {
                        self.instances.insert(r.name.clone(), Instance { srv: Some((*port, target.to_ascii_lowercase())), txt: vec![] });
                    }
                }
                Data::Txt(items) => {
                    if let Some(i) = self.instances.get_mut(&r.name) {
                        i.txt = txt_items(items);
                    }
                }
                Data::Aaaa(a) => {
                    if self.hosts.len() >= MAX_BROWSE && !self.hosts.contains_key(&r.name) {
                        continue;
                    }
                    let list = self.hosts.entry(r.name.clone()).or_default();
                    if !list.contains(a) && list.len() < MAX_ADDRS {
                        list.push(*a);
                    }
                }
                _ => {}
            }
        }
        for (name, inst) in &self.instances {
            let Some((port, target)) = &inst.srv else { continue };
            let Some(addrs) = self.hosts.get(target) else { continue };
            if self.reported.contains(name) {
                continue;
            }
            // Only a link-local address: a receiver on awdl0 is reached there. Anything else
            // a record names would send our requests to some other host.
            let addr = addrs.iter().find(|a| a.segments()[0] & 0xffc0 == 0xfe80);
            if let Some(&addr) = addr {
                self.reported.insert(name.clone());
                let _ = self.tx.try_send(Found { name: name.clone(), addr, port: *port, txt: inst.txt.clone() });
            }
        }
    }

    /// Questions for what is still missing: the service, and each unresolved instance.
    fn questions(&self) -> Vec<(String, u16)> {
        let mut q = vec![(SERVICE.to_string(), T_PTR)];
        for (name, inst) in &self.instances {
            if self.reported.contains(name) {
                continue;
            }
            match &inst.srv {
                None => q.push((name.clone(), T_ANY)),
                Some((_, target)) => q.push((target.clone(), T_AAAA)),
            }
        }
        q
    }
}

#[derive(Default)]
struct State {
    probing: Option<Ours>,
    ours: Option<Ours>,
    browse: Option<Browse>,
}

impl State {
    fn announced(&mut self) {
        if let Some(ours) = &mut self.ours {
            ours.announced(std::time::Instant::now());
        }
    }

    fn check_probe(&mut self, m: &Message) {
        if self.probing.as_ref().is_some_and(|ours| ours.conflict(m)) {
            self.probing = None;
        }
    }
}

fn jitter(min: u64, max: u64) -> Duration {
    Duration::from_millis(min + u64::from(crate::util::random_bytes::<1>()[0]) * (max - min + 1) / 256)
}

/// `v1` is the default: the timing every on-air session since the Rust rewrite ran with. `rfc`
/// (probing, then RFC 6762 §8.3 announcements) and `zeroconf` are the D-9 alternatives, untested
/// on air; make one the default only after D-9 shows it discovers at least as well. The
/// historical profiles begin immediately, since a probe delay would change the share-sheet
/// timing being compared.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cadence {
    Rfc,
    V1,
    Zeroconf,
}

impl Cadence {
    fn configured() -> Self {
        match crate::util::env("AIRDROP_MDNS_CADENCE").as_deref() {
            Some("rfc") => Self::Rfc,
            Some("zeroconf") => Self::Zeroconf,
            _ => Self::V1,
        }
    }

    /// Intervals following the initial announcement. RFC 6762 §8.3 doubles
    /// the spacing, then stops unsolicited traffic until a record changes.
    fn intervals(self) -> impl Iterator<Item = Duration> {
        let burst = match self {
            Self::Rfc => vec![1000, 2000],
            Self::V1 => vec![300; 40],
            Self::Zeroconf => vec![100; 120],
        };
        burst.into_iter().chain([3000, 225, 225].into_iter().cycle().take_while(move |_| self != Self::Rfc)).map(Duration::from_millis)
    }
}

fn udp_socket() -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.set_only_v6(true)?;
    s.set_nonblocking(true)?;
    s.set_unicast_hops_v6(255)?;
    Ok(s)
}

pub struct Mdns {
    sock: Arc<UdpSocket>,
    dest: SocketAddr,
    state: Arc<Mutex<State>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Mdns {
    pub fn open(iface: &str) -> io::Result<Self> {
        let name = std::ffi::CString::new(iface).map_err(io::Error::other)?;
        // SAFETY: if_nametoindex reads a NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::other(format!("{iface}: no such interface")));
        }
        let s = udp_socket()?;
        s.set_multicast_if_v6(index)?;
        s.set_multicast_hops_v6(255)?;
        s.set_multicast_loop_v6(false)?;
        s.join_multicast_v6(&GROUP, index)?;
        let dest = SocketAddr::V6(SocketAddrV6::new(GROUP, PORT, 0, index));
        s.bind(&dest.into())?; // the scope binds the socket to the interface
        let sock = Arc::new(UdpSocket::from_std(s.into())?);
        let state = Arc::new(Mutex::new(State::default()));
        let receiver = tokio::spawn(receive(sock.clone(), dest, state.clone()));
        Ok(Self { sock, dest, state, tasks: vec![receiver] })
    }

    /// Probe both unique names before publishing. Use an address-bound socket
    /// for QU defenses: the multicast socket only receives group traffic.
    async fn probe(&self, ours: Ours, address: Ipv6Addr) -> Option<Ours> {
        let unicast = (|| -> io::Result<_> {
            let socket = udp_socket()?;
            let SocketAddr::V6(group) = self.dest else { unreachable!() };
            socket.bind(&SocketAddrV6::new(address, PORT, 0, group.scope_id()).into())?;
            UdpSocket::from_std(socket.into())
        })()
        .ok();
        let packet = ours.probe(unicast.is_some());
        tokio::time::sleep(jitter(0, 250)).await;
        self.state.lock().expect("not poisoned").probing = Some(ours);
        let mut buf = [0u8; 9000];
        for _ in 0..3 {
            let _ = self.sock.send_to(&packet, self.dest).await;
            let wait = tokio::time::sleep(Duration::from_millis(250));
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    () = &mut wait => break,
                    result = async { unicast.as_ref().expect("guarded").recv_from(&mut buf).await }, if unicast.is_some() => {
                        let Ok((n,from)) = result else { break };
                        if from.port() == PORT && let Some(m) = parse(&buf[..n]) {
                            self.state.lock().expect("not poisoned").check_probe(&m);
                        }
                    }
                }
            }
            self.state.lock().expect("not poisoned").probing.as_ref()?;
        }
        self.state.lock().expect("not poisoned").probing.take()
    }

    pub async fn register(&mut self, service_id: &str, port: u16, address: Ipv6Addr, flags: u64) {
        let cadence = Cadence::configured();
        let shape = Shape::configured();
        let mut id = service_id.to_owned();
        if id.is_empty() || id.len() > 63 || id.contains(['.', '\\']) {
            id = crate::util::hex(&crate::util::random_bytes::<6>());
        }
        let mut attempts = 0;
        let ours = loop {
            let candidate = Ours::new(&id, port, address, flags, shape);
            if cadence != Cadence::Rfc {
                break candidate;
            }
            if let Some(ours) = self.probe(candidate, address).await {
                break ours;
            }
            // Bound the delay even if a peer contests every name. Direct
            // Discover still works when we cannot advertise on this link.
            attempts += 1;
            if attempts == 3 {
                crate::events::emit("warning", serde_json::json!({"message":"mDNS name conflicts prevented advertising"}));
                eprintln!("mDNS name conflicts prevented advertising.");
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            id = crate::util::hex(&crate::util::random_bytes::<6>());
        };
        let packet = ours.announcement(false);
        self.state.lock().expect("not poisoned").ours = Some(ours);
        if self.sock.send_to(&packet, self.dest).await.is_ok() {
            self.state.lock().expect("not poisoned").announced();
        }
        let (sock, dest, state) = (self.sock.clone(), self.dest, self.state.clone());
        self.tasks.push(tokio::spawn(async move {
            for delay in cadence.intervals() {
                tokio::time::sleep(delay).await;
                if sock.send_to(&packet, dest).await.is_ok() {
                    state.lock().expect("not poisoned").announced();
                }
            }
        }));
    }

    /// Look for receivers; each resolved one arrives once on the returned channel.
    pub fn browse(&mut self, ignore_id: &str) -> mpsc::Receiver<Found> {
        let (tx, rx) = mpsc::channel(64);
        self.state.lock().expect("not poisoned").browse = Some(Browse {
            tx,
            ignore: format!("{}.", ignore_id.to_ascii_lowercase()),
            instances: HashMap::new(),
            hosts: HashMap::new(),
            reported: HashSet::new(),
        });
        let (sock, dest, state) = (self.sock.clone(), self.dest, self.state.clone());
        self.tasks.push(tokio::spawn(async move {
            for wait in [0u64, 1, 1, 2].into_iter().chain(std::iter::repeat(3)) {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                let questions = state.lock().expect("not poisoned").browse.as_ref().map(Browse::questions).unwrap_or_default();
                let mut q = Packet::new(0, 0, true);
                for (name, t) in &questions {
                    q.question(name, *t, CLASS_IN);
                }
                let q = q.finish([questions.len(), 0, 0, 0]);
                let _ = sock.send_to(&q, dest).await;
            }
        }));
        rx
    }

    /// Stop announcing and say goodbye (our records with TTL 0).
    pub async fn close(mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let goodbye = self.state.lock().expect("not poisoned").ours.as_ref().map(|o| o.announcement(true));
        if let Some(p) = goodbye {
            let _ = self.sock.send_to(&p, self.dest).await;
        }
    }
}

impl Drop for Mdns {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// A truncated query can be followed by answer-only packets. Keep only
/// suppression records we actually publish and bound outstanding senders.
struct Pending {
    from: SocketAddr,
    query: Message,
    due: tokio::time::Instant,
}

fn schedule(ours: &Ours, pending: &mut Vec<Pending>, from: SocketAddr, msg: Message) {
    const TC: u16 = 0x0200;
    let now = tokio::time::Instant::now();
    if msg.questions.is_empty() {
        for p in pending.iter_mut().filter(|p| p.from == from && p.query.flags & TC != 0) {
            ours.merge_known(&mut p.query, &msg.answers);
            if msg.flags & TC != 0 {
                p.due = now + jitter(400, 500);
            }
        }
        return;
    }
    if pending.len() >= 64 || !ours.interested(&msg) {
        return;
    }
    let delay = if msg.flags & TC != 0 && from.port() == PORT {
        jitter(400, 500)
    } else if msg.authority.is_empty() && (msg.questions.len() > 1 || msg.questions.iter().any(|q| q.name.eq_ignore_ascii_case(SERVICE))) {
        jitter(20, 120)
    } else {
        Duration::ZERO
    };
    pending.push(Pending { from, query: msg, due: now + delay });
}

async fn receive(sock: Arc<UdpSocket>, dest: SocketAddr, state: Arc<Mutex<State>>) {
    let mut buf = vec![0u8; 9000];
    let mut pending = Vec::<Pending>::new();
    loop {
        let next = pending.iter().enumerate().min_by_key(|(_, p)| p.due).map(|(i, p)| (i, p.due));
        tokio::select! {
            biased;
            () = async { tokio::time::sleep_until(next.expect("guarded").1).await }, if next.is_some() => {
                let p = pending.swap_remove(next.expect("guarded").0);
                let replies = {
                    let mut st = state.lock().expect("not poisoned");
                    let Some(ours) = &mut st.ours else {continue};
                    ours.replies(&p.query,p.from,dest)
                };
                for (addr,packet) in replies {
                    let _ = sock.send_to(&packet,addr).await;
                }
            }
            received = sock.recv_from(&mut buf) => {
                let Ok((n,from)) = received else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                // Never direct a unicast response off the AWDL link.
                if !matches!(from,SocketAddr::V6(addr) if addr.ip().is_unicast_link_local()) {continue;}
                let Some(msg) = parse(&buf[..n]) else {continue};
                if msg.response() && from.port() != PORT {continue;}
                let mut st = state.lock().expect("not poisoned");
                st.check_probe(&msg);
                if msg.response() {
                    if let Some(b) = st.browse.as_mut() { b.learn(&msg); }
                } else if let Some(ours) = &st.ours {
                    schedule(ours,&mut pending,from,msg);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
