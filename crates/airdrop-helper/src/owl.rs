//! OWL (the AWDL daemon, C, with our patch): find it, turn a session's facts into its command
//! line, spawn it and supervise it. Every tuning is kept here, option by option, with the
//! measurement that justified it. `command_line` does no I/O: what it decides from is in
//! `Launch`, and `airdrop-helper plan` prints its answer without touching the system.

use crate::args::{Seccomp, Up};
use crate::out::log;
use crate::radio::AWDL_IFACE;
use crate::sys;
use airdrop_link::driver::Stations;
use airdrop_link::OWL_PATHS;
use serde::Serialize;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

pub const OWL_LOG: &str = "/run/airdrop-owl.log";
/// iPhones leave our channel for 10-14 s at a time (measured): keep them as peers
/// (and their neighbor entry) across such gaps.
const PEER_TIMEOUT_MS: u32 = 10_000;
/// The A-MPDU length exponent OWL claims in its VHT caps when not told (`-E`, 2026-11-30), and
/// what an OWL without `-E` claims.
const VHT_AMPDU_EXP_DEFAULT: u32 = 7;
const VHT_AMPDU_EXP_OLD: u32 = 3;

/// Who OWL runs as (docs/OWL-SECURITY.md): a system account of its own (group of the same
/// name, no home, no shell; packaging/airdrop-owl.sysusers) that owns nothing, with the two
/// capabilities its initialisation needs (the monitor socket, awdl0 and its addresses). Its own
/// uid means no other daemon's account can signal or ptrace it.
pub const OWL_USER: &str = "airdrop-owl";
/// Where installs from before `airdrop-owl` existed (and builds run from the tree) fall back to.
const OWL_USER_SHARED: &str = "nobody";
/// The usual id of `nobody`, if the user database has neither.
const OWL_USER_FALLBACK: u32 = 65534;
const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
/// OWL holds about ten descriptors once running (tests/owl/trace.sh runs it under this limit).
const OWL_MAX_FILES: u64 = 64;
/// Its log lives in /run (memory): `-v` writes megabytes, a flood of frames from a stranger
/// should not write gigabytes.
const OWL_LOG_MAX: u64 = 256 << 20;

/// The first root-owned, not group/world-writable OWL: root runs it.
pub fn find() -> Option<String> {
    OWL_PATHS.iter().find(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o111 != 0)).map(|p| (*p).to_string())
}

pub struct Binary {
    pub path: String,
    contents: Vec<u8>,
}

impl Binary {
    pub fn open(path: String) -> std::io::Result<Self> {
        Ok(Self { contents: std::fs::read(&path)?, path })
    }

    /// Our OWL patch adds options one at a time; an older build exits on unknown
    /// ones, so look for each option's own usage string.
    pub fn has(&self, usage: &[u8]) -> bool {
        self.contents.windows(usage.len()).any(|w| w == usage)
    }

    /// The A-MPDU length exponent this OWL claims in its VHT caps for `args`, so the GO's
    /// beacon can claim the same.
    pub fn vht_ampdu_exp(&self, args: &Up) -> u32 {
        if self.has(b"-E wants 0..7") { args.vht_ampdu_exp.unwrap_or(VHT_AMPDU_EXP_DEFAULT) } else { VHT_AMPDU_EXP_OLD }
    }
}

/// The account OWL runs as unless `--owl-root`, and what to say about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwlUser {
    pub name: &'static str,
    pub uid: u32,
    pub gid: u32,
    /// Set when it is not `airdrop-owl`.
    pub warning: Option<String>,
}

impl OwlUser {
    /// From the user database.
    pub fn lookup() -> Self {
        Self::choose(sys::user_ids)
    }

    /// `airdrop-owl`; else `nobody` as before it existed, with a warning; else 65534. Never root:
    /// an entry with uid or gid 0 counts as missing, whatever `lookup` says.
    pub fn choose(lookup: impl Fn(&str) -> Option<(u32, u32)>) -> Self {
        let ids = |name| lookup(name).filter(|&(uid, gid)| uid != 0 && gid != 0);
        if let Some((uid, gid)) = ids(OWL_USER) {
            return Self { name: OWL_USER, uid, gid, warning: None };
        }
        let (uid, gid, how) = match ids(OWL_USER_SHARED) {
            Some((uid, gid)) => (uid, gid, String::new()),
            None => (OWL_USER_FALLBACK, OWL_USER_FALLBACK, format!(" (not in the user database either: {OWL_USER_FALLBACK})")),
        };
        let warning = format!(
            "no user {OWL_USER}: OWL runs as the shared {OWL_USER_SHARED}{how}, which other daemons running as \
             {OWL_USER_SHARED} could signal or ptrace; reinstall the package or run `systemd-sysusers` to create it"
        );
        Self { name: OWL_USER_SHARED, uid, gid, warning: Some(warning) }
    }
}

/// Everything that decides OWL's command line besides the user's flags: what the session
/// found and built.
pub struct Launch<'a> {
    pub args: &'a Up,
    /// Who OWL runs as unless `--owl-root` (`OwlUser::lookup`).
    pub user: &'a OwlUser,
    /// The monitor interface OWL injects through.
    pub vif: &'a str,
    pub channel: u32,
    pub borrow: bool,
    /// The GO runs at 80 MHz: OWL may advertise VHT.
    pub vht80: bool,
    /// The driver (for the log) and whether OWL's rate ladder may start at HT rates.
    pub driver: &'a str,
    pub ht_rates: bool,
    /// Said to the user when OWL picks the automatic rate (the stock mt7921e is slow).
    pub rate_notice: Option<&'a str>,
    /// The access-point interface peers become stations of, and how.
    pub stations: Option<(&'a str, Stations)>,
}

/// What OWL may do (docs/OWL-SECURITY.md), as `plan` shows it and `Owl::start` applies it.
#[derive(Debug, Default, Serialize)]
pub struct Sandbox {
    /// `airdrop-owl` (`nobody` on installs without it), or `root` with `--owl-root`.
    pub user: &'static str,
    /// Its ids; `None` as root.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// Capabilities OWL starts with (`all` as root).
    pub caps_start: Vec<&'static str>,
    /// Capabilities it keeps once initialised (`-U`).
    pub caps_running: Vec<&'static str>,
    /// The system-call allow-list (`-Z`): kill, log, off, or `unsupported` by this OWL.
    pub seccomp: &'static str,
    pub max_files: Option<u64>,
    pub max_log_bytes: Option<u64>,
}

/// OWL's command line, and what the helper should say about it.
#[derive(Debug, Default, Serialize)]
pub struct CommandLine {
    pub argv: Vec<String>,
    pub sandbox: Sandbox,
    pub notices: Vec<String>,
    pub warnings: Vec<String>,
    pub log: Vec<String>,
}

impl CommandLine {
    /// One optional flag: added when OWL knows it; a warning if the user asked for it and it does not.
    fn flag(&mut self, owl: &Binary, usage: &[u8], flag: &str, wanted: bool, asked: bool) {
        if !wanted {
            return;
        }
        if owl.has(usage) {
            self.argv.push(flag.to_string());
        } else if asked {
            self.warnings.push(format!("the installed OWL has no {flag}: rebuild and reinstall it"));
        }
    }

    fn push(&mut self, items: &[&str]) {
        self.argv.extend(items.iter().map(|s| (*s).to_string()));
    }
}

/// `-r` value for OWL.
fn tx_rate(owl: &Binary, l: &Launch, out: &mut CommandLine) -> Option<String> {
    // Since 2026-11-12 the default on 5 GHz is automatic: OWL starts at the fastest rate
    // and steps down while frames go unacknowledged, back up when they are. With the HT
    // driver build the ladder starts at MCS 15 / 40 MHz / short GI (43 MB at 5.6 MB/s),
    // otherwise at 54 Mbit/s (1.0 MB/s). Before that: 24 Mbit/s = 390 KB/s, 54 = 676 KB/s.
    // Which ladder is the driver profile's call (`Profile::ht_rates`).
    let asked = l.args.tx_rate.clone();
    let mut rate = asked.clone();
    if rate.is_none() && l.channel >= 36 {
        rate = Some(if owl.has(airdrop_link::OWL_AUTO_RATE_MARK) { if l.ht_rates { "auto-ht" } else { "auto" } } else { "54" }.to_string());
        out.log.push(format!("tx rate: driver {}, ladder {}", if l.driver.is_empty() { "?" } else { l.driver }, rate.as_deref().unwrap_or("-")));
        if l.borrow
            && let Some(n) = l.rate_notice
        {
            out.notices.push(n.to_string());
        }
    }
    let rate = rate.filter(|r| r != "12")?;
    if owl.has(b"-r wants") {
        Some(rate)
    } else {
        if asked.is_some() {
            out.warnings.push("the installed OWL has no -r: rebuild and reinstall it".into());
        }
        None
    }
}

pub fn command_line(owl: &Binary, l: &Launch) -> CommandLine {
    let a = l.args;
    let mut out = CommandLine::default();
    out.push(&[&owl.path, "-i", l.vif, "-c", &l.channel.to_string(), "-N"]);
    if owl.has(b"-P wants 500..60000") {
        out.push(&["-P", &PEER_TIMEOUT_MS.to_string()]);
        // Radio pinned to `channel`: only advertise the sync master's slots we can serve.
        if a.intersect || l.borrow {
            out.push(&["-I"]);
        }
    } else {
        out.warnings.push(
            "the installed OWL is older than this helper (no -I/-P): rebuild and reinstall it \
              (scripts/build-owl.sh, then install to /usr/local/lib/airdrop/owl)"
                .into(),
        );
    }
    if a.static_seq {
        out.push(&["-F"]);
    }
    // Borrow mode is genuinely single-band on one channel; advertising that makes the
    // iPhone keep more slots here: 6 MB -> 9.9 MB and no retry storm (E0.11 runs 3/5 vs 6).
    out.flag(owl, b"DPS: single band", "-S", a.dps_single_band || l.borrow, a.dps_single_band);
    // HT40 HT caps: default in borrow on 5 GHz (matches the HT40 GO), unless --narrow.
    // Lets the iPhone send at HT40 (300 Mbit/s); E2.10, 43 MB video.
    let ht40 = !a.narrow && l.borrow && l.channel >= 36;
    out.flag(owl, b"HT caps: 40 MHz", "-H", ht40, ht40);
    // VHT caps in TLV 0x11, only while the GO runs at 80 MHz (borrow default on 149-161 since E-VHT80).
    let vht80 = l.vht80 && ht40;
    out.flag(owl, b"VHT caps: 80 MHz", "-V", vht80, vht80);
    // The A-MPDU size those caps allow the iPhone: OWL's own default (7) unless asked.
    if let Some(exp) = a.vht_ampdu_exp.filter(|_| vht80) {
        if owl.has(b"-E wants 0..7") {
            out.push(&["-E", &exp.to_string()]);
        } else {
            out.warnings.push("the installed OWL has no -E: rebuild and reinstall it".into());
        }
    }
    // Real-time DPS bit: +45% airtime, 1.5% -> 2.2% duty, 17.6 s -> 14.3 s on 11.5 MB (E2.10).
    out.flag(owl, b"real-time bit set", "-R", a.realtime || l.borrow, a.realtime);
    if (a.dps_infra_channel || l.borrow) && owl.has(b"DPS: infra channel") {
        out.push(&["-C", &l.channel.to_string()]); // the channel AWDL runs on
    } else if a.dps_infra_channel {
        out.warnings.push("the installed OWL has no -C: rebuild and reinstall it".into());
    }
    if let Some(rate) = tx_rate(owl, l, &mut out) {
        out.push(&["-r", &rate]);
    }
    // Accept the iPhone's Block Ack request so it sends A-MPDUs: 43.4 MB in 13.5 s
    // (3.2 MB/s) against 30.3 s without (P2.3). Default in borrow mode; --no-ampdu switches it off.
    if !a.no_ampdu {
        out.flag(owl, b"Block Ack: accepting", "-A", a.ampdu || l.borrow, a.ampdu);
    }
    // Presence window: unicast to a peer goes out when a frame from it arrived within the
    // last N ms even if OWL's slot estimate says "not yet" (P2.4: TCP ACKs waited 33-43 ms
    // behind the slot gate at the start of every visit). 16 ms default in borrow mode.
    let presence = a.presence.unwrap_or(if l.borrow { 16 } else { 0 });
    if presence > 0 {
        if owl.has(b"-p wants 1..100") {
            out.push(&["-p", &presence.to_string()]);
        } else if a.presence.is_some_and(|p| p > 0) {
            out.warnings.push("the installed OWL has no -p: rebuild and reinstall it".into());
        }
    }
    out.flag(owl, b"Block Ack probe: asking", "-B", a.ba_probe, a.ba_probe);
    match l.stations {
        Some((iface, Stations::Plain)) => {
            if owl.has(b"stations without Block Ack") {
                out.push(&["-g", iface]);
            } else {
                out.warnings.push("the installed OWL has no -g: rebuild and reinstall it (sending without a station entry)".into());
            }
        }
        Some((iface, Stations::BlockAck)) => {
            if owl.has(b"stations: peers we send to") {
                out.push(&["-G", iface]);
            } else {
                out.warnings.push("the installed OWL has no -G: rebuild and reinstall it (sending without aggregation)".into());
            }
        }
        Some((_, Stations::None)) | None => {}
    }
    if let Some(bytes) = a.owl_sndbuf {
        if owl.has(b"-W wants 65536..16777216") {
            out.push(&["-W", &bytes.to_string()]);
        } else {
            out.warnings.push("the installed OWL has no -W: rebuild and reinstall it".into());
        }
    }
    if let Some(m) = a.election_metric {
        if owl.has(b"-M wants 1..1000") {
            out.push(&["-M", &m.to_string()]);
        } else {
            out.warnings.push("the installed OWL has no -M: rebuild and reinstall it".into());
        }
    }
    if a.verbose {
        out.push(&["-v"]);
    }
    sandbox(owl, a, l.user, &mut out);
    out
}

/// OWL as `airdrop-owl` with CAP_NET_ADMIN and CAP_NET_RAW (`Owl::start`); once initialised it keeps
/// CAP_NET_ADMIN only (`-U`: neighbour entries, stations, channel switches) under the
/// system-call allow-list (`-Z`). docs/OWL-SECURITY.md has the table.
fn sandbox(owl: &Binary, a: &Up, user: &OwlUser, out: &mut CommandLine) {
    let start: Vec<&'static str> = if a.owl_root { vec!["all"] } else { vec!["CAP_NET_ADMIN", "CAP_NET_RAW"] };
    let knows = owl.has(b"-Z wants kill|log|off");
    if knows {
        out.push(&["-U"]);
        if a.owl_seccomp != Seccomp::Off {
            out.push(&["-Z", a.owl_seccomp.as_str()]);
        }
    } else {
        out.warnings.push("the installed OWL cannot drop its privileges once running (no -U/-Z): rebuild and reinstall it".into());
    }
    if let (false, Some(w)) = (a.owl_root, &user.warning) {
        out.warnings.push(w.clone());
    }
    let confined = (!a.owl_root).then_some(user);
    out.sandbox = Sandbox {
        user: confined.map_or("root", |u| u.name),
        uid: confined.map(|u| u.uid),
        gid: confined.map(|u| u.gid),
        caps_running: if knows { vec!["CAP_NET_ADMIN"] } else { start.clone() },
        caps_start: start,
        seccomp: if knows { a.owl_seccomp.as_str() } else { "unsupported" },
        max_files: (!a.owl_root).then_some(OWL_MAX_FILES),
        max_log_bytes: (!a.owl_root).then_some(OWL_LOG_MAX),
    };
}

pub struct Owl {
    child: Child,
}

/// What OWL's log says about the peers right now: whether any is present, and the channel
/// sequence the last of them announced (16 slots; 0 = not listening).
pub struct PeerView {
    pub present: bool,
    pub sequence: Option<Vec<u32>>,
}

/// Follows OWL's log as it grows, so the 2-second channel check reads only what is new (it
/// used to read and parse the whole file each time; with `-v` that file grows by megabytes).
#[derive(Default)]
pub struct PeerLog {
    offset: u64,
    /// The end of the file when it stopped mid-line.
    partial: Vec<u8>,
    /// Peers present now, each with the sequence it last announced.
    peers: Vec<(String, Option<Vec<u32>>)>,
    /// The peer that announced a sequence last.
    last: Option<String>,
}

impl PeerLog {
    pub fn view(&mut self) -> PeerView {
        self.read_new();
        self.current()
    }

    fn read_new(&mut self) {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut file) = File::open(OWL_LOG) else { return };
        if file.metadata().is_ok_and(|m| m.len() < self.offset) {
            *self = Self::default(); // a new OWL started a new log
        }
        let mut new = Vec::new();
        if file.seek(SeekFrom::Start(self.offset)).is_err() || file.read_to_end(&mut new).is_err() {
            return;
        }
        self.offset += new.len() as u64;
        self.partial.extend_from_slice(&new);
        let Some(end) = self.partial.iter().rposition(|&b| b == b'\n') else { return };
        let complete: Vec<u8> = self.partial.drain(..=end).collect();
        for line in String::from_utf8_lossy(&complete).lines() {
            self.feed(line);
        }
    }

    /// One line: `HH:MM:SS LEVEL: message`. Only messages that start with what OWL writes count,
    /// and a sequence is read from the end of its line: a peer's name (any device in range picks
    /// its own) sits in the middle and must not be able to pose as either.
    fn feed(&mut self, line: &str) {
        let Some((_, msg)) = line.split_once(": ") else { return };
        let first = |s: &str| s.split_whitespace().next().unwrap_or_default().to_string();
        if let Some(rest) = msg.strip_prefix("remove peer ") {
            let mac = first(rest);
            self.peers.retain(|(m, _)| *m != mac);
        } else if let Some(rest) = msg.strip_prefix("add peer ") {
            let mac = first(rest);
            if !self.peers.iter().any(|(m, _)| *m == mac) {
                self.peers.push((mac, None));
            }
        } else if let Some((head, seq)) = msg.strip_prefix("peer ").and_then(|m| m.rsplit_once(" changed channel sequence to ")) {
            let mac = first(head);
            let seq: Vec<u32> = seq.trim().split(',').filter_map(|n| n.trim().parse().ok()).collect();
            if seq.len() != 16 {
                return;
            }
            match self.peers.iter_mut().find(|(m, _)| *m == mac) {
                Some(p) => p.1 = Some(seq),
                None => self.peers.push((mac.clone(), Some(seq))),
            }
            self.last = Some(mac);
        }
    }

    fn current(&self) -> PeerView {
        let sequence = self
            .last
            .as_ref()
            .and_then(|mac| self.peers.iter().find(|(m, _)| m == mac).and_then(|(_, s)| s.clone()))
            .or_else(|| self.peers.iter().rev().find_map(|(_, s)| s.clone()));
        PeerView { present: !self.peers.is_empty(), sequence }
    }
}

fn log_tail() -> String {
    let Ok(text) = std::fs::read_to_string(OWL_LOG) else { return "no log".into() };
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).map(str::trim).filter(|l| !l.is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(4)..].join(" | ");
    if tail.is_empty() { "no output".into() } else { tail }
}

impl Owl {
    /// Spawn OWL (as `cmd.sandbox` says) and wait for `awdl0`. `fast` waits 0.4 s instead of 1 s
    /// for it to settle.
    pub fn start(cmd: &CommandLine, fast: bool) -> Result<Self, String> {
        let argv = &cmd.argv;
        log(&format!("start: {}", argv.join(" ")));
        let logf = File::create(OWL_LOG).map_err(|e| format!("cannot write {OWL_LOG}: {e}"))?;
        let mut command = sys::command(&argv[0]);
        command.args(&argv[1..]).current_dir("/").stdout(Stdio::from(logf.try_clone().map_err(|e| e.to_string())?)).stderr(Stdio::from(logf));
        let user = cmd.sandbox.user;
        let ids = cmd.sandbox.uid.zip(cmd.sandbox.gid);
        if let Some((uid, gid)) = ids {
            log(&format!(
                "owl runs as {user} ({uid}:{gid}) with {}; once running: {}, system-call allow-list {}",
                cmd.sandbox.caps_start.join(" "),
                cmd.sandbox.caps_running.join(" "),
                cmd.sandbox.seccomp
            ));
            sys::confine(
                &mut command,
                sys::Confinement { uid, gid, caps: (1 << CAP_NET_ADMIN) | (1 << CAP_NET_RAW), max_files: OWL_MAX_FILES, max_file_size: OWL_LOG_MAX },
            );
        } else {
            log("owl runs as root (--owl-root)");
        }
        let child = command.spawn().map_err(|e| {
            if ids.is_some() && e.kind() == std::io::ErrorKind::PermissionDenied {
                format!("cannot start OWL as {user}: {e} (is it executable by others? chmod 755 {})", argv[0])
            } else {
                format!("cannot start OWL: {e}")
            }
        })?;
        let mut owl = Self { child };
        match owl.wait_for_interface(fast) {
            Ok(()) => Ok(owl),
            Err(e) => {
                owl.stop(); // never leave a half-started OWL behind
                Err(e)
            }
        }
    }

    fn wait_for_interface(&mut self, fast: bool) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            self.check()?;
            if sys::iface_exists(AWDL_IFACE) {
                std::thread::sleep(Duration::from_millis(if fast { 400 } else { 1000 }));
                return self.check();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(format!("OWL did not create {AWDL_IFACE}: {}", log_tail()))
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    fn check(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(Some(_)) | Err(_) => Err(format!("OWL exited: {}", log_tail())),
            Ok(None) => Ok(()),
        }
    }

    /// `Some(reason)` once OWL has died.
    pub fn died(&mut self) -> Option<String> {
        self.check().err().map(|_| format!("OWL stopped: {}", log_tail()))
    }

    pub fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            sys::terminate(self.child.id(), Duration::from_secs(5));
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db<'a>(entries: &'a [(&'a str, u32, u32)]) -> impl Fn(&str) -> Option<(u32, u32)> + 'a {
        move |name| entries.iter().find(|e| e.0 == name).map(|e| (e.1, e.2))
    }

    #[test]
    fn owl_runs_as_its_own_user_when_there_is_one() {
        let u = OwlUser::choose(db(&[("nobody", 65534, 65534), ("airdrop-owl", 961, 961)]));
        assert_eq!(u, OwlUser { name: "airdrop-owl", uid: 961, gid: 961, warning: None });
    }

    #[test]
    fn without_its_own_user_owl_runs_as_nobody_with_a_warning() {
        let u = OwlUser::choose(db(&[("nobody", 65534, 65533)]));
        assert_eq!((u.name, u.uid, u.gid), ("nobody", 65534, 65533));
        let w = u.warning.expect("a warning");
        assert!(w.contains("no user airdrop-owl") && w.contains("systemd-sysusers"), "{w}");
    }

    #[test]
    fn with_neither_user_owl_runs_as_65534() {
        let u = OwlUser::choose(db(&[]));
        assert_eq!((u.name, u.uid, u.gid), ("nobody", 65534, 65534));
        assert!(u.warning.is_some_and(|w| w.contains("not in the user database either")));
    }

    #[test]
    fn a_root_entry_never_counts() {
        for entries in [&[("airdrop-owl", 0, 961)][..], &[("airdrop-owl", 961, 0)], &[("airdrop-owl", 0, 0), ("nobody", 0, 0)]] {
            let u = OwlUser::choose(db(entries));
            assert_eq!((u.name, u.uid, u.gid), ("nobody", 65534, 65534), "{entries:?}");
            assert!(u.warning.is_some());
        }
    }
}
