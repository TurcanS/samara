//! The unprivileged side of the AWDL link: runs the root helper through pkexec.
//!
//! The helper lives exactly as long as its stdin pipe (docs/HELPER.md): closing it, or
//! this process dying however it dies, makes the helper stop OWL and give Wi-Fi back.
//!
//! ```text
//! Starting ──"up"──▶ Up ──close()/stop──▶ Closing ──helper exits──▶ Closed
//!                     └──helper "error" (OWL died, Wi-Fi came back)──▶ Failed ──▶ Closing
//! ```

use crate::config::{Channel, Config, Mode};
use crate::stop::Stop;
use crate::util::which;
use airdrop_link::driver::{decide, ActiveMonitor, Ask, Profile};
use airdrop_link::msg::{ErrorCode, Mode as LinkMode, Msg};
use serde_json::Value;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const SYSTEM_HELPER: &str = "/usr/lib/airdrop/airdrop-helper";
pub use airdrop_link::HELPER_API;
/// `Link::failed`'s reason when the helper exited without saying why.
pub const HELPER_GONE: &str = "the AWDL helper stopped";
const AUTH_TIMEOUT: Duration = Duration::from_secs(180);
const ADDR_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum LinkError {
    Failed(Failure),
    /// Ctrl-C while the link was coming up (it was taken down again).
    Interrupted,
}

/// Why the link could not come up: the text for the user, and the `--json` error code.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub code: &'static str,
}

impl From<String> for LinkError {
    /// A failure on our side, or from a helper that gave no code: the code from the words.
    fn from(message: String) -> Self {
        Self::Failed(Failure { code: crate::events::link_code(&message), message })
    }
}

/// `$AIRDROP_HELPER`, the installed helper, or the one built next to this binary.
pub fn find_helper() -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = crate::util::env("AIRDROP_HELPER").map(PathBuf::from).into_iter().collect();
    candidates.push(SYSTEM_HELPER.into());
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from)) {
        candidates.push(dir.join("airdrop-helper"));
    }
    candidates.into_iter().find(|p| p.is_file()).ok_or_else(|| "airdrop-helper not found; install it or set AIRDROP_HELPER".into())
}

/// True for a `#!` script: the retired Python helper.
pub fn is_script(path: &std::path::Path) -> bool {
    let mut head = [0u8; 2];
    std::fs::File::open(path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head)).is_ok() && &head == b"#!"
}

/// API level of a helper: the Python script declares it in its source, the Rust binary
/// prints it (`airdrop-helper api`, no privileges needed). 0 = unknown.
pub fn helper_api(path: &std::path::Path) -> u32 {
    if is_script(path) {
        return std::fs::read_to_string(path).ok()
            .and_then(|t| t.lines().find_map(|l| l.strip_prefix("HELPER_API = ").and_then(|v| v.trim().parse().ok())))
            .unwrap_or(0);
    }
    std::process::Command::new(path).arg("api").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

/// First usable (not tentative, not DAD-failed) fe80:: address of `iface`.
pub fn link_local_address(iface: &str) -> Option<Ipv6Addr> {
    std::fs::read_to_string("/proc/net/if_inet6").ok()?.lines().find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 6 || f[5] != iface || u32::from_str_radix(f[3], 16).ok()? != 0x20 {
            return None;
        }
        if u32::from_str_radix(f[4], 16).ok()? & (0x40 | 0x08) != 0 {
            return None;
        }
        u128::from_str_radix(f[0], 16).ok().map(Ipv6Addr::from)
    })
}

/// Link-local addresses of AWDL peers: OWL adds a neighbour entry on awdl0 for every peer
/// it syncs with. Read-only, no privileges.
pub fn awdl_neighbors(iface: &str) -> Vec<Ipv6Addr> {
    let Ok(out) = std::process::Command::new("ip").args(["-j", "-6", "neigh", "show", "dev", iface]).stderr(Stdio::null()).output() else {
        return vec![];
    };
    let entries: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    entries.iter().filter_map(|e| {
        let failed = e["state"].as_array().is_some_and(|s| s.iter().any(|v| v == "FAILED"));
        let addr: Ipv6Addr = e["dst"].as_str()?.parse().ok()?;
        (!failed && addr.segments()[0] == 0xfe80).then_some(addr)
    }).collect()
}

/// Can the card run an active monitor interface (shared mode needs one)? The helper asks the
/// kernel (`airdrop-helper caps`, no privileges); a helper without `caps` (older than this
/// client) leaves the driver rule to answer.
fn active_monitor(helper: &std::path::Path, iface: &str) -> ActiveMonitor {
    let asked = (!is_script(helper)).then(|| {
        let out = std::process::Command::new(helper).args(["caps", "--iface", iface]).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        serde_json::from_slice::<ActiveMonitor>(&out.stdout).ok()
    });
    asked.flatten().unwrap_or_else(|| Profile::read(std::path::Path::new("/"), iface).active_monitor(None))
}

/// The station's channel, from `iw dev IFACE info` (no privileges).
pub fn station_channel(iface: &str) -> Option<u32> {
    let out = std::process::Command::new("iw").args(["dev", iface, "info"]).stderr(Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let rest = &text[text.find("channel ")? + 8..];
    rest.split_whitespace().next()?.parse().ok()
}

/// What runs the helper as root: pkexec, or `$AIRDROP_PKEXEC` (the QA suite runs a scripted
/// helper through a stand-in that runs it as the user; it gains nothing a user does not have).
fn pkexec() -> Result<PathBuf, String> {
    if let Some(p) = crate::util::env("AIRDROP_PKEXEC") {
        return Ok(PathBuf::from(p));
    }
    which("pkexec").ok_or_else(|| "pkexec not found (install polkit)".into())
}

/// `airdrop-helper recover`: undo whatever a crashed session left behind.
pub async fn recover(iface: &str) -> Result<Vec<String>, String> {
    let out = Command::new(pkexec()?).arg(find_helper()?).args(["recover", "--iface", iface])
        .stdin(Stdio::null()).stdout(Stdio::piped()).output().await.map_err(|e| e.to_string())?;
    if matches!(out.status.code(), Some(126 | 127)) {
        return Err("authorization was cancelled or denied".into());
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        match Msg::parse(line) {
            Msg::Recovered { steps } => return Ok(steps),
            Msg::Error { message, .. } => return Err(message),
            _ => {}
        }
    }
    Err(format!("recover failed (code {:?})", out.status.code()))
}

pub struct Options {
    /// Send the BLE wake-up advert (find/send).
    pub ble: bool,
    /// Shorter bring-up waits (the listener).
    pub fast: bool,
    /// No per-session chatter (the listener prints its own lines).
    pub quiet: bool,
    /// This session uploads to a receiver: ask the helper for aggregated sending (API 11).
    pub sending: bool,
    /// Run on this channel with Wi-Fi paused, whatever the settings say: the helper reported
    /// that the iPhone is better met there (`Link::prefers`).
    pub channel: Option<u32>,
}

pub struct Link {
    child: Child,
    stdin: Option<ChildStdin>,
    pub iface: String,
    pub address: Ipv6Addr,
    /// None until the helper said `up`.
    pub mode: Option<LinkMode>,
    pub channel: u32,
    quiet: bool,
    /// The Wi-Fi interface the session borrowed (`recover` needs it).
    wifi_iface: String,
    /// Set when the helper reports an error after `up` (or exits): the session must end.
    failed: watch::Receiver<Option<String>>,
    /// The channel the helper last said a peer would be better met on.
    prefer: watch::Receiver<Option<u32>>,
    keepalive: Option<JoinHandle<()>>,
    /// Reads the helper's output to the end, also through its teardown: a closed pipe
    /// made the Python helper print a BrokenPipeError on its way out. True once the
    /// helper said `down` (its teardown ran).
    watcher: Option<JoinHandle<bool>>,
}

impl Link {
    /// Run the helper and wait until AWDL is up and awdl0 has its address. A stop request
    /// during bring-up takes everything down again before returning.
    pub async fn up(cfg: &Config, opts: Options, stop: &Stop) -> Result<Self, LinkError> {
        let helper = find_helper()?;
        let station = station_channel(&cfg.wifi_iface);
        // auto: borrow on channel 149 (or the one asked for), where an iPhone on 5 GHz keeps
        // its AirDrop data path (E0.11/E2.10), unless the station already sits on that
        // channel: then shared costs nothing and Wi-Fi stays up.
        let want = match (opts.channel, cfg.channel) {
            (Some(c), _) | (None, Channel::Fixed(c)) => c,
            (None, Channel::Auto) => airdrop_link::channel::HOME,
        };
        // Shared mode also needs an active monitor interface (not on rtw89, nor on MT792x from
        // Linux 7.3): auto never picks it without one, and an explicit shared is refused here,
        // before the password prompt.
        let ask = match cfg.mode {
            _ if opts.channel.is_some() => Ask::Borrow,
            Mode::Borrow => Ask::Borrow,
            Mode::Shared => Ask::Shared,
            Mode::Auto => Ask::Auto,
        };
        let decision = decide(ask, station, want, || active_monitor(&helper, &cfg.wifi_iface))?;
        let mode = if decision.mode == LinkMode::Shared { "shared" } else { "borrow" };
        if ask == Ask::Auto && mode == "borrow" && !opts.quiet {
            if station == Some(want) {
                eprintln!("{}.", decision.why);
            }
            eprintln!("Running on AirDrop channel {want}: Wi-Fi is paused for this session and reconnects afterwards \
                       (--mode shared keeps Wi-Fi up where the card can; --channel 6 for a 2.4 GHz iPhone).");
        }
        let mut cmd = Command::new(pkexec()?);
        let channel = opts.channel.map_or_else(|| cfg.channel.to_string(), |c| c.to_string());
        cmd.arg(&helper).args(["up", "--iface", &cfg.wifi_iface, "--mode", mode, "--channel", &channel]);
        if opts.ble {
            cmd.arg("--ble");
        }
        if crate::is_verbose() {
            cmd.arg("-v");
        }
        if opts.fast && helper_api(&helper) >= 5 {
            cmd.arg("--fast");
        }
        // Aggregated sending (E-TXAGG): 5.4 -> 30.6 MB/s on 417 MB. The helper uses it only with
        // the driver build that can do it, and sends as before otherwise.
        if opts.sending && mode == "borrow" && helper_api(&helper) >= 11 {
            cmd.arg("--tx-agg");
        }
        // Experiments only; the helper validates them.
        if let Some(extra) = crate::util::env("AIRDROP_HELPER_ARGS") {
            cmd.args(extra.split_whitespace());
        }
        if !opts.quiet {
            eprintln!("Starting AWDL (authentication may be required)...");
        }
        crate::events::emit("session", serde_json::json!({ "phase": "starting", "mode": mode }));
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|e| format!("cannot run pkexec: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("piped");
        let (fail_tx, failed) = watch::channel(None);
        let (prefer_tx, prefer) = watch::channel(None);
        let mut link = Self {
            child, stdin, iface: String::new(), address: Ipv6Addr::UNSPECIFIED, mode: None, channel: 0,
            quiet: opts.quiet, wifi_iface: cfg.wifi_iface.clone(), failed, prefer, keepalive: None, watcher: None,
        };
        let started = tokio::select! {
            r = link.wait_up(stdout, fail_tx, prefer_tx) => r,
            () = stop.wait() => Err(LinkError::Interrupted),
        };
        if let Err(e) = started {
            link.close().await;
            return Err(e);
        }
        let iface = link.iface.clone();
        let address = tokio::select! {
            a = async {
                let deadline = tokio::time::Instant::now() + ADDR_TIMEOUT;
                while tokio::time::Instant::now() < deadline {
                    if let Some(a) = link_local_address(&iface) {
                        return Ok(a);
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                Err(LinkError::from(format!("{iface} has no IPv6 link-local address")))
            } => a,
            () = stop.wait() => Err(LinkError::Interrupted),
        };
        match address {
            Ok(a) => link.address = a,
            Err(e) => {
                link.close().await;
                return Err(e);
            }
        }
        link.keepalive = Some(tokio::spawn(keepalive(link.iface.clone(), link.address)));
        Ok(link)
    }

    async fn wait_up(&mut self, stdout: ChildStdout, fail_tx: watch::Sender<Option<String>>, prefer_tx: watch::Sender<Option<u32>>)
        -> Result<(), LinkError> {
        let mut lines = BufReader::new(stdout).lines();
        loop {
            let line = match tokio::time::timeout(AUTH_TIMEOUT, lines.next_line()).await {
                Err(_) => return Err("timed out waiting for the AWDL helper".to_string().into()),
                Ok(Ok(Some(l))) => l,
                Ok(_) => {
                    let code = self.child.wait().await.ok().and_then(|s| s.code());
                    return Err(match code {
                        Some(126 | 127) => "authorization was cancelled or denied".to_string(),
                        c => format!("AWDL helper exited (code {})", c.map_or("?".into(), |c| c.to_string())),
                    }.into());
                }
            };
            match Msg::parse(&line) {
                Msg::Up { api, iface, mode, channel, ble, .. } => {
                    self.iface = iface;
                    self.mode = Some(mode);
                    self.channel = channel;
                    if api < HELPER_API {
                        eprintln!("The installed airdrop-helper is older than this client, so newer speed and stability \
                                   settings are not active. Reinstall it (see `airdrop doctor`).");
                    }
                    let borrow = mode == LinkMode::Borrow;
                    if !self.quiet {
                        let ble = if ble { " + BLE" } else { "" };
                        eprintln!("AWDL up on {} ({} mode, channel {}{ble}).", self.iface, mode.as_str(), self.channel);
                        if borrow {
                            eprintln!("Wi-Fi is paused for this session and reconnects when AirDrop stops (if it does not: airdrop recover).");
                        } else {
                            eprintln!("Your Wi-Fi stays connected.");
                        }
                    }
                    crate::events::emit("session", serde_json::json!({
                        "phase": "up", "mode": mode.as_str(), "channel": self.channel.to_string(), "wifi_paused": borrow,
                    }));
                    self.watcher = Some(tokio::spawn(watch_helper(lines, fail_tx, prefer_tx)));
                    return Ok(());
                }
                Msg::Error { message, code } => {
                    let message = if message.is_empty() { "AWDL helper failed".to_string() } else { message };
                    return Err(match code {
                        Some(ErrorCode::Busy) => LinkError::Failed(Failure { message, code: "busy" }),
                        _ => LinkError::from(message),
                    });
                }
                Msg::Notice { .. } if self.quiet => {}
                Msg::Notice { message } => {
                    eprintln!("{message}");
                    crate::events::emit("notice", serde_json::json!({ "message": message }));
                }
                Msg::Warning { message } => {
                    eprintln!("{message}");
                    crate::events::emit("warning", serde_json::json!({ "message": message }));
                }
                Msg::Fallback { message } => eprintln!("{message}"),
                // A plain text line from the helper (not JSON): show it.
                Msg::Other(text) if !text.starts_with('{') && !text.is_empty() => eprintln!("{text}"),
                _ => {} // inject_check, down, states a newer helper added
            }
        }
    }

    /// Resolves with the reason once the helper reports a failure after `up`.
    pub async fn failed(&self) -> String {
        let mut rx = self.failed.clone();
        let reason = rx.wait_for(Option::is_some).await.map(|r| r.clone().unwrap_or_default());
        match reason {
            Ok(reason) => reason,
            Err(_) => std::future::pending().await, // the watcher is gone: we are closing
        }
    }

    /// Resolves with a channel when the helper reports that a peer would be better met
    /// there than on ours (an iPhone joined to a 5 GHz network mostly stays on that
    /// network's channel), or that nobody is left on a channel we moved to.
    pub async fn prefers(&self) -> u32 {
        let mut rx = self.prefer.clone();
        loop {
            if rx.changed().await.is_err() {
                return std::future::pending().await; // the watcher is gone: we are closing
            }
            if let Some(c) = *rx.borrow_and_update() {
                return c;
            }
        }
    }

    /// Close the helper's stdin and wait for its teardown (Wi-Fi reconnect included).
    pub async fn close(mut self) {
        if let Some(t) = self.keepalive.take() {
            t.abort();
        }
        drop(self.stdin.take());
        let waited = tokio::time::timeout(Duration::from_secs(20), self.child.wait()).await;
        let mut down = false;
        if let Some(w) = self.watcher.take() {
            match tokio::time::timeout(Duration::from_secs(2), w).await {
                Ok(Ok(said)) => down = said,
                _ => crate::verbose!("the helper's output did not end"),
            }
        }
        let wifi = self.mode == Some(LinkMode::Borrow);
        crate::events::emit("session", serde_json::json!({ "phase": "down", "wifi_restored": wifi && waited.is_ok() }));
        match waited {
            Err(_) => {
                eprintln!("AWDL helper did not stop in time.");
                crate::events::error("link", "The AirDrop helper did not stop in time; Wi-Fi may still be paused");
            }
            Ok(_) if self.mode.is_none() => {} // it never came up: nothing to undo
            // Killed or crashed before its teardown: Wi-Fi is still paused, OWL may still run.
            Ok(_) if !down => self.recover_after_crash().await,
            Ok(_) if self.quiet => {}
            Ok(_) if self.mode == Some(LinkMode::Borrow) => eprintln!("AWDL stopped, Wi-Fi restored."),
            Ok(_) => eprintln!("AWDL stopped."),
        }
    }

    async fn recover_after_crash(&self) {
        eprintln!("The AWDL helper stopped without cleaning up; undoing its session (authentication may be required)...");
        match recover(&self.wifi_iface).await {
            Ok(steps) if steps.is_empty() => eprintln!("Nothing was left to undo."),
            Ok(_) if self.mode == Some(LinkMode::Borrow) => eprintln!("AWDL stopped, Wi-Fi restored."),
            Ok(_) => eprintln!("AWDL stopped."),
            Err(e) => {
                eprintln!("Could not undo it ({e}). Run `airdrop recover` to get Wi-Fi back.");
                crate::events::error("link", "Could not undo the AirDrop session; Wi-Fi may still be paused");
            }
        }
    }
}

/// Helper messages after startup. An `error` (OWL died, Wi-Fi reconnected behind our
/// back) or its exit ends the session; the old client kept running on a dead link.
async fn watch_helper(mut lines: tokio::io::Lines<BufReader<ChildStdout>>, fail: watch::Sender<Option<String>>,
                      prefer: watch::Sender<Option<u32>>) -> bool {
    let mut down = false;
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => match Msg::parse(&line) {
                Msg::Error { message, .. } => {
                    eprintln!("AWDL: {message}");
                    let _ = fail.send(Some(message));
                }
                Msg::Warning { message } => {
                    eprintln!("AWDL: {message}");
                    crate::events::emit("warning", serde_json::json!({ "message": message }));
                }
                Msg::Prefer { channel } => {
                    let _ = prefer.send(Some(channel));
                }
                Msg::Down => down = true,
                _ => {}
            },
            _ => {
                let _ = fail.send(Some(HELPER_GONE.into()));
                return down;
            }
        }
    }
}

/// owly OWLY-2: an ICMPv6 echo to every AWDL peer every 3 s, so Apple peers keep a fresh
/// neighbour entry for us (their data path to us depends on it). Failures are expected.
async fn keepalive(iface: String, own: Ipv6Addr) {
    let Some(ping) = which("ping") else { return };
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let peers: Vec<Ipv6Addr> = {
            let iface = iface.clone();
            tokio::task::spawn_blocking(move || awdl_neighbors(&iface)).await.unwrap_or_default()
        };
        let pings = peers.into_iter().filter(|a| *a != own).take(8).filter_map(|a| {
            Command::new(&ping).args(["-6", "-n", "-c", "1", "-W", "1", &format!("{a}%{iface}")])
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().ok()
        }).collect::<Vec<_>>();
        for mut p in pings {
            let _ = tokio::time::timeout(Duration::from_secs(3), p.wait()).await;
        }
    }
}
