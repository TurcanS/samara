//! Output that can never raise: the JSON status lines on stdout, the verbose log
//! on stderr and the log file in /run. A vanished terminal must not stop teardown.

use serde_json::{json, Map, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

pub const HELPER_LOG: &str = "/run/airdrop-helper.log";

static VERBOSE: AtomicBool = AtomicBool::new(false);
static STDERR_OK: AtomicBool = AtomicBool::new(true);
static STDOUT_OK: AtomicBool = AtomicBool::new(true);

pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

fn timestamp() -> String {
    // SAFETY: localtime_r only writes into the zeroed tm we pass.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

/// The log lives in /run (memory) and every session appends to it; with the background
/// listener that is many sessions between reboots. Past this size it moves to `.1` (the one
/// before it is dropped) when a session starts.
const LOG_ROTATE_BYTES: u64 = 1 << 20;

pub fn rotate_log() {
    if std::fs::metadata(HELPER_LOG).is_ok_and(|m| m.len() > LOG_ROTATE_BYTES) {
        let _ = std::fs::rename(HELPER_LOG, format!("{HELPER_LOG}.1"));
    }
}

fn logfile(line: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(HELPER_LOG) {
        let _ = writeln!(f, "{} {line}", timestamp());
    }
}

pub fn log(msg: &str) {
    logfile(msg);
    if VERBOSE.load(Ordering::Relaxed) && STDERR_OK.load(Ordering::Relaxed) {
        let mut err = std::io::stderr();
        if writeln!(err, "[helper] {msg}").and_then(|()| err.flush()).is_err() {
            STDERR_OK.store(false, Ordering::Relaxed); // terminal gone: keep going silently
        }
    }
}

/// One untyped JSON status line, `{"state": <state>, ...fields}`: only `probe`, whose fields
/// are facts for doctor-like tools and change freely.
pub fn emit(state: &str, fields: Value) {
    let mut obj = Map::new();
    obj.insert("state".into(), json!(state));
    if let Value::Object(extra) = fields {
        obj.extend(extra);
    }
    let line = Value::Object(obj).to_string();
    logfile(&format!("emit {line}"));
    if STDOUT_OK.load(Ordering::Relaxed) {
        let mut out = std::io::stdout();
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            STDOUT_OK.store(false, Ordering::Relaxed);
        }
    }
}

/// One status line from docs/HELPER.md, typed (airdrop_link::msg).
pub fn send(msg: &airdrop_link::msg::Msg) {
    let line = msg.line();
    logfile(&format!("emit {line}"));
    if STDOUT_OK.load(Ordering::Relaxed) {
        let mut out = std::io::stdout();
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            STDOUT_OK.store(false, Ordering::Relaxed);
        }
    }
}

pub fn warn(message: &str) {
    send(&airdrop_link::msg::Msg::Warning { message: message.into() });
}

pub fn notice(message: &str) {
    send(&airdrop_link::msg::Msg::Notice { message: message.into() });
}
