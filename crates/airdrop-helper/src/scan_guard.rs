//! The scan guard. Borrow mode, P2.7: while the station is disconnected something keeps scanning
//! (sweeps back to back, 2026-11-11), and each scanned channel takes the radio off the
//! AWDL channel for ~130 ms out of ~240. Stop every scan on our phy as it starts, whoever
//! asked for it. The session stops the guard first in its teardown: Wi-Fi reconnecting needs its own scan.

use crate::nl80211::{Nl80211, ScanEvents};
use crate::out::{log, warn};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub struct ScanGuard {
    stop: Arc<AtomicBool>,
    stopped: Arc<AtomicU32>,
    thread: JoinHandle<()>,
}

impl ScanGuard {
    /// Start stopping scans on `wiphy` (whose station interface is `iface`); None, with a
    /// warning, when netlink is not available.
    pub fn start(iface: &str, wiphy: u32) -> Option<Self> {
        let (mut events, mut aborter) = match (ScanEvents::open(), Nl80211::open()) {
            (Ok(e), Ok(a)) => (e, a),
            (Err(e), _) | (_, Err(e)) => {
                warn(&format!("scan guard not started ({e}): Wi-Fi scans will slow the transfer"));
                return None;
            }
        };
        log("scan guard: stopping Wi-Fi scans while AirDrop has the radio");
        // One may be running already (NetworkManager's after the disconnect ran 9 s into the
        // session on 2026-11-12); "none running" is not an error.
        if aborter.abort_scan(iface).unwrap_or(false) {
            log("scan guard: stopped the scan that was already running");
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::new(AtomicU32::new(0));
        let (stop_t, stopped_t) = (stop.clone(), stopped.clone());
        let iface = iface.to_string();
        let thread = std::thread::spawn(move || {
            let mut errors = 0u32;
            while !stop_t.load(Ordering::Relaxed) {
                let batch = match events.poll() {
                    Ok(b) => b,
                    Err(e) => {
                        // Events overflowed (ENOBUFS) or similar: we may have missed a scan
                        // start, so stop whatever runs now and keep listening.
                        errors += 1;
                        if errors <= 5 {
                            log(&format!("scan guard: event socket: {e}"));
                        }
                        let _ = aborter.abort_scan(&iface);
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                };
                for ev in batch.iter().filter(|e| e.wiphy == wiphy) {
                    let res = aborter.stop_scan(ev);
                    if stopped_t.fetch_add(1, Ordering::Relaxed) < 5 {
                        let what = if ev.scheduled { "scheduled scan" } else { "scan" };
                        log(&format!("scan guard: {what} on {:?} -> {res:?}", ev.target));
                    }
                }
            }
        });
        Some(Self { stop, stopped, thread })
    }

    /// Stop the guard and log how many scans it stopped.
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.thread.join();
        log(&format!("scan guard: stopped {} scan(s)", self.stopped.load(Ordering::Relaxed)));
    }
}
