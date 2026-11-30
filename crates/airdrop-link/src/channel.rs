//! The channels AirDrop runs on, and when to move between them.

use std::time::Duration;

/// Channels AWDL may use: the social channels 6, 44, 149, and 36.
/// 36 is not a social channel: it is for an iPhone joined to a network on 36, which gives the
/// social channels 2 of 16 slots and its own channel 7 (EXPERIMENTS C-2, E2.11).
pub const AWDL: [u32; 4] = [6, 36, 44, 149];

/// Where a session runs unless told otherwise: an iPhone on 5 GHz keeps its AirDrop data path
/// on 149 (46 slots on 149 vs 28 on ch 6), and 11.5 MB completed there in 17.6 s vs resets on
/// ch 6 (E0.11 run 8).
pub const HOME: u32 = 149;

pub fn is_awdl(channel: u32) -> bool {
    AWDL.contains(&channel)
}

/// `5745` for 149: the centre frequency of a 20 MHz channel in MHz.
pub fn freq(channel: u32) -> u32 {
    if channel <= 14 { 2407 + channel * 5 } else { 5000 + channel * 5 }
}

/// The channel of a frequency in MHz, if it is a 2.4 or 5 GHz Wi-Fi channel.
pub fn of_freq(freq: u32) -> Option<u32> {
    match freq {
        2412..=2472 => Some((freq - 2407) / 5),
        2484 => Some(14),
        5000..=5895 => Some((freq - 5000) / 5),
        _ => None,
    }
}

// ---- moving (EXPERIMENTS C-2, E2.11; built, off by default) ---------------------------------
//
// The helper says when a peer would be better met elsewhere (`Hint`); the client decides when
// to act on it (the `MOVE_*` timings). Both halves live here so the whole rule reads in one place.

/// Slots of a peer's 16 it must give a channel before we suggest it.
pub const HINT_MIN_SLOTS: usize = 4;
/// The same suggestion on this many checks in a row (2 s apart) before it is sent.
pub const HINT_CHECKS: u32 = 2;
/// Off the home channel with no peer for this long: suggest going home.
pub const HINT_HOME_AFTER: Duration = Duration::from_secs(15);
/// The client moves only when no request came this recently (an iPhone is talking to us).
pub const MOVE_QUIET: Duration = Duration::from_secs(8);
/// And not more often than this, so two iPhones in different states cannot make us flap.
pub const MOVE_APART: Duration = Duration::from_secs(20);

/// The helper's side: fed what OWL knows about the peers every check, it says once per channel
/// when one would be better met on another channel. An iPhone joined to a 5 GHz network on 36
/// gives a social channel 2 of its 16 slots and its own channel 7, and mostly does not answer
/// us on the social one. A transfer on our channel changes the peer's sequence to mostly ours,
/// which ends the wish by itself.
#[derive(Debug)]
pub struct Hint {
    ours: u32,
    seen: Option<(u32, u32)>,
    sent: Option<u32>,
    no_peer_for: Duration,
}

impl Hint {
    pub fn new(ours: u32) -> Self {
        Self { ours, seen: None, sent: None, no_peer_for: Duration::ZERO }
    }

    /// One check, `since_last` after the previous one: whether a peer is present, and the
    /// 16-slot channel sequence the latest one announced (0 = not listening). Returns the
    /// channel to suggest, once per channel.
    pub fn check(&mut self, since_last: Duration, present: bool, sequence: Option<&[u32]>) -> Option<u32> {
        let count = |seq: &[u32], c: u32| seq.iter().filter(|&&s| s == c).count();
        let mut want = None;
        if present {
            self.no_peer_for = Duration::ZERO;
            if let Some(seq) = sequence {
                let ours = count(seq, self.ours);
                want = AWDL.iter().copied().filter(|&c| c != self.ours)
                    .map(|c| (count(seq, c), c)).filter(|&(n, _)| n >= HINT_MIN_SLOTS && n > ours).max().map(|(_, c)| c);
            }
        } else if self.ours != HOME {
            // Off the social channel we cannot hear an iPhone that is not on this network.
            self.no_peer_for += since_last;
            if self.no_peer_for >= HINT_HOME_AFTER {
                want = Some(HOME);
            }
        }
        let Some(c) = want else {
            self.seen = None;
            return None;
        };
        let n = match self.seen {
            Some((seen, n)) if seen == c => n + 1,
            _ => 1,
        };
        self.seen = Some((c, n));
        if n >= HINT_CHECKS && self.sent != Some(c) {
            self.sent = Some(c);
            return Some(c);
        }
        None
    }
}

/// The client's side: how long to wait before acting on a hint. `busy`: a request or transfer
/// is running; `since_request`: the last request; `since_move`: the last move, if any. `None`:
/// move now.
pub fn move_wait(busy: bool, since_request: Duration, since_move: Option<Duration>) -> Option<Duration> {
    if busy {
        return Some(Duration::from_secs(2));
    }
    let quiet = MOVE_QUIET.checked_sub(since_request);
    let apart = since_move.and_then(|t| MOVE_APART.checked_sub(t));
    quiet.max(apart)
}
