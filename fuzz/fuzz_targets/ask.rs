//! The receiver's /Ask → /Upload chain with both halves chosen by the sender: the /Ask plist
//! parsed as receiver.rs parses it (`AskInfo::parse`, `sender_label`, links), its
//! `FileBomPath`s and `FileName`s handed to the extractor exactly as `receiver::upload` does,
//! and the upload body run through it whole and split, with the extract target's containment
//! checks (planted symlinks named `link` and `x.txt`, which a sender can announce).
//! Input: [config byte][plist length, 2 bytes big-endian][plist][upload body].
#![no_main]

use airdrop_fuzz::{Config, Scratch, whole_and_split_with};
use airdrop_proto::wire::{self, AskInfo, DiscoverReply};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static SCRATCH: LazyLock<Scratch> = LazyLock::new(|| Scratch::new("ask", true));

fuzz_target!(|data: &[u8]| {
    let [cfg, hi, lo, rest @ ..] = data else { return };
    let len = (usize::from(*hi) << 8 | usize::from(*lo)).min(rest.len());
    let (plist, body) = rest.split_at(len);
    // The sender side reads a receiver's /Discover reply with the same plist reader.
    let _ = DiscoverReply::parse(plist);
    let loaded = wire::loads(plist);
    let Ok(info) = AskInfo::parse(plist) else {
        assert!(loaded.is_err(), "a dictionary was refused as an /Ask");
        return;
    };
    let _ = info.sender_label();
    let roots: Vec<String> = info.files.iter().map(|f| f.bom_path.clone()).collect();
    let names: Vec<String> = info.files.iter().map(|f| f.name.clone()).collect();
    whole_and_split_with(&SCRATCH, Config::from_byte(*cfg), body, &roots, &names);
});
