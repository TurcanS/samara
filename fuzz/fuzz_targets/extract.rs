//! Full extraction into a scratch folder whose download folder holds two planted symlinks
//! with announced names (`link -> ../outside`, `x.txt -> ../outside/x.txt`). After every run:
//! nothing beside the download folder, nothing through a symlink, the planted links intact,
//! only files and folders created, nothing left by a failed transfer, and the same result
//! whole and split.
#![no_main]

use airdrop_fuzz::{Config, Scratch, whole_and_split};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static SCRATCH: LazyLock<Scratch> = LazyLock::new(|| Scratch::new("extract", true));

fuzz_target!(|data: &[u8]| {
    let Some((&cfg, body)) = data.split_first() else { return };
    whole_and_split(&SCRATCH, Config::from_byte(cfg), body);
});
