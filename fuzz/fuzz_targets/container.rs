//! dvzip and gzip decoding in front of the cpio parser: the first byte picks dvzip (odd) or
//! sniffing (gzip or raw) and the split. Run with a malloc limit (see docs/TESTING.md): a
//! small body that inflates without bound fails as an oversized allocation or a timeout.
#![no_main]

use airdrop_fuzz::{Config, Scratch, whole_and_split};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static SCRATCH: LazyLock<Scratch> = LazyLock::new(|| Scratch::new("container", false));

fuzz_target!(|data: &[u8]| {
    let Some((&cfg, body)) = data.split_first() else { return };
    whole_and_split(&SCRATCH, Config::from_byte(cfg), body);
});
