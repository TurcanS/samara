//! cpio header and stream parsing (odc and newc) on a raw body: the first byte picks the
//! split, the rest is the archive. Whole and split runs must agree; raw cpio never writes
//! more bytes than it was given.
#![no_main]

use airdrop_fuzz::{Config, Scratch, whole_and_split};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static SCRATCH: LazyLock<Scratch> = LazyLock::new(|| Scratch::new("cpio", false));

fuzz_target!(|data: &[u8]| {
    let Some((&cfg, body)) = data.split_first() else { return };
    if body.starts_with(&[0x1f, 0x8b]) {
        return; // gzip: the container target's
    }
    whole_and_split(&SCRATCH, Config { dvzip: false, ..Config::from_byte(cfg) }, body);
});
