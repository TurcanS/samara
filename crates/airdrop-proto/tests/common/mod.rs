//! Builders for the archives a sender streams, and a temporary download folder.
#![allow(dead_code)]

use airdrop_proto::extract::{ExtractError, Extractor};
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub const FILE: u32 = 0o100644;
pub const EXEC: u32 = 0o100755;
pub const DIR: u32 = 0o040755;
pub const SYMLINK: u32 = 0o120777;

/// A fresh folder under the target dir's temp area, removed on drop. Every test gets its own.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::env::temp_dir().join(format!("airdrop-proto-test-{}-{}-{tag}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("temp dir");
        Self(base)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// A subfolder used as the download folder, so tests can check nothing lands beside it.
    pub fn dest(&self) -> PathBuf {
        let d = self.0.join("dest");
        std::fs::create_dir_all(&d).expect("dest");
        d
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One odc member: header, name with its NUL, data.
pub fn odc(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
    odc_raw(name, mode, data.len() as u64, data)
}

/// An odc member whose header claims `size` whatever `data` holds.
pub fn odc_raw(name: &[u8], mode: u32, size: u64, data: &[u8]) -> Vec<u8> {
    let mut h =
        format!("070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}", 0, 1, mode, 501, 20, 1, 0, 1_700_000_000u64, name.len() + 1, size)
            .into_bytes();
    h.extend_from_slice(name);
    h.push(0);
    h.extend_from_slice(data);
    h
}

/// One newc member, with its 4-byte padding after the name and the data.
pub fn newc(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
    let mut h = format!(
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        1,
        mode,
        0,
        0,
        1,
        1_700_000_000u32,
        data.len(),
        0,
        0,
        0,
        0,
        name.len() + 1,
        0
    )
    .into_bytes();
    h.extend_from_slice(name);
    h.push(0);
    while h.len() % 4 != 0 {
        h.push(0);
    }
    h.extend_from_slice(data);
    while h.len() % 4 != 0 {
        h.push(0);
    }
    h
}

pub fn trailer() -> Vec<u8> {
    odc(b"TRAILER!!!", 0, b"")
}

pub fn newc_trailer() -> Vec<u8> {
    newc(b"TRAILER!!!", 0, b"")
}

/// A complete odc archive: the root `.`, the members, the trailer.
pub fn archive(members: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = odc(b".", DIR, b"");
    for (name, mode, data) in members {
        out.extend(odc(name.as_bytes(), *mode, data));
    }
    out.extend(trailer());
    out
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

pub fn stored_block(data: &[u8]) -> Vec<u8> {
    let mut out = (0x8000_0000u32 | data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

pub fn deflated_block(data: &[u8]) -> Vec<u8> {
    let z = zlib(data);
    let mut out = (z.len() as u32).to_be_bytes().to_vec();
    out.extend(z);
    out
}

/// dvzip with blocks of `block` bytes, alternating stored and deflated when `mixed`.
pub fn dvzip(cpio: &[u8], block: usize, mixed: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, piece) in cpio.chunks(block).enumerate() {
        out.extend(if mixed && i % 2 == 1 { deflated_block(piece) } else { stored_block(piece) });
    }
    out
}

pub fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// An extractor for items announced as flat `./<name>` (what a Mac and our sender build).
pub fn flat(dest: &Path, dvzip: bool, names: &[&str]) -> Extractor {
    let roots: Vec<String> = names.iter().map(|n| format!("./{n}")).collect();
    Extractor::new(dest, dvzip, &roots, &strings(names))
}

/// Feed `body` in pieces of `piece` bytes, then finish.
pub fn run(ex: &mut Extractor, body: &[u8], piece: usize) -> Result<Vec<PathBuf>, ExtractError> {
    for p in body.chunks(piece.max(1)) {
        ex.feed(p)?;
    }
    ex.finish()
}

pub fn unsafe_msg<T: std::fmt::Debug>(r: Result<T, ExtractError>) -> String {
    match r {
        Err(ExtractError::Unsafe(m)) => m,
        other => panic!("expected an Unsafe error, got {other:?}"),
    }
}

/// Every path under `root` (relative, sorted), folders with a trailing `/`.
pub fn listing(root: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let rel = e.path().strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let ft = e.file_type().unwrap();
            if ft.is_dir() {
                out.push(format!("{rel}/"));
                walk(base, &e.path(), out);
            } else {
                out.push(rel);
            }
        }
    }
    let mut out = vec![];
    walk(root, root, &mut out);
    out.sort();
    out
}

/// A small deterministic PRNG (xorshift64*), so mutation tests need no extra crates.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    /// Flip, insert, delete, or overwrite with an interesting byte, a few times.
    pub fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut v = input.to_vec();
        for _ in 0..1 + self.below(4) {
            const INTERESTING: &[u8] = b"0127/.\0\xff\x80\r\n:7";
            match self.below(5) {
                0 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] ^= 1 << self.below(8);
                }
                1 => {
                    let i = self.below(v.len() + 1);
                    v.insert(i, INTERESTING[self.below(INTERESTING.len())]);
                }
                2 if !v.is_empty() => {
                    let i = self.below(v.len());
                    let n = self.below(16).min(v.len() - i);
                    v.drain(i..i + n);
                }
                3 if !v.is_empty() => {
                    let i = self.below(v.len());
                    v[i] = INTERESTING[self.below(INTERESTING.len())];
                }
                _ => {
                    let n = self.below(v.len() + 1);
                    v.truncate(n);
                }
            }
        }
        v
    }
}
