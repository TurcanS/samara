//! Shared driver for the extraction fuzz targets: one /Upload body run through
//! `Extractor` into a scratch folder, whole and split, with the invariants the receiver
//! relies on checked after each run.

use airdrop_proto::extract::{ExtractError, Extractor};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};

/// The /Ask `FileName`s every run allows: the names the QA suite's payloads and the seeds use,
/// plus `link` and `x.txt`, which the containment check plants as symlinks.
pub const NAMES: &[&str] = &[
    "a", "d", "ok.txt", "photo.jpg", "IMG_0042.HEIC", "IMG_0100.JPG", "IMG_1515.MOV", "IMG_1615.jpg",
    "IMG_1616.HEIC", "IMG_1606.MOV", "link", "x.txt",
];

/// The /Ask `FileBomPath`s: flat items and the iPhone staging trees of the QA suite.
pub const ROOTS: &[&str] = &[
    "./a",
    "./d",
    "./ok.txt",
    "./PHMediaFormatConversionRequest-00000000-6FBC-4751-8B1D-1D151D8861E6/IMG_1615.jpg",
    "./Containers/Data/PluginKitPlugin/62106086-43ED-42CB-81B4-BAB72CF52DB7/tmp/NSIRD_AirDrop_8QSEsJ/IMG_1616.HEIC",
    "./Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-453048FD-117C-4F62-BF48-E2157C8A266A/IMG_1606.MOV",
];

/// How one body is fed: the first input byte picks the container and the split.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The Content-Type said dvzip; otherwise gzip or raw is sniffed.
    pub dvzip: bool,
    /// Size of each `feed` in the split run (1..=128 bytes).
    pub piece: usize,
}

impl Config {
    pub fn from_byte(b: u8) -> Self {
        Self { dvzip: b & 1 != 0, piece: 1 + (b >> 1) as usize }
    }
}

/// What a run left behind, comparable across runs into the same folder.
#[derive(Debug)]
pub struct Outcome {
    /// `finish()`'s saved paths, or the error kind and message.
    pub result: Result<Vec<PathBuf>, (bool, String)>,
    /// Every entry under the download folder: relative path, kind, and file contents.
    pub tree: Vec<(PathBuf, char, Vec<u8>)>,
}

/// A scratch folder per process and tag: `<tmp>/airdrop-fuzz-<pid>-<tag>/{dest,outside}`.
pub struct Scratch {
    pub base: PathBuf,
    pub dest: PathBuf,
    pub outside: PathBuf,
    /// Plant symlinks in the download folder before each run.
    plant: bool,
}

impl Scratch {
    pub fn new(tag: &str, plant: bool) -> Self {
        let base = std::env::temp_dir().join(format!("airdrop-fuzz-{}-{tag}", std::process::id()));
        Self { dest: base.join("dest"), outside: base.join("outside"), base, plant }
    }

    /// Empty both folders and plant the symlinks: `dest/link -> ../outside` (an announced
    /// folder name) and `dest/x.txt -> ../outside/x.txt` (an announced file name, dangling).
    pub fn reset(&self) {
        let _ = fs::remove_dir_all(&self.base);
        fs::create_dir_all(&self.dest).expect("dest");
        fs::create_dir_all(&self.outside).expect("outside");
        if self.plant {
            symlink("../outside", self.dest.join("link")).expect("plant link");
            symlink("../outside/x.txt", self.dest.join("x.txt")).expect("plant x.txt");
        }
    }

    fn planted(&self, rel: &Path) -> Option<&'static str> {
        if !self.plant {
            return None;
        }
        match rel.to_str() {
            Some("link") => Some("../outside"),
            Some("x.txt") => Some("../outside/x.txt"),
            _ => None,
        }
    }

    /// Run `data` through an extractor, `piece` bytes per feed (`None`: in one feed), with the
    /// fixed /Ask names and roots.
    pub fn run(&self, cfg: Config, data: &[u8], piece: Option<usize>) -> Outcome {
        self.run_with(cfg, data, piece, &fixed(ROOTS), &fixed(NAMES))
    }

    /// As `run`, with the /Ask `FileBomPath`s and `FileName`s a sender chose.
    pub fn run_with(&self, cfg: Config, data: &[u8], piece: Option<usize>, roots: &[String], names: &[String]) -> Outcome {
        self.reset();
        let mut ex = Extractor::new(&self.dest, cfg.dvzip, roots, names);
        let fed = match piece {
            None => ex.feed(data),
            Some(n) => data.chunks(n).try_for_each(|p| ex.feed(p)),
        };
        let result = fed.and_then(|()| ex.finish());
        let written = ex.bytes_written();
        assert!(ex.members().len() <= 10_000, "members list grew past its cap");
        if !cfg.dvzip && data.get(..2) != Some(&[0x1f, 0x8b]) {
            assert!(written <= data.len() as u64, "raw cpio wrote {written} bytes from {} of input", data.len());
        }
        let result = result.map_err(|e| (matches!(e, ExtractError::Unsafe(_)), e.to_string()));
        if let Ok(saved) = &result {
            for p in saved {
                assert!(p.starts_with(&self.dest) && p.parent() == Some(&self.dest), "saved {p:?} is not a top-level item");
                assert!(fs::symlink_metadata(p).is_ok(), "saved {p:?} does not exist");
            }
        }
        drop(ex); // on an error this removes what the transfer wrote
        let tree = self.check();
        if result.is_err() {
            // An unfinished transfer leaves nothing (Extractor's Drop → abort).
            let left: Vec<_> = tree.iter().filter(|(p, ..)| self.planted(p).is_none()).collect();
            assert!(left.is_empty(), "failed transfer {result:?} left {left:?}");
        }
        Outcome { result, tree }
    }

    /// The containment invariants; returns the download folder's tree.
    fn check(&self) -> Vec<(PathBuf, char, Vec<u8>)> {
        // Nothing beside the two folders, nothing in `outside` (the planted links point there).
        let mut top: Vec<_> = fs::read_dir(&self.base).unwrap().map(|e| e.unwrap().file_name()).collect();
        top.sort();
        assert_eq!(top, ["dest", "outside"], "something was written beside the download folder");
        let outside: Vec<_> = fs::read_dir(&self.outside).unwrap().map(|e| e.unwrap().path()).collect();
        assert!(outside.is_empty(), "written through a symlink: {outside:?}");
        let mut tree = vec![];
        walk(&self.dest, &self.dest, &mut tree);
        for (rel, kind, content) in &tree {
            match self.planted(rel) {
                Some(target) => {
                    assert_eq!(*kind, 'l', "planted {rel:?} was replaced");
                    assert_eq!(content.as_slice(), target.as_bytes(), "planted {rel:?} was retargeted");
                }
                None => assert!(*kind == 'f' || *kind == 'd', "extraction made {rel:?} of kind {kind}"),
            }
        }
        if self.plant {
            for p in ["link", "x.txt"] {
                assert!(tree.iter().any(|(r, ..)| r == Path::new(p)), "planted {p} was removed");
            }
        }
        tree.sort();
        tree
    }
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, char, Vec<u8>)>) {
    for e in fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let rel = path.strip_prefix(root).unwrap().to_path_buf();
        let meta = fs::symlink_metadata(&path).unwrap();
        let ft = meta.file_type();
        if ft.is_symlink() {
            out.push((rel, 'l', fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()));
        } else if ft.is_dir() {
            out.push((rel, 'd', vec![]));
            walk(root, &path, out);
        } else if ft.is_file() {
            assert_eq!(meta.nlink(), 1, "{rel:?} kept a second hard link");
            let mut content = vec![];
            fs::File::open(&path).unwrap().read_to_end(&mut content).unwrap();
            out.push((rel, 'f', content));
        } else {
            out.push((rel, '?', vec![]));
        }
    }
}

fn fixed(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// Run whole and split into the same folder; the answer must not depend on the split.
pub fn whole_and_split(scratch: &Scratch, cfg: Config, data: &[u8]) {
    whole_and_split_with(scratch, cfg, data, &fixed(ROOTS), &fixed(NAMES));
}

/// As `whole_and_split`, with the /Ask `FileBomPath`s and `FileName`s a sender chose.
pub fn whole_and_split_with(scratch: &Scratch, cfg: Config, data: &[u8], roots: &[String], names: &[String]) {
    let whole = scratch.run_with(cfg, data, None, roots, names);
    let split = scratch.run_with(cfg, data, Some(cfg.piece), roots, names);
    // Which check fires first may differ (flate2 hands output on one write late, so a corrupt
    // gzip stream fails as bad deflate in one read and as a bad cpio header byte-wise): the
    // error's kind must agree, its message need not.
    let kind = |o: &Outcome| o.result.as_ref().map_err(|(unsafe_, _)| *unsafe_).cloned();
    assert!(kind(&whole) == kind(&split) && whole.tree == split.tree,
        "the outcome depends on how the body was split ({} bytes per feed):\n whole: {whole:?}\n split: {split:?}", cfg.piece);
    let _ = fs::remove_dir_all(&scratch.base);
}
