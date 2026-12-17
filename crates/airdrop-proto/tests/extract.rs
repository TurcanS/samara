//! The receiving side of /Upload: what lands in the download folder for well-formed,
//! iPhone-shaped and hostile archives.

mod common;

use airdrop_proto::extract::{ExtractError, Extractor};
use common::*;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::time::{Duration, Instant, UNIX_EPOCH};

// ---- well-formed archives ----------------------------------------------------------

#[test]
fn flat_file_is_saved_with_its_bytes_mode_and_mtime() {
    let t = TempDir::new("flat");
    let dest = t.dest();
    let body = archive(&[("./a.txt", FILE, b"hello"), ("./run.sh", EXEC, b"#!/bin/sh\n")]);
    let mut ex = flat(&dest, false, &["a.txt", "run.sh"]);
    let saved = run(&mut ex, &body, body.len()).unwrap();
    assert_eq!(saved, vec![dest.join("a.txt"), dest.join("run.sh")]);
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"hello");
    assert_eq!(fs::metadata(dest.join("a.txt")).unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(dest.join("run.sh")).unwrap().permissions().mode() & 0o777, 0o755);
    let mtime = fs::metadata(dest.join("a.txt")).unwrap().modified().unwrap();
    assert_eq!(mtime, UNIX_EPOCH + Duration::from_secs(1_700_000_000));
    assert_eq!(ex.bytes_written(), 15);
    assert!(ex.is_done());
    assert_eq!(listing(&dest), ["a.txt", "run.sh"]);
}

#[test]
fn folder_tree_is_rebuilt() {
    let t = TempDir::new("tree");
    let dest = t.dest();
    let body = archive(&[
        ("./Album", DIR, b""),
        ("./Album/one.jpg", FILE, b"1"),
        ("./Album/sub", DIR, b""),
        ("./Album/sub/two.jpg", FILE, b"22"),
        ("./Album/deeper/implied/three.jpg", FILE, b"333"), // parents without their own entries
        ("./Album/empty", DIR, b""),
    ]);
    let mut ex = flat(&dest, false, &["Album"]);
    assert_eq!(run(&mut ex, &body, 7).unwrap(), vec![dest.join("Album")]);
    assert_eq!(
        listing(&dest),
        [
            "Album/",
            "Album/deeper/",
            "Album/deeper/implied/",
            "Album/deeper/implied/three.jpg",
            "Album/empty/",
            "Album/one.jpg",
            "Album/sub/",
            "Album/sub/two.jpg"
        ]
    );
    assert_eq!(fs::read(dest.join("Album/deeper/implied/three.jpg")).unwrap(), b"333");
}

#[test]
fn newc_archives_with_padding_are_read_too() {
    let t = TempDir::new("newc");
    let dest = t.dest();
    let mut body = newc(b".", DIR, b"");
    body.extend(newc(b"./x", FILE, b"abcde")); // 5 bytes: 3 bytes of padding follow
    body.extend(newc(b"./yy", FILE, b"0123"));
    body.extend(newc_trailer());
    let mut ex = flat(&dest, false, &["x", "yy"]);
    run(&mut ex, &body, 3).unwrap();
    assert_eq!(fs::read(dest.join("x")).unwrap(), b"abcde");
    assert_eq!(fs::read(dest.join("yy")).unwrap(), b"0123");
}

#[test]
fn any_split_of_the_body_gives_the_same_files() {
    let data: Vec<u8> = (0..70_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let body = archive(&[("./d", DIR, b""), ("./d/big.bin", FILE, &data), ("./d/small", FILE, b"s"), ("./top", FILE, b"t")]);
    for piece in [1, 2, 3, 75, 76, 77, 4096, 65_536, body.len()] {
        let t = TempDir::new("split");
        let dest = t.dest();
        let mut ex = flat(&dest, false, &["d", "top"]);
        run(&mut ex, &body, piece).unwrap();
        assert_eq!(fs::read(dest.join("d/big.bin")).unwrap(), data, "piece {piece}");
        assert_eq!(listing(&dest), ["d/", "d/big.bin", "d/small", "top"], "piece {piece}");
    }
}

#[test]
fn bytes_after_the_trailer_are_ignored() {
    let t = TempDir::new("after");
    let dest = t.dest();
    let mut body = archive(&[("./a", FILE, b"a")]);
    body.extend(vec![0u8; 1000]);
    body.extend(odc(b"./evil", FILE, b"late"));
    let mut ex = flat(&dest, false, &["a", "evil"]);
    run(&mut ex, &body, 64).unwrap();
    assert_eq!(listing(&dest), ["a"]);
}

#[test]
fn members_are_listed_for_dump_and_capped() {
    let t = TempDir::new("members");
    let dest = t.dest();
    let mut body = odc(b".", DIR, b"");
    for _ in 0..10_050 {
        body.extend(odc(b"./._sidecar", FILE, b"")); // skipped, but listed
    }
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["x"]);
    run(&mut ex, &body, 1 << 20).unwrap();
    assert_eq!(ex.members().len(), 10_000);
    assert_eq!(ex.members()[0].name, ".");
    assert_eq!(ex.members()[1].mode, FILE);
}

// ---- iPhone layouts ----------------------------------------------------------------

const NSIRD: &str = "./Containers/Data/PluginKitPlugin/7C1B/tmp/NSIRD_AirDrop_aB3dEf";

fn staged(dir: &str, name: &str, data: &[u8], sidecar: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let parts: Vec<&str> = dir.split('/').collect();
    for i in 2..=parts.len() {
        out.extend(odc(parts[..i].join("/").as_bytes(), DIR, b""));
    }
    if sidecar {
        out.extend(odc(format!("{dir}/._{name}").as_bytes(), FILE, &[0u8; 1800]));
    }
    out.extend(odc(format!("{dir}/{name}").as_bytes(), FILE, data));
    out
}

#[test]
fn iphone_staging_folders_and_sidecars_are_dropped() {
    let t = TempDir::new("nsird");
    let dest = t.dest();
    let mut body = odc(b".", 0o040711, b"");
    body.extend(staged(NSIRD, "IMG_0001.HEIC", b"heic", true));
    body.extend(staged("./Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-0A1B", "IMG_0002.MOV", b"mov", false));
    body.extend(trailer());
    let roots = strings(&[&format!("{NSIRD}/IMG_0001.HEIC"), "./Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-0A1B/IMG_0002.MOV"]);
    let mut ex = Extractor::new(&dest, true, &roots, &strings(&["IMG_0001.HEIC", "IMG_0002.MOV"]));
    let body = dvzip(&body, 64 * 1024, true);
    run(&mut ex, &body, 1000).unwrap();
    assert_eq!(listing(&dest), ["IMG_0001.HEIC", "IMG_0002.MOV"]);
    assert_eq!(fs::read(dest.join("IMG_0001.HEIC")).unwrap(), b"heic");
}

#[test]
fn staging_folder_is_dropped_even_without_a_matching_root() {
    // FileBomPath "./NSIRD_x/a.jpg" is not given: the leading staging folder still goes.
    let t = TempDir::new("nsird2");
    let dest = t.dest();
    let body = archive(&[
        ("./NSIRD_screenshots_x", DIR, b""),
        ("./NSIRD_screenshots_x/a.jpg", FILE, b"a"),
        ("./NSIRD_screenshots_x/PHMediaFormatConversionRequest-1/b.jpg", FILE, b"b"),
    ]);
    let mut ex = Extractor::new(&dest, false, &[], &strings(&["a.jpg", "b.jpg"]));
    run(&mut ex, &body, 50).unwrap();
    assert_eq!(listing(&dest), ["a.jpg", "b.jpg"]);
}

#[test]
fn same_name_in_two_staging_folders_gets_a_numbered_name() {
    let t = TempDir::new("twice");
    let dest = t.dest();
    let other = "./Containers/Data/PluginKitPlugin/7C1B/tmp/NSIRD_AirDrop_zzzzzz";
    let mut body = odc(b".", DIR, b"");
    body.extend(staged(NSIRD, "IMG.HEIC", b"first", true));
    body.extend(staged(other, "IMG.HEIC", b"second", true));
    body.extend(trailer());
    let roots = strings(&[&format!("{NSIRD}/IMG.HEIC"), &format!("{other}/IMG.HEIC")]);
    let mut ex = Extractor::new(&dest, false, &roots, &strings(&["IMG.HEIC", "IMG.HEIC"]));
    let saved = run(&mut ex, &body, 333).unwrap();
    assert_eq!(saved, vec![dest.join("IMG.HEIC"), dest.join("IMG (1).HEIC")]);
    assert_eq!(fs::read(dest.join("IMG (1).HEIC")).unwrap(), b"second");
}

#[test]
fn appledouble_and_macosx_are_skipped_anywhere() {
    let t = TempDir::new("dbl");
    let dest = t.dest();
    let body = archive(&[
        ("./d", DIR, b""),
        ("./d/._x", FILE, b"meta"),
        ("./d/x", FILE, b"x"),
        ("./d/__MACOSX", DIR, b""),
        ("./d/__MACOSX/y", FILE, b"y"),
        ("./._d", FILE, b"meta"),
    ]);
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 10).unwrap();
    assert_eq!(listing(&dest), ["d/", "d/x"]);
}

// ---- name clashes ------------------------------------------------------------------

#[test]
fn existing_files_are_never_overwritten() {
    let t = TempDir::new("clash");
    let dest = t.dest();
    for name in ["photo.jpg", "photo (1).jpg", ".bashrc", "a.tar.gz", "Folder", "noext"] {
        fs::write(dest.join(name), b"mine").unwrap();
    }
    let body = archive(&[
        ("./photo.jpg", FILE, b"new"),
        ("./.bashrc", FILE, b"new"),
        ("./a.tar.gz", FILE, b"new"),
        ("./Folder", DIR, b""),
        ("./Folder/f", FILE, b"new"),
        ("./noext", FILE, b"new"),
    ]);
    let mut ex = flat(&dest, false, &["photo.jpg", ".bashrc", "a.tar.gz", "Folder", "noext"]);
    let saved = run(&mut ex, &body, 100).unwrap();
    let names: Vec<_> = saved.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["photo (2).jpg", ".bashrc (1)", "a.tar (1).gz", "Folder (1)", "noext (1)"]);
    for name in ["photo.jpg", "photo (1).jpg", ".bashrc", "a.tar.gz", "Folder", "noext"] {
        assert_eq!(fs::read(dest.join(name)).unwrap(), b"mine", "{name} was touched");
    }
    assert_eq!(fs::read(dest.join("Folder (1)/f")).unwrap(), b"new");
}

#[test]
fn many_copies_of_one_name_cost_linear_time() {
    // Regression: each copy used to try every taken "x (n).txt" again (3000 copies: 4.3 s).
    let t = TempDir::new("copies");
    let dest = t.dest();
    let n = 3000;
    let mut body = odc(b"./d", DIR, b"");
    for _ in 0..n {
        body.extend(odc(b"./d/x.txt", FILE, b"x"));
    }
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["d"]);
    let started = Instant::now();
    run(&mut ex, &body, 1 << 20).unwrap();
    let took = started.elapsed();
    assert_eq!(fs::read_dir(dest.join("d")).unwrap().count(), n);
    assert!(dest.join(format!("d/x ({}).txt", n - 1)).exists());
    assert!(took < Duration::from_secs(2), "{n} copies of one name took {took:?}");
}

#[test]
fn files_named_like_partial_files_do_not_slow_later_ones_down() {
    let t = TempDir::new("parts");
    let dest = t.dest();
    let mut body = odc(b"./d", DIR, b"");
    body.extend(odc(b"./d/.x.airdrop-part", FILE, b"p"));
    for i in 1..2000 {
        body.extend(odc(format!("./d/.x.airdrop-part.{i}").as_bytes(), FILE, b"p"));
    }
    for _ in 0..2000 {
        body.extend(odc(b"./d/x", FILE, b"x"));
    }
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["d"]);
    let started = Instant::now();
    run(&mut ex, &body, 1 << 20).unwrap();
    assert!(started.elapsed() < Duration::from_secs(3), "took {:?}", started.elapsed());
    assert_eq!(fs::read_dir(dest.join("d")).unwrap().count(), 4000);
}

#[test]
fn a_file_where_the_archive_later_wants_a_folder_is_a_conflict() {
    let t = TempDir::new("conflict");
    let dest = t.dest();
    let body = archive(&[("./d/x", FILE, b"x"), ("./d/x/y", FILE, b"y")]);
    let mut ex = flat(&dest, false, &["d"]);
    assert!(unsafe_msg(run(&mut ex, &body, 100)).contains("path conflict"));
    drop(ex);
    assert_eq!(listing(&dest), Vec::<String>::new());
}

#[test]
fn a_folder_entry_then_a_file_of_the_same_name_gets_a_numbered_name() {
    let t = TempDir::new("dirfile");
    let dest = t.dest();
    let body = archive(&[("./d/x", DIR, b""), ("./d/x", FILE, b"f")]);
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 100).unwrap();
    assert_eq!(listing(&dest), ["d/", "d/x (1)", "d/x/"]);
}

// ---- hostile archives --------------------------------------------------------------

fn refused(names: &[&str], members: &[(&str, u32, &[u8])]) -> String {
    let t = TempDir::new("refused");
    let dest = t.dest();
    let body = archive(members);
    let mut ex = flat(&dest, false, names);
    let msg = unsafe_msg(run(&mut ex, &body, 13));
    drop(ex);
    assert_eq!(listing(t.path()), ["dest/"], "something was left behind for {members:?}");
    msg
}

#[test]
fn absolute_paths_are_refused() {
    for name in ["/etc/passwd", "//etc/x", "/tmp"] {
        let msg = refused(&["a", "passwd", "x", "tmp"], &[("./a", FILE, b"a"), (name, FILE, b"pwned")]);
        assert!(msg.contains("absolute path"), "{name}: {msg}");
    }
}

#[test]
fn dot_dot_anywhere_is_refused() {
    for name in ["..", "../x", "./../x", "./a/../../x", "./a/..", "a/b/../c", "./a/./../../../x", "..//x"] {
        let msg = refused(&["a", "x", ".."], &[("./a", DIR, b""), (name, FILE, b"pwned")]);
        assert!(msg.contains("path traversal"), "{name}: {msg}");
    }
}

#[test]
fn dot_dot_inside_a_name_is_just_a_name() {
    let t = TempDir::new("dotsname");
    let dest = t.dest();
    let body = archive(&[("./a..b", FILE, b"1"), ("./...", FILE, b"2"), ("./..x", FILE, b"3")]);
    let mut ex = flat(&dest, false, &["a..b", "...", "..x"]);
    run(&mut ex, &body, 100).unwrap();
    assert_eq!(listing(&dest), ["...", "..x", "a..b"]);
}

#[test]
fn unannounced_items_are_refused_and_earlier_files_removed() {
    let msg = refused(&["photo.jpg"], &[("./photo.jpg", FILE, b"ok"), ("./malware.desktop", FILE, b"[Desktop Entry]")]);
    assert!(msg.contains("not an item the sender announced"), "{msg}");
    // A name that only starts like an announced one is another name.
    let msg = refused(&["photo"], &[("./photo.jpg", FILE, b"x")]);
    assert!(msg.contains("not an item"), "{msg}");
}

#[test]
fn nul_inside_a_name_is_refused() {
    let t = TempDir::new("nul");
    let dest = t.dest();
    let mut body = odc(b".", DIR, b"");
    body.extend(odc(b"./a\0b", FILE, b"x"));
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["a"]);
    assert!(unsafe_msg(run(&mut ex, &body, 100)).contains("NUL"));
}

#[test]
fn symlinks_devices_fifos_and_sockets_are_never_created() {
    let t = TempDir::new("special");
    let dest = t.dest();
    let body = archive(&[
        ("./d", DIR, b""),
        ("./d/link", SYMLINK, b"/etc/passwd"),
        ("./d/escape", SYMLINK, b"../../.."),
        ("./d/tty", 0o020666, b""),
        ("./d/sda", 0o060660, b""),
        ("./d/fifo", 0o010644, b""),
        ("./d/sock", 0o140755, b""),
        ("./d/nokind", 0o000644, b"data"),
        ("./d/real", FILE, b"r"),
        ("./toplink", SYMLINK, b"/"),
    ]);
    let mut ex = flat(&dest, false, &["d", "toplink"]);
    run(&mut ex, &body, 9).unwrap();
    assert_eq!(listing(&dest), ["d/", "d/real"]);
}

#[test]
fn a_symlink_entry_followed_by_a_file_through_it_stays_inside() {
    // Classic tar attack: "d/l -> /tmp/x" then "d/l/pwned". The link is never made, so the
    // file lands in a real folder "d/l".
    let t = TempDir::new("linkthrough");
    let dest = t.dest();
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let body = archive(&[("./d/l", SYMLINK, outside.to_str().unwrap().as_bytes()), ("./d/l/pwned", FILE, b"x")]);
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 100).unwrap();
    assert_eq!(listing(&dest), ["d/", "d/l/", "d/l/pwned"]);
    assert_eq!(listing(&outside), Vec::<String>::new());
}

#[test]
fn a_symlink_already_in_the_download_folder_is_never_followed() {
    let t = TempDir::new("planted");
    let dest = t.dest();
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, dest.join("d")).unwrap();
    symlink(outside.join("f"), dest.join("f")).unwrap();
    let body = archive(&[("./d/x", FILE, b"x"), ("./f", FILE, b"f")]);
    let mut ex = flat(&dest, false, &["d", "f"]);
    let saved = run(&mut ex, &body, 100).unwrap();
    assert_eq!(saved, vec![dest.join("d (1)"), dest.join("f (1)")]);
    assert_eq!(listing(&outside), Vec::<String>::new());
    assert!(fs::symlink_metadata(dest.join("d")).unwrap().file_type().is_symlink());
}

#[test]
fn hard_link_members_are_plain_files() {
    // odc hard links repeat the inode with nlink > 1; we never link, each is its own file.
    let t = TempDir::new("hardlink");
    let dest = t.dest();
    let member = |name: &[u8], data: &[u8]| {
        let mut h = format!("070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}", 0, 42, FILE, 0, 0, 2, 0, 0, name.len() + 1, data.len())
            .into_bytes();
        h.extend_from_slice(name);
        h.push(0);
        h.extend_from_slice(data);
        h
    };
    let mut body = member(b"./d/a", b"same");
    body.extend(member(b"./d/b", b"same"));
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 100).unwrap();
    assert_eq!(fs::metadata(dest.join("d/a")).unwrap().nlink(), 1);
    assert_eq!(fs::read(dest.join("d/b")).unwrap(), b"same");
}

#[test]
fn deep_names_are_refused_before_any_folder_is_made() {
    // Regression: 2000 one-letter folders in one 4 KiB name took 0.4 s and 4 MiB to unpack,
    // and an 800 KB archive of them exhausted memory.
    let t = TempDir::new("deep");
    let dest = t.dest();
    let mut name = b"./d".to_vec();
    for _ in 0..200 {
        name.extend_from_slice(b"/a");
    }
    let mut body = odc(&name, FILE, b"x");
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["d"]);
    let started = Instant::now();
    assert!(unsafe_msg(run(&mut ex, &body, 1 << 20)).contains("deep"));
    assert!(started.elapsed() < Duration::from_millis(500));
    drop(ex);
    assert_eq!(listing(&dest), Vec::<String>::new());
}

#[test]
fn names_up_to_the_depth_limit_still_work_and_are_cleaned_up() {
    let t = TempDir::new("deep-ok");
    let dest = t.dest();
    let mut body = Vec::new();
    for i in 0..50 {
        let mut name = format!("./d/{i}").into_bytes();
        for _ in 0..125 {
            name.extend_from_slice(b"/a");
        }
        body.extend(odc(&name, FILE, b"x")); // 128 components with the leading "."
    }
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 1 << 20).unwrap();
    ex.abort();
    assert_eq!(listing(&dest), Vec::<String>::new());
}

#[test]
fn bad_name_lengths_are_refused() {
    for namesize in [0usize, 4097, 0o777777] {
        let t = TempDir::new("namesize");
        let dest = t.dest();
        let mut body = format!("070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}", 0, 0, FILE, 0, 0, 1, 0, 0, namesize, 0).into_bytes();
        body.extend(vec![b'a'; 64]);
        let mut ex = flat(&dest, false, &["a"]);
        assert_eq!(unsafe_msg(run(&mut ex, &body, 100)), "bad name length", "namesize {namesize}");
    }
}

#[test]
fn a_name_without_its_nul_is_still_read_exactly() {
    let t = TempDir::new("nonul");
    let dest = t.dest();
    let name = b"./abc";
    let mut body = format!("070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}", 0, 0, FILE, 0, 0, 1, 0, 0, name.len(), 3).into_bytes();
    body.extend_from_slice(name);
    body.extend_from_slice(b"xyz");
    body.extend(trailer());
    let mut ex = flat(&dest, false, &["abc"]);
    run(&mut ex, &body, 100).unwrap();
    assert_eq!(fs::read(dest.join("abc")).unwrap(), b"xyz");
}

#[test]
fn corrupt_header_fields_are_refused() {
    // Byte offsets of the odc numeric fields we read: mode, mtime, namesize, filesize.
    let good = odc(b"./a", FILE, b"x");
    for (at, what) in [(18usize, "mode"), (48, "mtime"), (59, "namesize"), (65, "filesize")] {
        for bad in [b'8', b'9', b' ', b'-', b'+', b'x', 0u8, 0xff] {
            let mut member = good.clone();
            member[at] = bad;
            let t = TempDir::new("field");
            let dest = t.dest();
            let mut ex = flat(&dest, false, &["a"]);
            let msg = unsafe_msg(run(&mut ex, &member, 100));
            assert_eq!(msg, "corrupt cpio header", "{what} byte {bad:#x}");
        }
    }
}

#[test]
fn newc_with_non_hex_fields_is_refused() {
    let mut member = newc(b"./a", FILE, b"x");
    member[6 + 8 * 6] = b'g'; // filesize
    let t = TempDir::new("newcbad");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["a"]);
    assert_eq!(unsafe_msg(run(&mut ex, &member, 100)), "corrupt cpio header");
}

#[test]
fn bad_magic_is_refused() {
    for magic in [&b"070708"[..], b"070703", b"\x71\xc7\0\0\0\0", b"PK\x03\x04\0\0", b"<html>"] {
        let t = TempDir::new("magic");
        let dest = t.dest();
        let mut body = magic.to_vec();
        body.extend(vec![b'0'; 200]);
        let mut ex = flat(&dest, false, &["a"]);
        assert!(unsafe_msg(run(&mut ex, &body, 100)).contains("not a cpio archive"));
    }
}

#[test]
fn a_huge_size_with_little_data_is_a_truncated_archive() {
    let t = TempDir::new("huge");
    let dest = t.dest();
    let mut body = odc(b".", DIR, b"");
    body.extend(odc_raw(b"./big", FILE, 0o77777777777, b"only this"));
    let mut ex = flat(&dest, false, &["big"]);
    for p in body.chunks(10) {
        ex.feed(p).unwrap();
    }
    assert!(!ex.is_done());
    assert!(dest.read_dir().unwrap().next().is_some(), "the partial file exists while receiving");
    assert_eq!(unsafe_msg(ex.finish()), "archive ended before its trailer");
    drop(ex);
    assert_eq!(listing(&dest), Vec::<String>::new());
}

#[test]
fn a_truncated_archive_leaves_nothing_and_no_partial_file_looks_complete() {
    let data = vec![7u8; 100_000];
    let body = archive(&[("./done.bin", FILE, b"complete"), ("./cut.bin", FILE, &data)]);
    for cut in [1, 6, 75, 80, 90, 150, 200, body.len() - 50_000, body.len() - 20] {
        let t = TempDir::new("trunc");
        let dest = t.dest();
        let mut ex = flat(&dest, false, &["done.bin", "cut.bin"]);
        ex.feed(&body[..cut]).unwrap();
        for e in fs::read_dir(&dest).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            // Only complete files carry their real name.
            match name.as_str() {
                "done.bin" => assert_eq!(fs::read(dest.join(&name)).unwrap(), b"complete"),
                "cut.bin" => assert_eq!(fs::read(dest.join(&name)).unwrap(), data, "cut {cut}"),
                _ => assert!(name.ends_with(".airdrop-part"), "cut {cut}: {name}"),
            }
        }
        assert!(ex.finish().is_err(), "cut {cut}");
        drop(ex);
        assert_eq!(listing(&dest), Vec::<String>::new(), "cut {cut}");
    }
}

#[test]
fn abort_and_drop_remove_published_items_but_not_the_users_files() {
    let t = TempDir::new("abort");
    let dest = t.dest();
    fs::write(dest.join("mine.txt"), b"mine").unwrap();
    fs::create_dir(dest.join("existing")).unwrap();
    let mut body = odc(b"./d/x/y", FILE, b"y");
    body.extend(odc(b"./mine.txt", FILE, b"theirs"));
    let mut ex = flat(&dest, false, &["d", "mine.txt"]);
    ex.feed(&body).unwrap();
    assert_eq!(listing(&dest), ["d/", "d/x/", "d/x/y", "existing/", "mine (1).txt", "mine.txt"]);
    ex.abort();
    assert_eq!(listing(&dest), ["existing/", "mine.txt"]);
    assert_eq!(fs::read(dest.join("mine.txt")).unwrap(), b"mine");

    let mut ex = flat(&dest, false, &["d"]);
    ex.feed(&odc(b"./d/z", FILE, b"z")).unwrap();
    drop(ex); // never finished
    assert_eq!(listing(&dest), ["existing/", "mine.txt"]);
}

#[test]
fn finished_transfers_are_kept_when_dropped() {
    let t = TempDir::new("kept");
    let dest = t.dest();
    let body = archive(&[("./k", FILE, b"k")]);
    let mut ex = flat(&dest, false, &["k"]);
    run(&mut ex, &body, 100).unwrap();
    drop(ex);
    assert_eq!(listing(&dest), ["k"]);
}

#[test]
fn an_empty_or_tiny_upload_is_refused() {
    let t = TempDir::new("empty");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["a"]);
    assert_eq!(unsafe_msg(ex.finish()), "archive ended before its trailer");
    let mut ex = flat(&dest, false, &["a"]);
    ex.feed(b"0").unwrap();
    assert_eq!(unsafe_msg(ex.finish()), "truncated upload");
    let mut ex = flat(&dest, true, &["a"]);
    assert_eq!(unsafe_msg(ex.finish()), "archive ended before its trailer");
}

#[test]
fn a_write_error_is_ours_not_the_senders() {
    let t = TempDir::new("io");
    let missing = t.path().join("not-there");
    let body = archive(&[("./a", FILE, b"a")]);
    let mut ex = flat(&missing, false, &["a"]);
    assert!(matches!(run(&mut ex, &body, 100), Err(ExtractError::Io(_))));
}

// ---- containment under mutation (stable stand-in for the cargo-fuzz target) -----------

/// Seeds with every feature the extractor knows, then thousands of mutations of them: the
/// download folder is the only thing that may change, no symlink, device or partial file
/// stays behind, and a failed transfer leaves the folder as it was.
#[test]
fn mutated_archives_never_write_outside_the_download_folder() {
    let mut seeds: Vec<(bool, Vec<u8>)> = vec![];
    let hostile = archive(&[
        ("./d", DIR, b""),
        ("./d/f", FILE, b"data"),
        ("./d/l", SYMLINK, b"../../x"),
        ("./d/l/x", FILE, b"through"),
        ("./d/../x", FILE, b"up"),
        ("/abs", FILE, b"abs"),
        ("./d/._s", FILE, b"s"),
    ]);
    let ok = archive(&[("./d", DIR, b""), ("./d/f", FILE, b"0123456789"), ("./x", FILE, b"x"), ("./d/sub/g", FILE, b"g")]);
    let mut staged_body = odc(b".", DIR, b"");
    staged_body.extend(staged(NSIRD, "x", b"photo", true));
    staged_body.extend(trailer());
    seeds.push((false, hostile.clone()));
    seeds.push((false, ok.clone()));
    seeds.push((false, gzip(&ok)));
    seeds.push((true, dvzip(&ok, 40, true)));
    seeds.push((true, dvzip(&staged_body, 100, true)));
    let mut newc_body = newc(b"./d/n", FILE, b"newc");
    newc_body.extend(newc_trailer());
    seeds.push((false, newc_body));

    let t = TempDir::new("mutate");
    let outside = t.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let dest = t.dest();
    symlink(&outside, dest.join("planted")).unwrap();
    let before = listing(t.path());
    let mut rng = Rng::new(0x5eed);
    let mut outcomes = [0usize; 3];
    for i in 0..6000 {
        let (dvz, seed) = &seeds[i % seeds.len()];
        let input = rng.mutate(seed);
        let mut ex = Extractor::new(&dest, *dvz, &strings(&[&format!("{NSIRD}/x")]), &strings(&["d", "x", "planted"]));
        let piece = 1 + rng.below(64);
        let result = run(&mut ex, &input, piece);
        match &result {
            Ok(_) => outcomes[0] += 1,
            Err(ExtractError::Unsafe(_)) => outcomes[1] += 1,
            Err(ExtractError::Io(_)) => outcomes[2] += 1,
        }
        if result.is_ok() {
            for p in listing(&dest) {
                assert!(!p.contains(".airdrop-part"), "partial file left: {p}");
                let meta = fs::symlink_metadata(dest.join(p.trim_end_matches('/'))).unwrap();
                assert!(meta.is_dir() || meta.is_file() || p == "planted", "special file {p}");
            }
            ex.abort(); // undo, so every case starts from the same folder
        }
        drop(ex);
        assert_eq!(listing(t.path()), before, "case {i} (seed {}) changed something: {input:?}", i % seeds.len());
    }
    // The mutations must reach both the happy path and the refusals.
    assert!(outcomes[0] > 100 && outcomes[1] > 1000, "outcomes {outcomes:?}");
}
