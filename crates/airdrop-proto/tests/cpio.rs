//! The sending side's archive (plan, odc headers, the streamed reader, dvzip blocks), checked
//! by reading it back with the receiving side's extractor.

mod common;

use airdrop_proto::cpio::{odc_header, plan_archive, ArchiveReader, DvzipBlocks, DVZIP_BLOCK, MAX_ODC_SIZE, ODC_HEADER, TRAILER};
use airdrop_proto::extract::Extractor;
use common::*;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[test]
fn odc_header_layout() {
    let h = odc_header(b"./a.txt", 0o100644, 5, 1_700_000_000, 3, 1);
    assert_eq!(h.len(), ODC_HEADER + 8);
    assert_eq!(&h[..6], b"070707");
    assert_eq!(&h[12..18], b"000003"); // ino
    assert_eq!(&h[18..24], b"100644"); // mode
    assert_eq!(&h[48..59], b"14524770400"); // mtime
    assert_eq!(&h[59..65], b"000010"); // namesize 8, octal
    assert_eq!(&h[65..76], b"00000000005");
    assert_eq!(&h[76..], b"./a.txt\0");
    // The largest size odc can carry still fits its 11 digits.
    let big = odc_header(b"x", 0o100644, MAX_ODC_SIZE, 0, 0, 1);
    assert_eq!(&big[65..76], b"77777777777");
    assert_eq!(big.len(), ODC_HEADER + 2);
    let t = odc_header(TRAILER, 0, 0, 0, 0, 1);
    assert_eq!(&t[76..], b"TRAILER!!!\0");
}

fn tree(t: &TempDir) -> PathBuf {
    let src = t.path().join("src");
    fs::create_dir_all(src.join("Folder/sub")).unwrap();
    fs::write(src.join("Folder/a.txt"), b"alpha").unwrap();
    fs::write(src.join("Folder/sub/b.bin"), vec![9u8; 300_000]).unwrap();
    fs::write(src.join("Folder/empty"), b"").unwrap();
    fs::write(src.join("single.jpg"), vec![1u8; 200_001]).unwrap();
    fs::set_permissions(src.join("Folder/a.txt"), fs::Permissions::from_mode(0o755)).unwrap();
    src
}

#[test]
fn plan_counts_files_and_starts_with_the_root() {
    let t = TempDir::new("plan");
    let src = tree(&t);
    let plan = plan_archive(&[src.join("Folder"), src.join("single.jpg")]).unwrap();
    let names: Vec<String> = plan.entries.iter().map(|e| String::from_utf8_lossy(&e.arcname).into_owned()).collect();
    assert_eq!(names, [".", "./Folder", "./Folder/a.txt", "./Folder/empty", "./Folder/sub", "./Folder/sub/b.bin", "./single.jpg"]);
    assert_eq!(plan.total_bytes, 5 + 300_000 + 200_001);
    assert_eq!(plan.item_size(b"Folder"), 300_005);
    assert_eq!(plan.item_size(b"single.jpg"), 200_001);
    assert_eq!(plan.item_size(b"nothing"), 0);
    assert_eq!(plan.entries[2].mode, 0o755);
}

#[test]
fn plan_refuses_two_items_with_one_name_and_nameless_paths() {
    let t = TempDir::new("plan-dup");
    let src = tree(&t);
    fs::create_dir(t.path().join("other")).unwrap();
    fs::write(t.path().join("other/single.jpg"), b"x").unwrap();
    assert!(plan_archive(&[src.join("single.jpg"), t.path().join("other/single.jpg")]).is_err());
    assert!(plan_archive(&[PathBuf::from("/")]).is_err());
}

#[test]
fn plan_follows_symlinks_skips_dangling_ones_and_specials_and_refuses_loops() {
    let t = TempDir::new("plan-links");
    let src = tree(&t);
    symlink(src.join("single.jpg"), src.join("Folder/link.jpg")).unwrap();
    symlink(src.join("missing"), src.join("Folder/dangling")).unwrap();
    let fifo = src.join("Folder/fifo");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: mkfifo on a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    let plan = plan_archive(&[src.join("Folder")]).unwrap();
    let names: Vec<String> = plan.entries.iter().map(|e| String::from_utf8_lossy(&e.arcname).into_owned()).collect();
    assert!(names.contains(&"./Folder/link.jpg".to_string()));
    assert!(!names.iter().any(|n| n.contains("dangling") || n.contains("fifo")));
    fs::remove_file(&fifo).unwrap();

    symlink(src.join("Folder"), src.join("Folder/sub/loop")).unwrap();
    let e = plan_archive(&[src.join("Folder")]).unwrap_err();
    assert!(e.to_string().contains("links back"), "{e}");
}

#[test]
fn plan_refuses_files_odc_cannot_carry() {
    // A sparse file: 8 GiB on paper, nothing on disk.
    let t = TempDir::new("plan-8g");
    let big = t.path().join("big.img");
    let f = fs::File::create(&big).unwrap();
    f.set_len(MAX_ODC_SIZE).unwrap();
    assert_eq!(plan_archive(std::slice::from_ref(&big)).unwrap().total_bytes, MAX_ODC_SIZE);
    f.set_len(MAX_ODC_SIZE + 1).unwrap();
    let e = plan_archive(&[big]).unwrap_err();
    assert!(e.to_string().contains("8 GiB"), "{e}");
}

fn send_and_receive(paths: &[PathBuf], dest: &std::path::Path, via_dvzip: bool, piece: usize) -> u64 {
    let plan = plan_archive(paths).unwrap();
    let names: Vec<String> = paths.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    let seen = Arc::new(AtomicU64::new(0));
    let counter = seen.clone();
    let total = plan.total_bytes;
    let mut reader = ArchiveReader::new(
        plan,
        Box::new(move |n| {
            counter.fetch_add(n, Ordering::Relaxed);
        }),
    );
    let mut body = Vec::new();
    if via_dvzip {
        for block in DvzipBlocks::new(reader) {
            let block = block.unwrap();
            assert!(block.len() <= 4 + DVZIP_BLOCK);
            body.extend(block);
        }
    } else {
        reader.read_to_end(&mut body).unwrap();
    }
    let roots: Vec<String> = names.iter().map(|n| format!("./{n}")).collect();
    let mut ex = Extractor::new(dest, via_dvzip, &roots, &names);
    run(&mut ex, &body, piece).unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), total);
    ex.bytes_written()
}

#[test]
fn what_we_send_is_what_we_receive() {
    for (dvz, piece) in [(true, 4096), (true, 1 << 20), (false, 777)] {
        let t = TempDir::new("roundtrip");
        let src = tree(&t);
        let dest = t.dest();
        let written = send_and_receive(&[src.join("Folder"), src.join("single.jpg")], &dest, dvz, piece);
        assert_eq!(written, 500_006);
        assert_eq!(listing(&dest), ["Folder/", "Folder/a.txt", "Folder/empty", "Folder/sub/", "Folder/sub/b.bin", "single.jpg"]);
        assert_eq!(fs::read(dest.join("Folder/sub/b.bin")).unwrap(), vec![9u8; 300_000]);
        assert_eq!(fs::metadata(dest.join("Folder/a.txt")).unwrap().permissions().mode() & 0o777, 0o755);
    }
}

#[test]
fn reader_with_tiny_buffers_produces_the_same_stream() {
    let t = TempDir::new("tiny");
    let src = tree(&t);
    let whole = {
        let mut r = ArchiveReader::new(plan_archive(&[src.join("Folder")]).unwrap(), Box::new(|_| {}));
        let mut v = vec![];
        r.read_to_end(&mut v).unwrap();
        v
    };
    let mut r = ArchiveReader::new(plan_archive(&[src.join("Folder")]).unwrap(), Box::new(|_| {}));
    let mut v = vec![];
    let mut buf = [0u8; 3];
    loop {
        let n = r.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        v.extend_from_slice(&buf[..n]);
    }
    assert_eq!(v, whole);
    assert_eq!(r.read(&mut []).unwrap(), 0);
    assert!(whole.ends_with(b"TRAILER!!!\0"));
}

#[test]
fn a_file_that_shrinks_while_sent_is_an_error() {
    let t = TempDir::new("shrink");
    let src = tree(&t);
    let plan = plan_archive(&[src.join("single.jpg")]).unwrap();
    fs::write(src.join("single.jpg"), b"short").unwrap();
    let mut r = ArchiveReader::new(plan, Box::new(|_| {}));
    let mut v = vec![];
    let e = r.read_to_end(&mut v).unwrap_err();
    assert!(e.to_string().contains("shrank"), "{e}");
}

#[test]
fn dvzip_blocks_are_full_except_the_last_and_marked_stored() {
    let data = vec![5u8; 2 * DVZIP_BLOCK + 10];
    let blocks: Vec<Vec<u8>> = DvzipBlocks::new(&data[..]).map(Result::unwrap).collect();
    assert_eq!(blocks.len(), 3);
    for (b, len) in blocks.iter().zip([DVZIP_BLOCK, DVZIP_BLOCK, 10]) {
        assert_eq!(u32::from_be_bytes(b[..4].try_into().unwrap()), 0x8000_0000 | len as u32);
        assert_eq!(b.len(), 4 + len);
    }
    assert_eq!(DvzipBlocks::new(&[][..]).count(), 0);
    let exact = vec![1u8; DVZIP_BLOCK];
    assert_eq!(DvzipBlocks::new(&exact[..]).count(), 1);
}
