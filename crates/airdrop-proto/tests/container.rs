//! The containers around the cpio stream: dvzip (iPhones), gzip (Macs) and raw.

mod common;

use common::*;
use std::fs;
use std::time::{Duration, Instant};

fn sample() -> (Vec<u8>, Vec<u8>) {
    let data: Vec<u8> = (0..300_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    (archive(&[("./d", DIR, b""), ("./d/photo.heic", FILE, &data), ("./d/note.txt", FILE, b"note")]), data)
}

fn check(dest: &std::path::Path, data: &[u8]) {
    assert_eq!(fs::read(dest.join("d/photo.heic")).unwrap(), data);
    assert_eq!(fs::read(dest.join("d/note.txt")).unwrap(), b"note");
}

// ---- dvzip -------------------------------------------------------------------------

#[test]
fn dvzip_stored_deflated_and_mixed_blocks_all_decode() {
    let (cpio, data) = sample();
    for (block, mixed) in [(128 * 1024, false), (64 * 1024, true), (1000, true), (1, false), (7, true)] {
        let body = dvzip(&cpio, block, mixed);
        for piece in [1, 3, 4, 5, 4099, body.len()] {
            if block < 100 && piece < 100 {
                continue; // a byte at a time through one-byte blocks is slow and adds nothing
            }
            let t = TempDir::new("dvzip");
            let dest = t.dest();
            let mut ex = flat(&dest, true, &["d"]);
            run(&mut ex, &body, piece).unwrap_or_else(|e| panic!("block {block} mixed {mixed} piece {piece}: {e}"));
            check(&dest, &data);
        }
    }
}

#[test]
fn dvzip_all_deflated() {
    let (cpio, data) = sample();
    let body: Vec<u8> = cpio.chunks(64 * 1024).flat_map(deflated_block).collect();
    let t = TempDir::new("dvzip-z");
    let dest = t.dest();
    let mut ex = flat(&dest, true, &["d"]);
    run(&mut ex, &body, 10_000).unwrap();
    check(&dest, &data);
}

#[test]
fn dvzip_trailer_completes_before_the_body_ends() {
    // iOS 26+ holds back its last empty chunk until our reply: the trailer must be seen
    // as soon as its block is in.
    let (cpio, _) = sample();
    let body = dvzip(&cpio, 64 * 1024, true);
    let t = TempDir::new("dvzip-done");
    let dest = t.dest();
    let mut ex = flat(&dest, true, &["d"]);
    ex.feed(&body).unwrap();
    assert!(ex.is_done());
}

fn dvzip_error(body: &[u8]) -> String {
    let t = TempDir::new("dvzip-bad");
    let dest = t.dest();
    let mut ex = flat(&dest, true, &["d"]);
    let msg = unsafe_msg(run(&mut ex, body, 5));
    drop(ex);
    assert_eq!(listing(&dest), Vec::<String>::new());
    msg
}

#[test]
fn dvzip_bogus_block_lengths_are_refused() {
    for header in [0u32, 0x8000_0000, (8 << 20) + 1, 0x8000_0000 | ((8 << 20) + 1), 0x7FFF_FFFF, 0xFFFF_FFFF] {
        let mut body = header.to_be_bytes().to_vec();
        body.extend(vec![0u8; 64]);
        assert_eq!(dvzip_error(&body), "bad dvzip block length", "header {header:#x}");
    }
}

#[test]
fn dvzip_truncated_streams_are_refused() {
    let (cpio, _) = sample();
    let body = dvzip(&cpio, 64 * 1024, true);
    // Cut inside a header, inside a stored block and inside a deflated block.
    for cut in [2, 4 + 100, 4 + 64 * 1024 + 4 + 10] {
        assert_eq!(dvzip_error(&body[..cut]), "truncated dvzip stream", "cut {cut}");
    }
    // Cut exactly between blocks: the container is fine, the archive is not.
    let first = 4 + 64 * 1024;
    assert_eq!(dvzip_error(&body[..first]), "archive ended before its trailer");
}

#[test]
fn dvzip_corrupt_deflate_is_refused() {
    let mut block = deflated_block(&archive(&[("./d/x", FILE, b"x")]));
    let n = block.len();
    block[n / 2] ^= 0x55;
    block[n - 1] ^= 0xff; // the adler32
    assert_eq!(dvzip_error(&block), "bad dvzip block");
    // Not zlib at all.
    let mut junk = 100u32.to_be_bytes().to_vec();
    junk.extend(vec![0xAB; 100]);
    assert_eq!(dvzip_error(&junk), "bad dvzip block");
    // A zlib stream cut short inside its block.
    let z = zlib(&[0u8; 1000]);
    let mut short = ((z.len() - 4) as u32).to_be_bytes().to_vec();
    short.extend_from_slice(&z[..z.len() - 4]);
    assert_eq!(dvzip_error(&short), "bad dvzip block");
}

#[test]
fn dvzip_block_that_inflates_past_its_limit_is_refused() {
    // One deflated block may hold at most 128 KiB of cpio: 1 MiB of zeros (~1 KB deflated)
    // is a ratio bomb, refused before it is inflated in full.
    let mut cpio = odc_raw(b"./d", FILE, 1 << 20, b"");
    cpio.extend(vec![0u8; 1 << 20]);
    let block = deflated_block(&cpio);
    assert!(block.len() < 4096);
    let started = Instant::now();
    assert_eq!(dvzip_error(&block), "bad dvzip block");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn dvzip_block_of_exactly_the_limit_is_fine() {
    let mut cpio = odc(b"./d", DIR, b"");
    cpio.extend(odc_raw(b"./d/z", FILE, 128 * 1024 - 162, b""));
    cpio.resize(128 * 1024, 0);
    let mut body = deflated_block(&cpio);
    body.extend(stored_block(&trailer()));
    let t = TempDir::new("dvzip-limit");
    let dest = t.dest();
    let mut ex = flat(&dest, true, &["d"]);
    run(&mut ex, &body, 1000).unwrap();
    assert_eq!(fs::metadata(dest.join("d/z")).unwrap().len(), 128 * 1024 - 162);
}

#[test]
fn dvzip_trailing_bytes_after_the_trailer_are_ignored() {
    let (cpio, _) = sample();
    let mut body = dvzip(&cpio, 64 * 1024, false);
    body.extend(stored_block(&[0u8; 512]));
    let t = TempDir::new("dvzip-pad");
    let dest = t.dest();
    let mut ex = flat(&dest, true, &["d"]);
    run(&mut ex, &body, 1000).unwrap();
}

// ---- gzip --------------------------------------------------------------------------

#[test]
fn gzip_in_one_piece_keeps_the_decoders_last_output() {
    // Regression (2026-11-30): flate2's writer hands output one write late, and a valid gzip
    // cpio fed in one piece failed with "archive ended before its trailer".
    let (cpio, data) = sample();
    let body = gzip(&cpio);
    let t = TempDir::new("gz-one");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["d"]);
    ex.feed(&body).unwrap();
    // And the trailer is seen before the body ends (iOS 26+ waits for our reply).
    assert!(ex.is_done(), "the trailer was still inside the decoder");
    ex.finish().unwrap();
    check(&dest, &data);
}

#[test]
fn gzip_small_archive_in_one_piece() {
    let body = gzip(&archive(&[("./a", FILE, b"a")]));
    let t = TempDir::new("gz-small");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["a"]);
    run(&mut ex, &body, body.len()).unwrap();
    assert_eq!(fs::read(dest.join("a")).unwrap(), b"a");
}

#[test]
fn gzip_any_split_decodes() {
    let (cpio, data) = sample();
    let body = gzip(&cpio);
    for piece in [1, 2, 10, 16 * 1024 - 1, 16 * 1024, 16 * 1024 + 1, 100_000] {
        let t = TempDir::new("gz-split");
        let dest = t.dest();
        let mut ex = flat(&dest, false, &["d"]);
        run(&mut ex, &body, piece).unwrap_or_else(|e| panic!("piece {piece}: {e}"));
        check(&dest, &data);
    }
}

#[test]
fn concatenated_gzip_members_decode_as_one_stream() {
    let (cpio, data) = sample();
    let (a, b) = cpio.split_at(cpio.len() / 3);
    let mut body = gzip(a);
    body.extend(gzip(b));
    let t = TempDir::new("gz-multi");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &body, 777).unwrap();
    check(&dest, &data);
}

#[test]
fn truncated_or_corrupt_gzip_is_refused_and_cleaned_up() {
    let (cpio, _) = sample();
    let body = gzip(&cpio);
    for cut in [2, 10, 100, body.len() / 2] {
        let t = TempDir::new("gz-cut");
        let dest = t.dest();
        let mut ex = flat(&dest, false, &["d"]);
        assert!(run(&mut ex, &body[..cut], 1000).is_err(), "cut {cut}");
        drop(ex);
        assert_eq!(listing(&dest), Vec::<String>::new());
    }
    let mut bad = body.clone();
    bad[20] ^= 0xff;
    bad[21] ^= 0xff;
    let t = TempDir::new("gz-bad");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["d"]);
    let msg = unsafe_msg(run(&mut ex, &bad, 1000));
    assert!(msg.contains("gzip") || msg.contains("cpio") || msg.contains("archive"), "{msg}");
}

#[test]
fn gzip_without_its_crc_is_accepted_once_the_archive_is_complete() {
    // The archive decides, not the container: the cpio trailer arrived, so the upload is
    // complete (the 200 goes out at that point, before the body ends).
    let body = gzip(&archive(&[("./a", FILE, b"a")]));
    let t = TempDir::new("gz-nocrc");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["a"]);
    run(&mut ex, &body[..body.len() - 8], 1000).unwrap();
    assert_eq!(fs::read(dest.join("a")).unwrap(), b"a");
}

#[test]
fn gzip_bomb_streams_to_disk_in_bounded_pieces() {
    // 64 MiB of zeros in ~64 KB of gzip: decoded as it arrives (16 KiB of input at a time),
    // never held whole. It is a legitimate archive, so it is written.
    let size = 64 << 20;
    let mut cpio = odc_raw(b"./zeros", FILE, size, b"");
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    use std::io::Write;
    enc.write_all(&cpio).unwrap();
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..64 {
        enc.write_all(&zeros).unwrap();
    }
    cpio = trailer();
    enc.write_all(&cpio).unwrap();
    let body = enc.finish().unwrap();
    assert!(body.len() < 200_000, "{}", body.len());
    let t = TempDir::new("gz-bomb");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["zeros"]);
    run(&mut ex, &body, 64 * 1024).unwrap();
    assert_eq!(fs::metadata(dest.join("zeros")).unwrap().len(), size);
}

// ---- raw ---------------------------------------------------------------------------

#[test]
fn raw_cpio_is_detected_without_a_content_type_hint() {
    let (cpio, data) = sample();
    let t = TempDir::new("raw");
    let dest = t.dest();
    let mut ex = flat(&dest, false, &["d"]);
    run(&mut ex, &cpio, 1).unwrap(); // sniffing needs two bytes: one at a time must work
    check(&dest, &data);
}

#[test]
fn dvzip_content_type_with_a_raw_body_is_refused() {
    let (cpio, _) = sample();
    assert_eq!(dvzip_error(&cpio), "bad dvzip block length"); // "0707" read as a length
}

#[test]
fn junk_after_the_trailer_is_ignored_however_the_body_is_split() {
    // Regression: junk after the trailer was refused when it came in the trailer's read
    // and ignored when it came in a later one.
    let a = archive(&[("./a", FILE, b"a")]);
    let mut dvz = dvzip(&a, 1 << 20, false);
    dvz.extend_from_slice(b"\0\0\0\0junk");
    let mut gz = gzip(&a);
    gz.extend_from_slice(b"\x1f\x8bjunkjunkjunk");
    let mut raw = a.clone();
    raw.extend_from_slice(b"junk");
    for (body, is_dvzip) in [(&dvz, true), (&gz, false), (&raw, false)] {
        for piece in [1, 5, body.len()] {
            let t = TempDir::new("junk");
            let dest = t.dest();
            let mut ex = flat(&dest, is_dvzip, &["a"]);
            run(&mut ex, body, piece).unwrap_or_else(|e| panic!("dvzip {is_dvzip} piece {piece}: {e}"));
            assert_eq!(fs::read(dest.join("a")).unwrap(), b"a");
        }
    }
}

#[test]
fn gzip_corrupt_after_the_trailer_is_ignored_however_the_body_is_split() {
    // Regression (fuzz/container): the deflate stream goes bad after the cpio trailer. Fed
    // byte-wise the trailer arrived first and the upload was kept; in one read the error
    // dropped the output decoded before it, and the complete archive was refused.
    use flate2::{Compress, Compression, FlushCompress};
    let a = archive(&[("./a", FILE, b"a")]);
    let mut deflate = Vec::with_capacity(a.len() + 1024);
    // Raw deflate, flushed to a byte boundary without a final block.
    Compress::new(Compression::default(), false).compress_vec(&a, &mut deflate, FlushCompress::Sync).unwrap();
    let mut body = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    body.extend(deflate);
    body.push(0x07); // a final block of the reserved type 3: corrupt
    body.extend([0u8; 16]);
    for piece in [1, 7, body.len()] {
        let t = TempDir::new("gz-corrupt-tail");
        let dest = t.dest();
        let mut ex = flat(&dest, false, &["a"]);
        run(&mut ex, &body, piece).unwrap_or_else(|e| panic!("piece {piece}: {e}"));
        assert_eq!(fs::read(dest.join("a")).unwrap(), b"a");
    }
}
