//! HTTP/1.1 framing: request heads and chunked / Content-Length bodies, fed the way a
//! socket delivers them (any split), including what a hostile peer sends.

mod common;

use airdrop_proto::http::*;
use common::Rng;
use std::time::{Duration, Instant};

const LIMIT: usize = 256 * 1024;

fn head(text: &str) -> Head {
    parse_head(text.as_bytes(), LIMIT).unwrap().unwrap().0
}

// ---- heads -------------------------------------------------------------------------

#[test]
fn head_is_parsed_and_its_length_returned() {
    let raw = b"POST /Upload?x=1 HTTP/1.1\r\nContent-Type: application/x-dvzip\r\nTransfer-Encoding: chunked\r\n\r\nBODY";
    let (h, used) = parse_head(raw, LIMIT).unwrap().unwrap();
    assert_eq!(used, raw.len() - 4);
    assert_eq!(h.request_line(), Some(("POST", "/Upload")));
    assert_eq!(h.headers.get("content-type"), Some("application/x-dvzip"));
    assert!(h.headers.is_chunked());
}

#[test]
fn incomplete_heads_need_more_until_the_limit() {
    assert!(parse_head(b"POST /Ask HTTP/1.1\r\nA: b\r\n", LIMIT).unwrap().is_none());
    assert!(parse_head(b"", LIMIT).unwrap().is_none());
    assert_eq!(parse_head(&[b'a'; 101], 100).unwrap_err(), HttpError::HeadTooLarge);
    let mut long = b"GET / HTTP/1.1\r\nX: ".to_vec();
    long.extend(vec![b'a'; 200]);
    long.extend(b"\r\n\r\n");
    assert_eq!(parse_head(&long, 100).unwrap_err(), HttpError::HeadTooLarge);
}

#[test]
fn a_head_ending_at_the_limit_is_taken_however_it_arrives() {
    // Regression (fuzz/http): the blank line starting exactly at the limit was accepted in
    // one read and refused when its last bytes came later.
    let mut raw = b"GET / HTTP/1.1\r\nX: ".to_vec();
    raw.resize(100, b'a');
    raw.extend(b"\r\n\r\n");
    assert_eq!(parse_head(&raw, 100).unwrap().unwrap().1, 104);
    for cut in 101..raw.len() {
        assert!(parse_head(&raw[..cut], 100).unwrap().is_none(), "cut at {cut}");
    }
    // One byte later the head is over the limit, partial blank line or not.
    let mut over = raw[..100].to_vec();
    over.extend(b"a\r\n");
    assert_eq!(parse_head(&over, 100).unwrap_err(), HttpError::HeadTooLarge);
    assert_eq!(parse_head(&[&raw[..100], b"\r\nx"].concat(), 100).unwrap_err(), HttpError::HeadTooLarge);
}

#[test]
fn header_names_are_case_insensitive_and_repeats_are_joined() {
    let h = head("POST /Ask HTTP/1.1\r\nX-A:  one \r\nx-a: two\r\nEmpty:\r\n\r\n");
    assert_eq!(h.headers.get("x-a"), Some("one, two"));
    assert_eq!(h.headers.get("empty"), Some(""));
    assert_eq!(h.headers.iter().count(), 2);
}

#[test]
fn a_header_line_without_a_colon_is_malformed() {
    assert!(matches!(parse_head(b"POST / HTTP/1.1\r\nnocolon\r\n\r\n", LIMIT), Err(HttpError::Malformed(_))));
}

#[test]
fn request_and_status_lines() {
    assert_eq!(head("GET /a/b?q HTTP/1.1\r\n\r\n").request_line(), Some(("GET", "/a/b")));
    assert_eq!(head(" /x HTTP/1.1\r\n\r\n").request_line(), None);
    assert_eq!(head("GET\r\n\r\n").request_line(), None);
    assert_eq!(head("\r\n\r\n").request_line(), None);
    assert_eq!(head("HTTP/1.1 200 OK\r\n\r\n").status(), Some(200));
    assert_eq!(head("HTTP/1.1 99999 X\r\n\r\n").status(), None);
    assert_eq!(head("HTTP/1.1\r\n\r\n").status(), None);
}

#[test]
fn non_ascii_heads_are_latin1_not_an_error() {
    let raw = b"POST /\xff\xfe HTTP/1.1\r\nX: \xe9\r\n\r\n";
    let (h, _) = parse_head(raw, LIMIT).unwrap().unwrap();
    assert_eq!(h.headers.get("x"), Some("\u{e9}"));
}

#[test]
fn many_header_lines_are_refused_quickly() {
    // Regression: 36 000 short distinct names in a 256 KiB head took 2 s to parse.
    let mut raw = b"POST /Ask HTTP/1.1\r\n".to_vec();
    let mut i = 0u32;
    while raw.len() < 250_000 {
        raw.extend(format!("{i:x}:\r\n").as_bytes());
        i += 1;
    }
    raw.extend(b"\r\n");
    let started = Instant::now();
    assert_eq!(parse_head(&raw, LIMIT).unwrap_err(), HttpError::HeadTooLarge);
    assert!(started.elapsed() < Duration::from_millis(200), "{:?}", started.elapsed());
    // An ordinary number still works.
    let mut ok = b"POST /Ask HTTP/1.1\r\n".to_vec();
    for i in 0..MAX_HEADERS {
        ok.extend(format!("h{i}: v\r\n").as_bytes());
    }
    ok.extend(b"\r\n");
    assert_eq!(parse_head(&ok, LIMIT).unwrap().unwrap().0.headers.iter().count(), MAX_HEADERS);
    let mut over = ok[..ok.len() - 2].to_vec();
    over.extend(b"one-more: v\r\n\r\n");
    assert_eq!(parse_head(&over, LIMIT).unwrap_err(), HttpError::HeadTooLarge);
}

#[test]
fn a_head_searched_as_it_grows_finds_the_same_end() {
    // What the connection does per read (commit c5d83c7): the blank line may straddle reads.
    let raw = b"POST /Ask HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcPOST /Upload HTTP/1.1\r\n\r\n";
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    for cut in 1..raw.len() {
        let mut buf = raw[..cut].to_vec();
        let first = parse_head(&buf, LIMIT).unwrap();
        if cut < end {
            assert!(first.is_none(), "cut {cut}");
            buf.extend_from_slice(&raw[cut..]);
        }
        let (h, used) = parse_head(&buf, LIMIT).unwrap().unwrap();
        assert_eq!(used, end);
        assert_eq!(h.headers.get("content-length"), Some("3"));
    }
}

// ---- bodies ------------------------------------------------------------------------

/// Decode `wire` fed in pieces of `piece`, the way `Conn` does: a buffer that keeps what
/// was not consumed. Returns the body and the bytes left after it.
fn decode(h: &Head, wire: &[u8], piece: usize) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    let mut dec = BodyDecoder::new(&h.headers)?;
    let mut buf: Vec<u8> = vec![];
    let mut body = vec![];
    let mut fed = 0;
    loop {
        loop {
            let (used, step) = dec.step(&buf)?;
            if let Step::Data { at, n } = step {
                body.extend_from_slice(&buf[at..at + n]);
            }
            buf.drain(..used);
            if step != (Step::Data { at: 0, n: 0 }) && !matches!(step, Step::Data { .. }) {
                break;
            }
        }
        if dec.is_done() {
            buf.extend_from_slice(&wire[fed..]);
            return Ok((body, buf));
        }
        if fed == wire.len() {
            return Err(HttpError::Malformed("ended early".into()));
        }
        let n = piece.min(wire.len() - fed);
        buf.extend_from_slice(&wire[fed..fed + n]);
        fed += n;
    }
}

fn chunked() -> Head {
    head("POST /Upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
}

#[test]
fn content_length_bodies_and_pipelined_requests() {
    let h = head("POST /Ask HTTP/1.1\r\nContent-Length: 5\r\n\r\n");
    for piece in [1, 2, 5, 100] {
        let (body, rest) = decode(&h, b"helloPOST /Next HTTP/1.1\r\n\r\n", piece).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(rest, b"POST /Next HTTP/1.1\r\n\r\n", "piece {piece}");
    }
    let mut dec = BodyDecoder::new(&h.headers).unwrap();
    assert_eq!(dec.remaining(), Some(5));
    dec.step(b"he").unwrap();
    assert_eq!(dec.remaining(), Some(3));
}

#[test]
fn missing_or_zero_length_is_an_empty_body() {
    for h in [head("POST / HTTP/1.1\r\n\r\n"), head("POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n")] {
        let dec = BodyDecoder::new(&h.headers).unwrap();
        assert!(dec.is_done());
        assert_eq!(dec.remaining(), Some(0));
    }
}

#[test]
fn bad_content_lengths_are_refused() {
    for v in ["-1", "abc", "1 2", "5, 6", "18446744073709551616", "0x10", ""] {
        let h = head(&format!("POST / HTTP/1.1\r\nContent-Length: {v}\r\n\r\n"));
        assert_eq!(BodyDecoder::new(&h.headers).unwrap_err(), HttpError::BadLength, "{v:?}");
    }
}

#[test]
fn a_huge_content_length_is_streamed_not_allocated() {
    let h = head("POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n");
    let mut dec = BodyDecoder::new(&h.headers).unwrap();
    assert_eq!(dec.step(b"abc").unwrap(), (3, Step::Data { at: 0, n: 3 }));
    assert_eq!(dec.remaining(), Some(u64::MAX - 3));
}

#[test]
fn chunked_without_content_length_any_split() {
    let wire = b"5\r\nhello\r\n1;ext=1\r\n \r\n0A\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\nNEXT";
    for piece in 1..=wire.len() {
        let (body, rest) = decode(&chunked(), wire, piece).unwrap();
        assert_eq!(body, b"hello 0123456789", "piece {piece}");
        assert_eq!(rest, b"NEXT", "piece {piece}");
    }
}

#[test]
fn chunked_wins_over_content_length() {
    let h = head("POST / HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: Chunked\r\n\r\n");
    assert_eq!(decode(&h, b"3\r\nabc\r\n0\r\n\r\n", 4).unwrap().0, b"abc");
}

#[test]
fn bad_chunk_framing_is_refused() {
    for wire in
        [&b"x\r\n"[..], b"-1\r\nab\r\n", b"+5\r\nhello\r\n", b"\r\n", b"5\r\nhelloXX", b"0x5\r\nhello\r\n", b"1 1\r\n", b"\xff\r\n", b"10000000000000000\r\n"]
    {
        assert_eq!(decode(&chunked(), wire, 3).unwrap_err(), HttpError::BadChunk, "{:?}", String::from_utf8_lossy(wire));
    }
}

#[test]
fn the_largest_chunk_size_is_accepted_and_streamed() {
    let mut dec = BodyDecoder::new(&chunked().headers).unwrap();
    assert_eq!(dec.step(b"FFFFFFFFFFFFFFFF\r\nab").unwrap(), (20, Step::Data { at: 18, n: 2 }));
    assert_eq!(dec.remaining(), None);
}

#[test]
fn a_chunk_line_longer_than_4_kib_is_refused() {
    let mut wire = vec![b'0'; 5000];
    assert_eq!(decode(&chunked(), &wire, 100).unwrap_err(), HttpError::BadChunk);
    wire.extend(b"1\r\nx\r\n0\r\n\r\n");
    assert_eq!(decode(&chunked(), &wire, 100_000).unwrap_err(), HttpError::BadChunk);
    let mut trailer = b"0\r\n".to_vec();
    trailer.extend(vec![b't'; 5000]);
    assert_eq!(decode(&chunked(), &trailer, 7).unwrap_err(), HttpError::BadChunk);
}

#[test]
fn a_chunk_line_sent_a_byte_at_a_time_costs_linear_time() {
    // Regression: each step searched the whole pending line again (quadratic, ~1 MB/s).
    let mut line = vec![b'0'; 4000];
    line.extend(b"1\r\nx\r\n");
    let mut wire = vec![];
    for _ in 0..200 {
        wire.extend(&line);
    }
    wire.extend(b"0\r\n\r\n");
    let started = Instant::now();
    let (body, _) = decode(&chunked(), &wire, 1).unwrap();
    assert_eq!(body.len(), 200);
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
}

#[test]
fn many_trailer_lines_are_consumed_as_they_come() {
    let mut wire = b"0\r\n".to_vec();
    for _ in 0..10_000 {
        wire.extend(b"X-T: v\r\n");
    }
    wire.extend(b"\r\n");
    assert_eq!(decode(&chunked(), &wire, 4096).unwrap().0, b"");
}

#[test]
fn split_feeding_matches_whole_feeding_under_mutation() {
    // Differential check over random framings: one buffer or byte-sized reads, same answer.
    let seeds: [&[u8]; 3] = [b"5\r\nhello\r\n1;x\r\n \r\n0\r\nT: 1\r\n\r\nNEXT", b"10\r\n0123456789abcdef\r\n0\r\n\r\n", b"0\r\n\r\n"];
    let mut rng = Rng::new(42);
    for i in 0..20_000 {
        let wire = rng.mutate(seeds[i % seeds.len()]);
        let whole = decode(&chunked(), &wire, wire.len().max(1));
        let split = decode(&chunked(), &wire, 1 + rng.below(5));
        match (&whole, &split) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{wire:?}"),
            (Err(_), Err(_)) => {}
            _ => panic!("whole {whole:?} vs split {split:?} for {wire:?}"),
        }
    }
}

// ---- writers -----------------------------------------------------------------------

#[test]
fn responses_and_chunks_parse_back() {
    let r = response(200, b"plist", true);
    let (h, used) = parse_head(&r, LIMIT).unwrap().unwrap();
    assert_eq!(h.status(), Some(200));
    assert_eq!(h.headers.get("connection"), Some("keep-alive"));
    assert_eq!(&r[used..], b"plist");
    let r = response(406, b"", false);
    let (h, _) = parse_head(&r, LIMIT).unwrap().unwrap();
    assert_eq!(h.start, "HTTP/1.1 406 Not Acceptable");
    assert_eq!(h.headers.get("content-type"), None);
    assert_eq!(head(std::str::from_utf8(CONTINUE).unwrap()).status(), Some(100));

    let mut wire = chunk(b"abc");
    wire.extend(chunk(&[7u8; 300]));
    wire.extend(LAST_CHUNK);
    assert_eq!(chunk_header(300), b"12C\r\n");
    let (body, rest) = decode(&chunked(), &wire, 9).unwrap();
    assert_eq!(body.len(), 303);
    assert!(rest.is_empty());
    let req = request_head("POST", "/Ask", &[("Content-Length", "0".into())]);
    assert_eq!(head(std::str::from_utf8(&req).unwrap()).request_line(), Some(("POST", "/Ask")));
}

/// `HeadReader` (what `Conn::read_head` runs) finds the same heads whatever the read size,
/// and is ready for the next head after each one.
#[test]
fn head_reader_finds_heads_however_they_arrive() {
    let wire = b"POST /Ask HTTP/1.1\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\n\r\n";
    for piece in [1, 2, 3, 5, wire.len()] {
        let mut reader = HeadReader::default();
        let mut buf = Vec::new();
        let mut heads = Vec::new();
        for chunk in wire.chunks(piece) {
            buf.extend_from_slice(chunk);
            while let Some((head, used)) = reader.poll(&buf, 1024).unwrap() {
                heads.push(head.start.clone());
                buf.drain(..used);
            }
        }
        assert!(buf.is_empty());
        assert_eq!(heads, ["POST /Ask HTTP/1.1", "GET / HTTP/1.1"], "{piece} bytes per read");
    }
}
