//! HTTP request head and body framing (Content-Length and chunked) as `Conn` drives them:
//! the head found by `HeadReader` (the receiver's own code) as bytes arrive, then `BodyDecoder::step` on a buffer that the next read
//! appends to. The first byte picks the read size; whole and split must agree.
#![no_main]

use airdrop_proto::http::{self, BodyDecoder, HttpError, Step};
use libfuzzer_sys::fuzz_target;

/// The receiver's head limit is 256 KiB; a small one reaches the limit paths too.
const LIMIT: usize = 512;

#[derive(Debug, PartialEq)]
enum End {
    /// The head did not complete.
    NoHead,
    Head(Result<(), String>),
    /// Body decoded: the bytes, and whether the decoder finished.
    Body(Vec<u8>, Result<bool, String>),
}

fn err(e: HttpError) -> String {
    e.to_string()
}

/// Feed `data` `piece` bytes per read, as conn.rs does.
fn drive(data: &[u8], piece: usize) -> End {
    let mut reads = data.chunks(piece);
    let mut buf: Vec<u8> = vec![];
    let mut reader = http::HeadReader::default();
    let head = loop {
        match reader.poll(&buf, LIMIT) {
            Ok(Some((head, used))) => {
                assert!(used <= buf.len() && buf[..used].ends_with(b"\r\n\r\n"));
                buf.drain(..used);
                break head;
            }
            Ok(None) => assert!(!buf.windows(4).any(|w| w == b"\r\n\r\n"), "a head that ended was not parsed"),
            Err(e) => return End::Head(Err(err(e))),
        }
        match reads.next() {
            Some(r) => buf.extend_from_slice(r),
            None => return End::NoHead,
        }
    };
    let _ = head.request_line();
    let _ = head.status();
    let mut dec = match BodyDecoder::new(&head.headers) {
        Ok(d) => d,
        Err(e) => return End::Head(Err(err(e))),
    };
    let mut body = vec![];
    loop {
        let (used, step) = match dec.step(&buf) {
            Ok(s) => s,
            Err(e) => return End::Body(body, Err(err(e))),
        };
        assert!(used <= buf.len(), "step used {used} of {} bytes", buf.len());
        match step {
            Step::Data { at, n } => {
                assert!(n > 0 && at + n <= used, "data {at}+{n} outside the {used} bytes used");
                body.extend_from_slice(&buf[at..at + n]);
            }
            Step::Done => assert!(dec.is_done()),
            Step::NeedMore => assert!(!dec.is_done()),
        }
        buf.drain(..used);
        if matches!(step, Step::Data { .. }) {
            continue;
        }
        if dec.is_done() {
            return End::Body(body, Ok(true));
        }
        match reads.next() {
            Some(r) => buf.extend_from_slice(r),
            None => return End::Body(body, Ok(false)),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&cfg, input)) = data.split_first() else { return };
    let whole = drive(input, input.len().max(1));
    let split = drive(input, 1 + cfg as usize % 64);
    assert_eq!(whole, split, "the outcome depends on how the request was split");
});
