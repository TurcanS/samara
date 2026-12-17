# Testing

Four layers, from fast and narrow to slow and wide. None needs root or a radio.

| Layer | Command | Covers |
|---|---|---|
| Unit and parser tests | `cargo test --workspace` | `airdrop-proto`: cpio, dvzip, gzip, extraction, HTTP framing, plists |
| Fuzzers (Rust) | `cargo +nightly fuzz run <target>` in `fuzz/` | the same parsers, on inputs nobody wrote |
| Fuzzer (OWL) | `fuzz/owl/build.sh` | OWL's receive path: every frame a device in range can send |
| QA suite | `cargo build --release && .venv/bin/python -m pytest -q` | the real CLI end to end over loopback |

## Unit and parser tests

`crates/airdrop-proto/tests/` holds the tests for everything a sender controls. Each file
builds its inputs with `tests/common/mod.rs` (odc and newc members, dvzip blocks, gzip, a
temporary download folder that is removed on drop) and feeds them the way a socket would:
whole, a byte at a time, and in odd-sized pieces.

| File | What it pins down |
|---|---|
| `extract.rs` | the safety rules at the top of `src/extract.rs`: absolute names, `..`, NUL, depth over 128, names the /Ask did not announce, symlinks and devices skipped, staging folders dropped, `._*` and `__MACOSX` skipped, partial names and never overwriting, undo of everything on abort or drop, bounded work for name clashes and deep trees |
| `container.rs` | dvzip (stored, deflated, mixed, bogus and oversized blocks, truncation), gzip (any split, several members, corrupt or cut streams, the inflate ratio), raw detection, bytes after the trailer |
| `cpio.rs` | the sending side: plan (symlinks, loops, files odc cannot carry), odc headers, `ArchiveReader` and `DvzipBlocks` round trip through the extractor |
| `http.rs` | heads (limits, header count, latin-1, a head ending at the limit however it arrives), Content-Length and chunked bodies under every split, extensions and trailers, hostile chunk sizes, quadratic-time traps |
| `wire.rs` | /Discover and /Ask plists, both directions; mutated plists never panic |

`src/extract.rs` has two unit tests for private state (the remembered-paths cap, folder chains).

Regression tests name the bug they pin in a comment (`Regression (fuzz/http): ...`).

## Rust fuzzers (`fuzz/`)

A cargo-fuzz crate with its own `[workspace]` table, so the main workspace and its
`Cargo.lock` never see it. It needs a nightly toolchain and `cargo install cargo-fuzz`; the
pinned nightly is `nightly-2026-11-03`.

| Target | Input | Checks |
|---|---|---|
| `cpio` | split size byte + raw cpio (odc, newc) | no panic; whole and split runs agree; raw cpio never writes more bytes than it was given |
| `container` | config byte (dvzip or sniff, split size) + body | the same, through dvzip and gzip decoding; with a malloc limit, a body that inflates without bound fails |
| `extract` | config byte + body, into a download folder holding two planted symlinks with announced names (`link -> ../outside`, `x.txt -> ../outside/x.txt`) | nothing written beside the download folder or through a symlink, planted links untouched, only files and folders created, no second hard link left, a failed transfer leaves nothing, saved paths are top-level and exist, whole and split agree |
| `http` | read size byte + a request | the head found by `http::HeadReader` (the code `Conn::read_head` runs), then `BodyDecoder::step` on a buffer that grows by reads: no panic, data ranges inside what was consumed, the same head and body whole and split |
| `ask` | config byte + 2-byte length + /Ask plist + upload body | the receiver's /Ask → /Upload chain with both halves from the sender: `AskInfo::parse` (and `DiscoverReply::parse`) on the plist, its `FileBomPath`s and `FileName`s handed to the extractor as `receiver::upload` does, then every `extract` check, whole and split; a dictionary is never refused as an /Ask |

"Whole and split agree" compares the result (kept or refused, and refused as malformed or as
our own I/O failure), the saved paths and the whole tree of files with their contents. The
error message may differ: which check fires first can depend on the split.

`cpio`, `container` and `extract` use `NAMES` and `ROOTS` in `fuzz/src/lib.rs` as the /Ask: the
items and staging trees of the QA suite's payloads. `ask` takes them from the fuzzed plist; its
seeds announce those items plus the planted `link` and `x.txt`, as a hostile sender would.

    cd fuzz
    cargo +nightly-2026-11-03 fuzz run extract corpus/extract seeds/extract regressions/extract \
        -- -max_total_time=300 -timeout=10 -malloc_limit_mb=256

- `seeds/<target>/`: small committed corpora, written by `make_seeds.py` from the QA suite's
  builders (`_odc`, `_dvzip` in `tests/test_e2e_transfer.py`; run it with the QA venv, the
  module imports pytest). Regenerate after changing the payloads.
- `regressions/<target>/`: inputs that once failed. Pass them as an extra corpus.
- `corpus/`, `artifacts/`, `Cargo.lock`, `target/`: local, ignored.

The scratch folders live under `$TMPDIR` (`airdrop-fuzz-<pid>-<target>`); a tmpfs `/tmp`
keeps the extraction targets at about 1000 runs a second.

### Last runs (2026-12-16/17, 5 minutes each, 12-core laptop, all four at once)

| Target | Executions | Coverage (edges / features) | Findings |
|---|---|---|---|
| `cpio` | 575 805 | 1011 / 2858 | none |
| `container` | 62 208 | 1845 / 6041 | one, fixed (below); the run after the fix found none |
| `extract` | 346 685 | 2037 / 7451 | the same gzip finding (first run); none after the fix |
| `http` | 5 144 367 | 586 / 1921 | one, fixed (below) |

`container` is slow because its seeds include a 4 KiB gzip body that inflates to 4 MiB, run
twice per input.

Found and fixed:
- **http**: a head whose blank line started exactly at the limit was accepted when it arrived
  in one read and refused as too large when its last bytes came later (`parse_head`).
- **container / extract**: a gzip body with a complete archive followed by corrupt deflate
  data was kept when fed byte-wise (the trailer arrived first) and refused in one read: the
  failing write dropped the output decoded before the error. The decoder is now flushed after
  an error too, and that output reaches the cpio parser.

## OWL fuzzer (`fuzz/owl/`)

`fuzz_rx.c` hands a sequence of frames (each a u16 LE length and its bytes, radiotap first)
to `awdl_receive_frame` exactly as libpcap would, each in a buffer of exactly its length.
Afterwards it runs peer cleanup with the election and the master's channel sequence, and
builds a PSF and a MIF from the resulting state, as OWL's timers would. `stubs.c` replaces
`daemon/io.c` and `daemon/netutils.c` and reads every buffer handed to it in full, so
AddressSanitizer checks its length; `-G` station registration is on, so HT/VHT fields from
peers are used. The daemon state is fresh for every input.

Built with `clang -fsanitize=fuzzer,address,undefined`; any report is a crash.

CI contract (`scripts/ci.sh`, stage `fuzz`):

    OWL_SRC=<patched OWL checkout> OWL_BUILD=<scratch> FUZZ_SECONDS=60 bash fuzz/owl/build.sh

- `OWL_SRC`: upstream seemoo-lab/owl at the pin in `scripts/build-owl.sh`, with
  `packaging/owl-airdrop.patch` applied. Read only.
- `OWL_BUILD`: objects, `fuzz_rx`, the working corpus and crash files (`crashes/`).
- `FUZZ_SECONDS`: run time; `0` builds and replays the seeds only.
- `OWL_FUZZ_UBSAN_SUPP` (optional): a UBSan suppressions file, one `check:function` per
  line, to fuzz past findings already recorded.

Exit status 0 means nothing was found. Seeds (`seeds/`, from `make_seeds.py`) are a MIF with
every TLV OWL handles, a PSF, data, A-MSDU and ADDBA after a MIF, two peers, radiotap with
TSFT and flags, and a long service name; `owl.dict` holds the AWDL tokens.

Local checkout for `OWL_SRC`:

    git clone vendor/owl /tmp/owl && git -C /tmp/owl checkout <pin>
    git -C /tmp/owl -c protocol.file.allow=always submodule update --init
    git -C /tmp/owl apply packaging/owl-airdrop.patch

With leak detection turned on (2026-12-17) the first run found `awdl_election_run` never
freeing its peer iterator: 16 bytes lost per election, which OWL runs every second (upstream
bug; fixed in `packaging/owl-airdrop.patch`). After the fix: 2.5 M runs in 120 s, no reports.

Findings per patch version, with minimized inputs, are in `fuzz/owl/crashes/README.md`. Before the
hardened patch was merged (2026-12-17) the patch on main had four undefined-behaviour alignment
reports (three on the receive path); the hardened patch has none, and their minimised inputs now
replay on every run.

## QA suite (`tests/test_e2e_transfer.py`)

Drives the release CLI as a user would, over loopback with AWDL skipped (`--no-link`,
`--peer`): TLS, /Discover, /Ask, /Upload, prompts, saving. It also plays the iPhone with raw
sockets: chunked requests, dvzip with stored and deflated blocks, staging folders,
AppleDouble sidecars, the last chunk withheld, walking away mid-upload, hostile uploads
(traversal, unannounced files). The `test_shell_*` tests drive the CLI as the desktop shell
does; the driver-profile tests check which OWL options each card gets.

    cargo build --release
    .venv/bin/python -m pytest -q     # AIRDROP_CLI=/usr/bin/airdrop for an installed build

## Known gaps

- **The radio.** Nothing here runs AWDL on air, the helper's privileged steps, or a real
  iPhone. Those are checked by hand (`docs/EXPERIMENTS.md`).
- **`receiver.rs` state.** Its parsing is fuzzed through the code it calls (`HeadReader`,
  `BodyDecoder`, `AskInfo::parse`, `Extractor`, chained as it chains them in `ask`), not its
  async session logic (grants, consent, timers, TLS): the QA suite covers that end to end.
- **Timing.** The fuzzers find hangs only past `-timeout=10`; quadratic-time cases are pinned
  by timed unit tests instead.
- **CI corpus.** CI starts each target from `seeds/<target>` and `regressions/<target>` (read
  only; new inputs go to a scratch folder) and OWL from its seeds plus the minimised reports in
  `crashes/baseline-patch/`. Nothing found in CI is kept between runs.
- **OWL beyond receive.** The OWL fuzzer covers frames in and the frames built from what came
  in; not the host side (`host_recv`, IPv6 from awdl0), netlink, or the command line
  (`tests/owl/` on the reduce-owl-privileges branch covers that).
- **Leaks.** The OWL fuzzer runs with `detect_leaks=1`. Memory still reachable from the peer
  table is not a report, so slow growth of reachable state would go unseen.
