# OWL fuzzer findings

Minimized inputs for `fuzz/owl/fuzz_rx.c` (a sequence of frames, each a u16 LE length and
its bytes). Replay one against a build of the harness:

    OWL_SRC=... OWL_BUILD=/tmp/owl-fuzz FUZZ_SECONDS=0 bash fuzz/owl/build.sh
    /tmp/owl-fuzz/fuzz_rx fuzz/owl/crashes/baseline-patch/<file>

They are not seeds: `build.sh` does not replay them, so CI against a patch that still has
them stays green for what it does find.

## baseline-patch/ (packaging/owl-airdrop.patch on main, blob 9a11564)

All four are UndefinedBehaviorSanitizer alignment reports: cast-pointer loads and stores at
odd offsets. x86-64 does them without complaint, but they are undefined behaviour the compiler
may exploit (and a fault on strict-alignment CPUs), and the three receive-side ones are
reachable by any device in radio range. No AddressSanitizer report (out-of-bounds, use after
free) came up.

| file | report | path |
|---|---|---|
| `tx-dps-tlv-misaligned-store` (empty input) | tx.c:297 store of `uint16_t` to a misaligned address | `awdl_send_action` → `awdl_init_data_path_state_tlv`: every PSF/MIF OWL sends |
| `rx-tlv-header-misaligned-le16` | wire.c:144 `read_le16` | `awdl_rx_action` → `read_tlv`: the length of every TLV in an action frame |
| `rx-election-tlv-misaligned-le32` | wire.c:160 `read_le32` | `awdl_rx_action` → `awdl_handle_election_params_tlv` |
| `rx-llc-misaligned-be16` | wire.c:152 `read_be16` | `awdl_rx_data` → `awdl_valid_llc_header` → `llc_parse` |

With those four suppressed (`OWL_FUZZ_UBSAN_SUPP`, `alignment:<function>` per line), a
10-minute run (9.3 M executions) found nothing more.

## The reduce-owl-privileges patch (commit b27398b, blob f66b24b)

None of the four reproduce: tx.c writes through `put16` and wire.c reads with `memcpy`.
A 10-minute run (6.5 M executions, no suppressions) found nothing new.
