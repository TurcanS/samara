#!/usr/bin/env bash
# Build OWL's receive-path fuzzer (fuzz_rx.c) with libFuzzer + ASan + UBSan and run it.
#
# Contract (scripts/ci.sh, stage "fuzz"):
#   OWL_SRC       a patched OWL checkout (upstream pin + packaging/owl-airdrop.patch); read-only
#   OWL_BUILD     scratch folder for objects, the binary, the working corpus and crash files
#   FUZZ_SECONDS  how long to fuzz (default 60); 0 only builds and replays the seeds
# Optional:
#   OWL_FUZZ_UBSAN_SUPP  a UBSan suppressions file (e.g. "alignment:awdl_init_data_path_state_tlv"),
#                        to fuzz past findings already recorded in fuzz/owl/crashes/
# Exit status: 0 when the run found nothing, 1 on a crash (its input is in $OWL_BUILD/crashes).
#
#   OWL_SRC=/tmp/owl OWL_BUILD=/tmp/owl-fuzz FUZZ_SECONDS=600 bash fuzz/owl/build.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${OWL_SRC:?OWL_SRC must name a patched OWL checkout}"
: "${OWL_BUILD:?OWL_BUILD must name a scratch folder}"
seconds="${FUZZ_SECONDS:-60}"
cc="${CC:-clang}"

if ! grep -q "AWDL_RX_MAX_FRAMES" "$OWL_SRC/src/rx.h" 2>/dev/null; then
  echo "fuzz/owl/build.sh: $OWL_SRC lacks packaging/owl-airdrop.patch" >&2
  exit 2
fi
mkdir -p "$OWL_BUILD/obj" "$OWL_BUILD/corpus" "$OWL_BUILD/crashes"

san=(-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g -O1)
ubsan="print_stacktrace=1:halt_on_error=1"
if [[ -n ${OWL_FUZZ_UBSAN_SUPP:-} ]]; then
  # Suppressions only apply to recoverable checks; halt_on_error still stops on the rest.
  san=("${san[@]/-fno-sanitize-recover=undefined/-fsanitize-recover=undefined}")
  ubsan+=":suppressions=$(realpath "$OWL_FUZZ_UBSAN_SUPP")"
fi
inc=(-I"$OWL_SRC/src" -I"$OWL_SRC/daemon" -I"$OWL_SRC/radiotap")
defs=(-D_BSD_SOURCE -D_DEFAULT_SOURCE -DRADIOTAP_SUPPORT_OVERRIDES)
objs=()
compile() { # source, extra flags...
  local src=$1 obj
  shift
  obj="$OWL_BUILD/obj/$(basename "$(dirname "$src")")-$(basename "$src" .c).o"
  # -fsanitize=fuzzer-no-link on OWL itself: coverage without a second main.
  "$cc" "${san[@]/-fsanitize=fuzzer,/-fsanitize=fuzzer-no-link,}" "${inc[@]}" "${defs[@]}" -w "$@" -c -o "$obj" "$src"
  objs+=("$obj")
}
# The radiotap library (a submodule outside our patch) shifts 1 << 31 in an int for every
# frame (IEEE80211_RADIOTAP_EXT): undefined in C, harmless with GCC and clang. That one check
# is off for that one file.
compile "$OWL_SRC/radiotap/radiotap.c" -fno-sanitize=shift-base
for f in "$OWL_SRC"/src/*.c; do compile "$f"; done
compile "$OWL_SRC/daemon/core.c"
compile "$here/stubs.c"
"$cc" "${san[@]}" "${inc[@]}" "${defs[@]}" -w -o "$OWL_BUILD/fuzz_rx" "$here/fuzz_rx.c" "${objs[@]}" -lpcap -lev
echo "built $OWL_BUILD/fuzz_rx"

# Leaks on: memory still reachable from the peer table is not reported, memory dropped
# per input is (it found the election iterator lost every second, fixed in the patch).
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-$ubsan}"
# The minimised UBSan reports against the old patch replay on every run as regressions.
seeds=("$here/seeds" "$here/crashes/baseline-patch")
args=(-dict="$here/owl.dict" -max_len=4096 -timeout=10 -print_final_stats=1
      -artifact_prefix="$OWL_BUILD/crashes/")
if [[ $seconds == 0 ]]; then
  # Replay only: every seed must pass.
  exec "$OWL_BUILD/fuzz_rx" "${args[@]}" -runs=0 "${seeds[@]}"
fi
"$OWL_BUILD/fuzz_rx" "${args[@]}" -max_total_time="$seconds" "$OWL_BUILD/corpus" "${seeds[@]}"
