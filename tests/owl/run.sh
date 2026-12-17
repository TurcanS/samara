#!/usr/bin/env bash
# OWL regression tests, no hardware and no root: crafted frames through the receive path
# (test_rx), the peer table's hash map (test_hashmap), the privilege drop and system-call
# allow-list (test_sandbox, run unprivileged) and OWL's command line, all built with
# AddressSanitizer + UndefinedBehaviorSanitizer (any report fails the run).
#
#   tests/owl/run.sh            # needs vendor/owl with packaging/owl-airdrop.patch applied
#                               # (scripts/build-owl.sh does both)
#   OWL=/path/to/owl tests/owl/run.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
owl="${OWL:-$root/vendor/owl}"
out="${OWL_BUILD:-$root/target/owl-tests}"
cc="${CC:-clang}"
mkdir -p "$out"

if ! grep -q "AWDL_RX_MAX_FRAMES" "$owl/src/rx.h" 2>/dev/null; then
  echo "run.sh: $owl lacks our patch (run scripts/build-owl.sh first)" >&2
  exit 2
fi

san=(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g -O1)
inc=(-I"$owl/src" -I"$owl/daemon" -I"$owl/radiotap" -I"$root/tests/owl")
defs=(-D_BSD_SOURCE -D_DEFAULT_SOURCE -DRADIOTAP_SUPPORT_OVERRIDES)
lib_src=()
for f in "$owl"/src/*.c; do lib_src+=("$f"); done

# The radiotap library (a submodule, outside our patch) shifts 1 << 31 in an int for every
# frame (IEEE80211_RADIOTAP_EXT): undefined in C, harmless with GCC and clang. That one check
# is off for that one file; everything else in it is checked.
"$cc" "${san[@]}" -fno-sanitize=shift-base "${inc[@]}" "${defs[@]}" -w -c -o "$out/radiotap.o" "$owl/radiotap/radiotap.c"
"$cc" "${san[@]}" "${inc[@]}" "${defs[@]}" -w -o "$out/test_rx" \
  "$root/tests/owl/test_rx.c" "$root/tests/owl/stubs.c" "$owl/daemon/core.c" "$out/radiotap.o" \
  "${lib_src[@]}" -lpcap -lev
"$cc" "${san[@]}" "${inc[@]}" -w -o "$out/test_hashmap" "$root/tests/owl/test_hashmap.c" "$owl/src/siphash24.c"
# The allow-list test without AddressSanitizer: its runtime makes calls of its own (the reason
# a sanitizer build of OWL runs with -Z log, docs/OWL-SECURITY.md), which the filter kills.
"$cc" -fsanitize=undefined -fno-sanitize-recover=all -g -O1 "${inc[@]}" -Wall -Wextra -Werror -o "$out/test_sandbox" "$root/tests/owl/test_sandbox.c" \
  "$owl/daemon/sandbox.c" "$owl/src/log.c"
# shellcheck disable=SC2046
"$cc" "${san[@]}" "${inc[@]}" "${defs[@]}" -w -o "$out/test_netutils" "$root/tests/owl/test_netutils.c" \
  "$owl/daemon/netutils.c" "$owl/src/channel.c" "$owl/src/log.c" $(pkg-config --cflags --libs libnl-3.0 libnl-genl-3.0 libnl-route-3.0)

# Stack-use-after-return off: test_rx dirties the real stack before a parse on purpose.
export ASAN_OPTIONS="detect_leaks=0:detect_stack_use_after_return=0:abort_on_error=0"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
status=0
"$out/test_rx" || status=1
"$out/test_hashmap" || status=1
"$out/test_netutils" || status=1
"$out/test_sandbox" || status=1

# OWL's own command line, from a sanitizer build of the daemon: over-long interface names
# must be refused, not copied into fixed buffers; -Z takes kill|log|off only, and not -d with
# kill (-d opens a file per bad frame). The run stops before any privileged step.
# A cache made from another OWL checkout cannot be reused (CMake refuses): start over.
if [[ -f $out/owl-asan/CMakeCache.txt ]] && ! grep -Fxq "CMAKE_HOME_DIRECTORY:INTERNAL=$owl" "$out/owl-asan/CMakeCache.txt"; then
  rm -rf "$out/owl-asan"
fi
cmake -S "$owl" -B "$out/owl-asan" -DCMAKE_BUILD_TYPE=Debug -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_C_COMPILER="$cc" -DCMAKE_C_FLAGS="${san[*]}" -Wno-dev >/dev/null
cmake --build "$out/owl-asan" --target owl -j"$(nproc)" >/dev/null
long="$(head -c 5000 /dev/zero | tr '\0' a)"
for args in "-i owl-test-none -h $long" "-i $long" "-g $long -i owl-test-none" "-G $long -i owl-test-none" \
            "-Z enforce -i owl-test-none" "-d -Z kill -i owl-test-none"; do
  set +e
  # shellcheck disable=SC2086
  msg="$("$out/owl-asan/daemon/owl" $args 2>&1)"
  rc=$?
  set -e
  if grep -q "Sanitizer" <<<"$msg"; then
    echo "cli ${args:0:20}...          FAIL (sanitizer report)"; echo "$msg" | grep -A5 Sanitizer | head -20
    status=1
  elif [[ $rc -eq 0 ]]; then
    echo "cli ${args:0:20}...          FAIL (exit 0)"; status=1
  else
    echo "cli ${args:0:20}...          ok"
  fi
done
exit $status
