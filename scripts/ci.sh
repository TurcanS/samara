#!/usr/bin/env bash
# Radio-free checks. Run all with scripts/ci.sh, or name stages, e.g. scripts/ci.sh test pytest.
set -euo pipefail
cd "$(dirname "$0")/.."
nightly_pin=${NIGHTLY:-nightly-2026-11-03}
stages=(debug release clippy test fmt owl owl-warnings analyze owl-tests pytest shellcheck python pkgbuild namcap owl-sanitize rust-sanitize)
usage() {
    echo "Usage: scripts/ci.sh [STAGE ...]"
    echo "Default: ${stages[*]}"
    echo "Optional: fuzz (nightly + cargo-fuzz for fuzz/Cargo.toml; fuzz/owl/build.sh for OWL)."
    echo "Set PYTHON to select a pytest environment, NIGHTLY to pick the pinned nightly (default $nightly_pin)."
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then usage; exit 0; fi
if (( !$# )); then set -- "${stages[@]}"; fi
for stage in "$@"; do
    if [[ " ${stages[*]} fuzz " != *" $stage "* || $stage == *" "* ]]; then
        usage >&2; exit 2
    fi
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python=${PYTHON:-python3}
src=$tmp/owl
skip() { echo "$*" >"$tmp/skip"; exit 0; }

# Keep the developer's checkout (possibly a worktree with local edits) read-only.
# Use the same pin and patch as build-owl.sh and the PKGBUILD, even with a local clone.
prepare_owl() {
    [[ ! -f $tmp/patched ]] || return 0
    rm -rf "$src"  # retry cleanly after a failed checkout or patch
    local pin origin=https://github.com/seemoo-lab/owl.git module
    pin=$(sed -n 's/^commit=//p' scripts/build-owl.sh)
    grep -Fxq "_owlcommit=$pin" packaging/PKGBUILD || { echo "OWL pins disagree"; return 1; }
    local -a urls=()
    if [[ -e vendor/owl/.git ]] && git -C vendor/owl cat-file -e "$pin^{commit}" 2>/dev/null; then
        origin=$PWD/vendor/owl
        for module in radiotap googletest; do
            if [[ -e vendor/owl/$module/.git ]]; then
                urls+=(-c "submodule.$module.url=$origin/$module")
            fi
        done
    fi
    git clone -q --no-checkout --no-hardlinks "$origin" "$src"
    git -C "$src" checkout -q --detach "$pin"
    git -C "$src" -c protocol.file.allow=always "${urls[@]}" submodule update --init --recursive
    git -C "$src" apply "$PWD/packaging/owl-airdrop.patch"
    touch "$tmp/patched"
}

configure_owl() {
    prepare_owl
    cmake -S "$src" -B "$tmp/$stage-build" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
        -Wno-dev -Wno-deprecated "$@"
}

build_owl() {
    configure_owl "$@"
    cmake --build "$tmp/$stage-build" --target owl --parallel "$(nproc)"
}

# Count diagnostics, not the analyzer's explanatory notes. Use the actual include paths
# and defines from this build, excluding googletest and OWL's upstream test binaries.
analyze_owl() {
    if ! command -v clang >/dev/null; then
        command -v cppcheck >/dev/null || skip "neither clang nor cppcheck available"
        prepare_owl
        cppcheck --quiet --error-exitcode=1 --template=gcc "$src"/{daemon,src,radiotap}/*.c 2>&1 | tee "$tmp/cppcheck"
        return
    fi
    configure_owl -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug
    "$python" - "$tmp/$stage-build/compile_commands.json" <<'PY'
import json, shlex, subprocess, sys
from pathlib import Path

units = warnings = errors = 0
for item in json.loads(Path(sys.argv[1]).read_text()):
    source = Path(item["file"])
    if source.suffix != ".c" or source.parent.name not in {"daemon", "src", "radiotap"}:
        continue
    args = shlex.split(item["command"])[1:]
    args.remove("-c")
    out = args.index("-o")
    del args[out:out + 2]
    run = subprocess.run(["clang", "--analyze", "-Xanalyzer", "-analyzer-output=text", *args],
                         cwd=item["directory"], stderr=subprocess.PIPE, text=True)
    print(run.stderr, end="")
    units += 1
    warnings += run.stderr.count(": warning:")
    errors += bool(run.returncode)
print(f"Clang analyzer: {units} files, {warnings} warnings (baseline 8), {errors} failed invocations")
sys.exit(bool(errors or warnings > 8 or not units))
PY
}

# A pinned nightly: an unpinned one would turn CI red on a toolchain regression with no code change.
nightly() {
    command -v rustup >/dev/null || skip "rustup unavailable"
    toolchain=$nightly_pin
    rustup run "$toolchain" rustc -V >/dev/null 2>&1 || skip "$toolchain not installed (rustup toolchain install $toolchain)"
    echo "Using $toolchain"
}

# Advisory stages compare against a measured baseline: FAIL (still advisory) only when the count grows,
# so a new warning is visible instead of hiding in a stage that is always red.
over_baseline() { local what=$1 count=$2 base=$3; echo "$what: $count (baseline $base)"; (( count <= base )); }

run_stage() {
    case $stage in
        debug) cargo build --workspace --locked ;;
        release) cargo build --workspace --locked --release --target-dir target ;;
        clippy) cargo clippy --workspace --all-targets --locked -- -D warnings ;;
        test) cargo test --workspace --locked ;;
        fmt)
            cargo fmt --all --check >"$tmp/fmt" || true
            if [[ -s $tmp/fmt ]]; then head -n 20 "$tmp/fmt"; echo "Full diff: cargo fmt --all --check"; fi
            over_baseline "rustfmt diff sections" "$(grep -c '^Diff in ' "$tmp/fmt" || true)" 143 ;;
        owl) build_owl -DCMAKE_BUILD_TYPE=Release ;;
        owl-warnings)
            build_owl -DCMAKE_BUILD_TYPE=Debug '-DCMAKE_C_FLAGS=-Wall -Wextra' 2>&1 | tee "$tmp/warnings"
            echo "C warnings: $(grep -c ': warning:' "$tmp/warnings" || true) (baseline 5)" ;;
        analyze) analyze_owl ;;
        owl-tests)
            [[ -f tests/owl/build.sh ]] || skip "no tests/owl/build.sh"
            prepare_owl
            export OWL_SRC="$src" OWL_BUILD="$tmp/owl-tests-build"
            if [[ -x tests/owl/build.sh ]]; then tests/owl/build.sh; else bash tests/owl/build.sh; fi ;;
        pytest)
            # Also rebuild when pytest is selected on its own.
            cargo build --workspace --release --locked --target-dir target
            "$python" -B -m pytest -q ;;
        shellcheck)
            command -v shellcheck >/dev/null || skip "shellcheck unavailable"
            shellcheck --format=gcc scripts/*.sh >"$tmp/shellcheck" || true
            cat "$tmp/shellcheck"
            over_baseline "ShellCheck diagnostics" "$(wc -l <"$tmp/shellcheck")" 6 ;;
        python) PYTHONPYCACHEPREFIX="$tmp/pycache" "$python" -m py_compile scripts/*.py ;;
        pkgbuild)
            command -v makepkg >/dev/null || skip "makepkg unavailable"
            cd packaging
            makepkg --printsrcinfo ;;
        namcap)
            command -v namcap >/dev/null || skip "namcap unavailable"
            cd packaging
            # namcap exits 0 even when it reports errors.
            namcap PKGBUILD | tee "$tmp/namcap"
            ! grep -q ' E: ' "$tmp/namcap" ;;
        owl-sanitize)
            build_owl -DCMAKE_BUILD_TYPE=Debug '-DCMAKE_C_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer' ;;
        rust-sanitize)
            nightly
            local host
            host=$(rustup run "$toolchain" rustc -vV | sed -n 's/^host: //p')
            RUSTFLAGS=-Zsanitizer=address rustup run "$toolchain" cargo test --workspace --locked --target "$host" ;;
        fuzz)
            # Two contracts: fuzz/Cargo.toml is a cargo-fuzz crate (own [workspace] table), and
            # fuzz/owl/build.sh builds and runs OWL harnesses given OWL_SRC (patched) and OWL_BUILD.
            [[ -f fuzz/Cargo.toml || -f fuzz/owl/build.sh ]] || skip "no fuzz/Cargo.toml or fuzz/owl/build.sh"
            local target failed=0
            if [[ -f fuzz/Cargo.toml ]]; then
                ( nightly
                  export RUSTUP_TOOLCHAIN=$toolchain
                  cargo fuzz build
                  cargo fuzz list >"$tmp/targets"
                  [[ -s $tmp/targets ]] || { echo "No fuzz targets found"; exit 1; }
                  while read -r target; do
                      # New inputs go to a scratch corpus (first directory); the committed seeds
                      # and regression inputs are read only, so every run starts from them.
                      corpus=("$tmp/corpus-$target")
                      mkdir -p "${corpus[0]}"
                      for d in "$PWD/fuzz/seeds/$target" "$PWD/fuzz/regressions/$target"; do
                          [[ ! -d $d ]] || corpus+=("$d")
                      done
                      cargo fuzz run "$target" "${corpus[@]}" -- -max_total_time=60 </dev/null || failed=1
                  done <"$tmp/targets"
                  exit "$failed" ) || failed=1
            fi
            if [[ -f fuzz/owl/build.sh ]]; then
                [[ ! -f $tmp/skip ]] || { echo "cargo-fuzz part skipped: $(cat "$tmp/skip")"; rm "$tmp/skip"; }
                prepare_owl
                OWL_SRC="$src" OWL_BUILD="$tmp/fuzz-owl-build" FUZZ_SECONDS=60 bash fuzz/owl/build.sh </dev/null || failed=1
            fi
            return "$failed" ;;
    esac
}

# A subshell with errexit enabled catches intermediate failures, including in functions.
# The parent keeps running independent stages and returns the combined status.
failed=0
for stage in "$@"; do
    echo "== $stage =="
    set +e
    (set -e; run_stage)
    rc=$?
    set -e
    case $rc in
        0)
            if [[ -f $tmp/skip ]]; then
                echo "SKIP $stage — $(cat "$tmp/skip")"
                rm "$tmp/skip"
            else
                echo "PASS $stage"
            fi ;;
        *)
            case $stage in
                fmt|analyze|shellcheck) echo "FAIL $stage — advisory (exit $rc)" ;;
                *) echo "FAIL $stage — exit $rc"; failed=1 ;;
            esac ;;
    esac
done
exit "$failed"
