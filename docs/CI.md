# Local and hosted checks

Run from the tree with a current stable Rust toolchain (edition 2024, Clippy, rustfmt), Bash, git,
CMake, C and C++ compilers, pkg-config, OpenSSL, zlib, libpcap, libev and libnl (core, genl and route)
development files, Python 3 and pytest. For the extra checks install Clang, ShellCheck, makepkg,
namcap or a nightly Rust toolchain where available. Nothing in the local runner installs tools.

```sh
scripts/ci.sh --help
PYTHON="$PWD/.venv/bin/python" scripts/ci.sh    # or activate the venv and omit PYTHON
scripts/ci.sh clippy test pytest
scripts/ci.sh owl owl-warnings analyze owl-sanitize
```

The runner needs no root, radio, driver, installed helper or running services. Cargo and git can fetch
missing dependencies. OWL builds in a fresh temporary clone, using local git objects and submodules
when available. The pin in `scripts/build-owl.sh` must match the PKGBUILD. Only the packaged patch
is applied. Local edits to `vendor/owl` stay there. Temporary files are removed on exit.
The pytest stage ensures release binaries exist in `target/release` even when selected alone.

[GitHub Actions](../.github/workflows/ci.yml) runs the same script on Ubuntu with nightly available.
Only the hosted runner provisions Ubuntu dependencies. The Arch container checks the PKGBUILD as
an unprivileged user. `scripts/ci.sh` installs nothing; the Arch job's container installs git and namcap with pacman.

## Results on 2026-12-15

Measured locally on the committed source at `c099fa2` with this runner and format proposal.
The default run exited 0. It continues after failures and exits 1 if any required check failed.
An advisory FAIL reports findings without changing the exit code. SKIP includes the missing
tool or input. Unknown stage names exit 2. Counts are comparisons, never thresholds.

| Stage | Local result | Policy |
|---|---|---|
| `debug`, `release` | Both workspace builds passed | Required |
| `clippy` | All targets, 0 warnings | Required, warnings denied |
| `test` | `cargo test --workspace` passed, 0 tests in this checkout | Required |
| `fmt` | 143 diff sections | Advisory |
| `owl` | Release build passed, 11 GCC warnings | Build required |
| `owl-warnings` | Debug build passed, 5 warnings under `-Wall -Wextra` | Build required |
| `analyze` | Clang 23.1.7, 21 C files, 8 warnings, 0 failed invocations | Advisory |
| `owl-tests` | Skipped, no `tests/owl/build.sh` | Required when present |
| `pytest` | 38 passed over loopback and fixtures | Required |
| `shellcheck` | ShellCheck 0.11.0, 11 scripts, 6 diagnostics | Advisory |
| `python` | All 8 Python scripts compiled | Required |
| `pkgbuild` | `makepkg --printsrcinfo` passed | Required when available |
| `namcap` | Skipped, tool unavailable | Run when available |
| `owl-sanitize` | OWL built with ASan and UBSan, daemon never started | Required |
| `rust-sanitize` | AddressSanitizer harnesses passed on nightly-2026-11-03, 0 tests | Required when nightly is installed |

The six Rust tests in the main checkout belong to the uncommitted proximity prototype.
Neither Rust test pass here exercised those tests. New workspace tests are discovered automatically.

GCC 16.2.1 reported a packed-member address in radiotap, a signed comparison in state.c and three
ignored libpcap results in io.c. Release added six possible uninitialized uses in netutils.c.
Clang reported five uninitialized branches in netutils.c, a possible null argument in core.c and
two dead stores (rx.c and version.c). These are diagnostics pending review. The analyzer uses
CMake's compilation database. With only cppcheck available, its findings are reported separately.
ShellCheck found two SC2024 warnings, three SC2086 notes and one SC2012 note. Counts depend on
compiler versions and the selected source revision.

## Optional targets

- `tests/owl/build.sh` runs from the project root with `OWL_SRC` pointing to the patched source
  and `OWL_BUILD` naming a temporary build directory. The hook owns compilation and test execution.
- `scripts/ci.sh fuzz` has two contracts. `fuzz/Cargo.toml` is a cargo-fuzz crate with its own
  `[workspace]` table: the stage builds it with the pinned nightly (`NIGHTLY`, default
  nightly-2026-11-03) and runs each target from `cargo fuzz list` for 60 s. `fuzz/owl/build.sh` is
  run with `OWL_SRC` (patched OWL checkout), `OWL_BUILD` (scratch dir) and `FUZZ_SECONDS=60`; it builds
  and runs the OWL harnesses itself. Either may be absent. Not part of the default run; its Actions
  job is optional. `rust-sanitize` uses the same pinned nightly and skips when it is not installed.
- Advisory stages (fmt, analyze, shellcheck) fail only when their count rises above the measured
  baseline (143, 8, 6), so a new warning shows up instead of hiding in a stage that is always red.

## Format decision

The committed [rustfmt.toml](../rustfmt.toml) is active (it drives `cargo fmt` and editor format-on-save); it preserves the order of imports and modules and allows
compact expressions. No Rust files were rewritten. Measured with rustfmt 1.11.0-stable by counting
lines beginning with `Diff in ` in `cargo fmt --all --check` output. These are sections, not files.
Reproduce another width with `cargo fmt --all --check -- --config max_width=140`.

| Width | Small heuristics | Reorder imports/modules | Diff sections |
|---|---|---|---|
| 100 (stock) | Default | yes | 555 |
| 120 | Max | yes | 267 |
| 140 | Max | yes | 186 |
| 160 | Max | yes | 164 |
| 140 | Max | no | 165 |
| 160 | Max | no | 143 |
| 180 | Max | no | 147 |

A read-only `rustfmt --check --edition 2024` on the four crate roots reproduced the same stock
and proposed counts. With the main checkout's prototype included they were 569 and 148.
A wider limit can also join lines the author split by hand.

**Recommendation.** Keep 160/Max advisory and review new formatting in context. Other choices are
to require rustfmt only for new files while the backlog remains, or to agree on a width and do
one isolated formatting commit followed by a mandatory check. The latter creates a large diff
and should wait until concurrent source changes have landed.
