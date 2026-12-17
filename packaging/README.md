# Desktop package builds

These recipes produce local builds. Use a clean, trusted source tree and an
isolated builder. Before distribution, set real maintainer details, review
bundled licenses and test the target distro's session and driver integration.
[Desktop use](../docs/DESKTOP.md) and [authorization](../docs/POLKIT.md)
describe what to expect. The user unit is optional. Only the tray starts at
graphical login, with receiving off. Keep the example rule in documentation.

Every package creates the system user `airdrop-owl` (group of the same name,
no home, no shell) that the helper runs OWL as, from `airdrop-owl.sysusers`
installed as `/usr/lib/sysusers.d/airdrop-owl.conf`: pacman's sysusers hook
on Arch, the postinst on Debian, `%post` on Fedora, `users.users` in the NixOS
module. Without it the helper falls back to `nobody` and warns
([OWL security](../docs/OWL-SECURITY.md)). Removing the package leaves the
account, as distributions do with system users.

## Debian and Fedora

Run `packaging/source.sh` from the checkout. It builds a source archive under
`packaging/dist`, including the local Rust sources and lockfile, vendored
Cargo dependencies, the Debian metadata at the archive root and pristine
exports of OWL and radiotap. It uses local Git objects when present and
fetches the pinned commits otherwise. Cargo may need network access at
this preparation step. The subsequent builds use `--frozen` and patch a
copy of OWL, leaving the checkout untouched.

Use a recent compiler (Rust 1.89 or newer, edition 2024). For Debian, install
the build dependencies in the builder, then run from the project root

```sh
cd packaging/dist
tar -xzf airdrop-linux-0.2.0.tar.gz
cd airdrop-linux-0.2.0
dpkg-buildpackage -us -uc -b
```

For Fedora, supply the dependencies from the spec and run from the project root

```sh
rpmbuild -bb --define "_sourcedir $PWD/packaging/dist" packaging/rpm/airdrop.spec
```

To check the common payload without either package manager, unpack the
archive in a fresh directory and run these commands inside its root

```sh
make -f packaging/Makefile build
make -f packaging/Makefile check
make -f packaging/Makefile install DESTDIR="$PWD/stage"
```

The GTK 3 tray uses Python, PyGObject and Ayatana AppIndicator. GIO provides
single-instance routing and notifications. The display-independent controller
uses only the Python standard library. Run its tests from the repository root
with `python -m pytest -q tests/test_tray.py`. To try the UI directly, put
the built CLI on PATH, install the desktop dependencies and launch
`desktop/airdrop-tray`. Do not authorize a development helper as a permanent
passwordless exception.

Use `desktop-file-validate` for the launcher and the autostart entry.
The [Dolphin service menu](https://develop.kde.org/docs/apps/dolphin/service-menus/)
uses KDE's `Type=Service`. Check its action with KService or Dolphin.
The generic validator rejects `MimeType` and `Actions` for this type.

## Nix and NixOS

`packaging/nix/default.nix` builds the same layout under the store path:
`bin/airdrop` (wrapped), `bin/airdrop-tray` (wrapped GApp),
`lib/airdrop/{airdrop-helper,owl,airdrop_client.py}`, the polkit policy,
the user unit, the launcher, autostart entry, Dolphin service menu,
Nautilus extension and docs. Build it with recent nixpkgs (rustc 1.89 or
newer; the expression asserts this)

```sh
nix-build packaging/nix
```

or import it with your pinned `pkgs`. Rust dependencies come from
`Cargo.lock` (`cargoLock.lockFile`; there are no git dependencies, so no
`outputHashes`). OWL is a separate derivation (`passthru.owl`) from the same
upstream commit with `packaging/owl-airdrop.patch`; its radiotap submodule is
a second pinned fetch copied into place, and the GoogleTest targets are
dropped as in the Makefile. The build rewrites `/usr/lib/airdrop/...` in its
private copy of the sources to the store paths, so the policy's
`exec.path`, the rule example and the user unit name the store paths, and
points the helper's fixed tool directories at a small closure of
iproute2, iw, kmod and systemd.

For NixOS, import `packaging/nix/module.nix` and set
`programs.airdrop.enable = true;`. It adds the package to
`environment.systemPackages` (which links the polkit action, autostart entry
and launcher), links `share/nautilus-python` and `share/kio`, ships the user
unit through `systemd.packages` without enabling it, and sets
`security.polkit.enable = true;` and a default for `hardware.bluetooth.enable`.
Enable NetworkManager yourself; the module does not, because it conflicts
with `networking.wireless`.

Nothing in the package is setuid. NixOS provides pkexec only as the setuid
wrapper `/run/wrappers/bin/pkexec`, and the CLI looks pkexec up on `PATH`,
so the `airdrop` wrapper appends `/run/wrappers/bin` to `PATH` (this also
covers the user unit). pkexec then runs the helper by its store path, which
must match the policy's `exec.path` from the same generation. After switching
generations, verify the effective action with
`pkaction --verbose --action-id org.airdrop.helper` and check that
`/run/wrappers/bin/pkexec` exists. The CLI's `doctor` check still looks for
the policy under `/usr/share` and warns on NixOS even when it is loaded.
Apply the optional group rule only after reviewing the copy in the package's
doc directory, whose program path is the store path.

## Arch

Run `cd packaging && makepkg` from the source checkout. The package includes
the [desktop client](../docs/DESKTOP.md#packaging-notes) and CLI.

## What was built and tested

Status on 2026-12-17, on an Arch (CachyOS) host without dpkg, rpmbuild or Nix:

| Format | Status |
| --- | --- |
| Common payload | `packaging/source.sh` produced the archive. In a fresh unpack, offline (`CARGO_NET_OFFLINE=true`), `make build` and `make install DESTDIR=stage` succeeded and staged the files listed by the Makefile; the staged `airdrop --version` ran. `make check` ran `cargo test` (the workspace has no Rust unit tests, 0 run) and then failed only because the host's system Python lacks pytest; the same 9 tray tests pass with the project venv. Both `.desktop` entries pass `desktop-file-validate`. |
| Debian | Written only. `dpkg-buildpackage` was not run here. |
| RPM | Written only. `rpmbuild` was not run here. |
| Nix | Written and parsed only. Both `.nix` files parse without errors with the rnix parser; nothing was evaluated or built. The OWL and radiotap hashes were checked by computing the NAR hash of `git archive` of each pinned commit, which matches the expression (assuming GitHub's tarball equals `git archive`, as it normally does). |
| NixOS module | Written only. The option names used are standard, but the module was not evaluated. |
| Arch | Built offline with `makepkg --holdver`. Verified the tray shebang, file modes, autostart backup entry and both Dolphin menu paths in the archive. |

Open items: build the Debian and RPM packages in clean containers; run
`nix-build packaging/nix` and a NixOS VM test that checks `pkaction`, the
pkexec path and `modprobe` from the helper's cleared environment (NixOS's
kmod falls back to `/run/booted-system/kernel-modules`); confirm the
Nautilus extension is picked up from the linked `share/nautilus-python`.
