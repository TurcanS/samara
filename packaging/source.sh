#!/usr/bin/env bash
# Prepare the private tree for offline deb/rpm builds. Export the pinned
# objects even when the development checkout already has the OWL patch.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
name="airdrop-linux-$version"
mkdir -p packaging/dist
work=$(mktemp -d "$PWD/packaging/dist/source.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
src="$work/$name"
mkdir -p "$src"/{.cargo,docs,desktop,packaging,tests,vendor/owl/radiotap}
cp -r Cargo.{toml,lock} crates LICENSE README.md "$src/"
cp tests/test_tray.py "$src/tests/"
cp docs/{DESKTOP,POLKIT}.md "$src/docs/"
cp desktop/{*.desktop,*.py,airdrop-tray} "$src/desktop/"
cp packaging/{Makefile,*.policy,*.service,*.sysusers,*.rules.example,owl-airdrop.patch} "$src/packaging/"
cp -r packaging/debian "$src/"

export_git() {
    local checkout=$1 repo=$2 rev=$3 destination=$4
    if ! git -C "$checkout" cat-file -e "$rev^{commit}" 2>/dev/null; then
        checkout="$work/${repo##*/}"
        git init -q "$checkout"
        git -C "$checkout" fetch --depth 1 "https://github.com/$repo.git" "$rev"
    fi
    git -C "$checkout" archive "$rev" | tar -x -C "$destination"
}
export_git vendor/owl seemoo-lab/owl 0ee3263f944ea721c355f826aa90d636d012a512 "$src/vendor/owl"
export_git vendor/owl/radiotap radiotap/radiotap-library 94984dd829a605a2d7af55241145c159607f3b30 "$src/vendor/owl/radiotap"
(cd "$src" && cargo vendor --locked vendor/cargo > .cargo/config.toml)
tar -C "$work" -czf "packaging/dist/$name.tar.gz" "$name"
echo "packaging/dist/$name.tar.gz"
