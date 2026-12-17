#!/usr/bin/env bash
# Read-only. Report the running kernel separately from what modprobe would
# choose on the next boot. A per-boot insmod build also has awdl_ba.
set -eu
case ${1:-status} in
    status|check) ;;
    *) echo "usage: $0 status|check" >&2; exit 2 ;;
esac
kernel=$(uname -r)
arch=$(uname -m)
echo "Kernel $kernel ($arch)"
active=0
failed=0
shopt -s nullglob

report() {
    local family=$1 param=$2 driver=$3
    shift 3
    local path version loaded name marker='' ready=yes ba=absent selected=no
    local base=/var/lib/dkms/airdrop-$family
    local cached=("$base"/*/"$kernel/$arch/module/$param.ko"*)
    local sources=("$base"/*/source /usr/src/airdrop-"$family"-*)
    echo "airdrop-$family-dkms"
    if (( ${#cached[@]} )); then
        printf '  DKMS build: %s\n' "${cached[@]}"
    else
        echo "  DKMS build cache: absent or unreadable"
    fi
    for name in "$@"; do
        path=$(modinfo -k "$kernel" -n "$name" 2>/dev/null || true)
        version=$(modinfo -F version "$path" 2>/dev/null || true)
        loaded="not loaded"
        if [[ -d /sys/module/$name ]]; then
            loaded=$(cat "/sys/module/$name/version" 2>/dev/null || echo "loaded (unmarked)")
        fi
        printf '  %s: %s, next load: %s (%s)\n' "$name" "$loaded" "${path:-unknown}" "${version:-unmarked}"
        if [[ $version == *-airdrop && $path == */updates/dkms/* ]]; then
            selected=yes
            if [[ $loaded != "$version" && $loaded != "not loaded" ]]; then
                echo "    Different build selected. Check initramfs and reboot."
            fi
        fi
        if [[ $version != *-airdrop || $loaded != "$version" || $path != */updates/dkms/* ]]; then
            ready=no
        fi
        if [[ -n $marker && $version != "$marker" ]]; then ready=no; fi
        marker=$version
    done
    if [[ $selected == no ]]; then
        if (( ${#cached[@]} )); then
            echo "  Built but not selected. Check dkms status and depmod priority."
        elif (( ${#sources[@]} )); then
            local reason="outside the packaged 7.3.7–7.3.9 sources"
            case ${kernel%%[-+]*} in
                7.3.7|7.3.8|7.3.9) reason="check matching headers and build errors" ;;
            esac
            echo "  airdrop-$family-dkms installed, not built for $kernel ($reason)."
            echo "  See $base/*/build/make.log if present."
        fi
    fi
    if [[ -e /sys/module/$param/parameters/awdl_ba ]]; then
        ba=$(cat "/sys/module/$param/parameters/awdl_ba" 2>/dev/null || echo present)
    else
        ready=no
    fi
    echo "  $param awdl_ba=$ba, matching DKMS modules selected and loaded: $ready"
    if [[ -d /sys/module/$driver ]]; then
        active=1
        if [[ $ready != yes ]]; then failed=1; fi
    fi
}

report rtw89 rtw89_core rtw89_8852be rtw89_core rtw89_pci rtw89_8852b_common rtw89_8852b rtw89_8852be
report mt7921 mt7921e mt7921e mt7921e
if [[ ${1:-status} == check ]]; then
    (( active && !failed )) || { echo "Check matching headers, DKMS build log and module priority. See /usr/share/doc/samara/DKMS.md or docs/DKMS.md in the source folder." >&2; exit 1; }
fi
