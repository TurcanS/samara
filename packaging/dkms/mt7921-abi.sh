# Sourced by build.sh. mt7921e shares private structures with the distro's
# mt76 stack. modpost's srcversion omits headers outside mt7921/ itself.
check_mt7921_sources() {
    local parent=${dir%/*} tree header stock actual
    # Compare against the tree we build from: a distro's own full sources are their own reference.
    local reference="$src/$parent"
    [[ $src == "linux-$version" || -d $reference ]] || reference="linux-$version/$parent"
    for tree in "$kernel_source_dir" "/lib/modules/$kernelver/source"; do
        for header in "$tree/$parent/"*.h; do
            [[ -e $header ]] || continue
            cmp -s "$header" "$reference/${header##*/}" &&
                cmp -s "$header" "work/$parent/${header##*/}" ||
                fail "mt76 header mismatch: $header. Refusing to mix driver ABIs"
        done
    done

    # Never use module-name lookup here: it could resolve to a DKMS override.
    local originals=("/lib/modules/$kernelver/kernel/$dir/mt7921e.ko"*)
    (( ${#originals[@]} == 1 )) && [[ -f ${originals[0]} ]] || fail "need one in-tree mt7921e module"
    stock=$(modinfo -F srcversion "${originals[0]}") || fail "cannot read in-tree mt7921e"
    [[ -n $stock ]] || fail "in-tree mt7921e has no srcversion"
    # Preserve in-tree relative paths in .cmd files so modpost hashes the
    # same local headers. Building from inside mt7921/ changes the hash.
    echo "obj-m += $dir/" > work/Kbuild
    make "${args[@]}" modules
    actual=$(modinfo -F srcversion "work/$dir/mt7921e.ko")
    make "${args[@]}" clean
    [[ $actual == "$stock" ]] || fail "unpatched mt7921e srcversion ${actual:-missing} differs from in-tree $stock"
    echo "Unpatched mt7921e matches in-tree srcversion $stock"
}

# Compile the size checks into the patched translation unit. This also works
# when the kernel has split BTF but external modules lack debug information.
btf_assertions() {
    local base=$1 file=$2 module=$3
    echo "Checking shared structure sizes against $module ($file)"
    bpftool -B "$base" btf dump file "$file" format raw |
        awk -v module="$module" '
            $2 == "STRUCT" && $3 ~ /^\047(mt76_dev|mt76_phy|mt76_wcid|mt792x_dev|mt792x_phy|mt792x_sta|mt792x_vif)\047$/ && $4 ~ /^size=[0-9]+$/ {
                gsub(/\047/, "", $3)
                seen[$3] = 1
                printf "static_assert(sizeof(struct %s) == %s, \"%s BTF size mismatch: %s\");\n", $3, substr($4, 6), module, $3
            }
            END {
                if (!seen["mt76_dev"] || !seen["mt76_phy"] || !seen["mt76_wcid"]) exit 1
                if (module != "mt76" && (!seen["mt792x_dev"] || !seen["mt792x_phy"])) exit 1
            }' >> "work/$dir/pci.c" || fail "cannot verify shared types in $module BTF"
}

check_mt7921_btf() {
    local module file live base="$kernel_source_dir/vmlinux" parent=${dir%/*} checked
    # On a kernel with module BTF this is the only guard on mt76.h / mt792x.h (srcversion
    # omits them and distro headers packages often lack them): fail closed. Skip only
    # when the target kernel has no module BTF at all.
    if ! grep -Fxq CONFIG_DEBUG_INFO_BTF_MODULES=y "$config"; then
        echo "WARNING: target kernel has no module BTF (CONFIG_DEBUG_INFO_BTF_MODULES), mt76 size checks skipped" >&2
        return
    fi
    command -v bpftool >/dev/null || fail "bpftool is required to check mt76 structure sizes (Arch: install bpf)"
    local running=no
    if [[ $(uname -r) == "$kernelver" && -r /sys/kernel/btf/vmlinux ]]; then
        running=yes
        [[ -f $base ]] || base=/sys/kernel/btf/vmlinux
    fi
    for module in mt76 mt792x-lib mt7921/mt7921-common mt7921/mt7921e; do
        local files=("/lib/modules/$kernelver/kernel/$parent/$module.ko"*)
        module=${module##*/}
        live=/sys/kernel/btf/${module//-/_}
        checked=no
        if [[ $running == yes && -e $live ]]; then
            btf_assertions /sys/kernel/btf/vmlinux "$live" "$module"
            checked=yes
        fi
        if [[ ! -f $base || ! -f ${files[0]} ]]; then
            [[ $checked == yes ]] || fail "no BTF source for $module (target vmlinux or module file missing)"
            echo "WARNING: no target vmlinux or $module file, on-disk BTF check skipped (live BTF checked)" >&2
            continue
        fi
        (( ${#files[@]} == 1 )) || fail "ambiguous in-tree $module"
        file=${files[0]}
        case $file in
            *.zst) zstd -dc "$file" > work/stock.ko ;;
            *.xz) xz -dc "$file" > work/stock.ko ;;
            *.gz) gzip -dc "$file" > work/stock.ko ;;
            *.ko) cp "$file" work/stock.ko ;;
            *) fail "unknown module compression: $file" ;;
        esac
        readelf -SW work/stock.ko > work/sections
        if grep -q '\.BTF ' work/sections; then
            btf_assertions "$base" work/stock.ko "$module"
        elif [[ $checked == yes ]]; then
            echo "WARNING: $module has no on-disk BTF, live BTF checked" >&2
        else
            fail "$module has no BTF although the kernel enables module BTF"
        fi
        rm work/stock.ko work/sections
    done
}
