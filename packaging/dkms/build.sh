#!/usr/bin/env bash
# Runs in DKMS's disposable build directory. Keep preparation inside MAKE:
# a failed PRE_BUILD hook alone need not stop DKMS from running make.
set -euo pipefail
cd "$(dirname "$0")"
kernelver=${1:?expected target kernel release}
kernel_source_dir=${2:?expected target kernel build directory}
# shellcheck source=/dev/null
source ./dkms.conf
fail() { echo "$PACKAGE_NAME ($kernelver): $*" >&2; exit 1; }

[[ $kernelver =~ $BUILD_EXCLUSIVE_KERNEL ]] || fail "unsupported kernel, need Linux 7.3.7 or newer in the 7.3 series"
config=$kernel_source_dir/include/config/auto.conf
[[ -r $config && -r $kernel_source_dir/Module.symvers ]] || fail "install matching kernel headers"
grep -Fxq "$kernelver" "$kernel_source_dir/include/config/kernel.release" || fail "headers are for another kernel"

dir=${BUILT_MODULE_LOCATION[0]#work/}
case "$PACKAGE_NAME" in
    airdrop-rtw89) patchfile=rtw89-awdl.diff; param=rtw89_core ;;
    airdrop-mt7921) patchfile=mt7921-awdl.diff; param=mt7921e ;;
    *) fail "unknown driver family" ;;
esac
expected=()
for i in "${!BUILT_MODULE_NAME[@]}"; do
    name=${BUILT_MODULE_NAME[i]}
    if grep -Fxq "CONFIG_${name^^}=m" "$config"; then
        expected+=("$name")
    elif [[ -z ${BUILD_EXCLUSIVE_CONFIG[i]:-} ]] || grep -Fxq "CONFIG_${name^^}=y" "$config"; then
        fail "need CONFIG_${name^^}=m in the target kernel"
    fi
done

# Prefer the distribution's sources when present. Copy only source inputs:
# never patch a kernel tree or reuse its kbuild products.
version=${kernelver%%[-+]*}
src=
for tree in "$kernel_source_dir" "/lib/modules/$kernelver/source" "linux-$version"; do
    if [[ -f $tree/$dir/Makefile && -f $tree/$dir/pci.c ]]; then
        src=$tree
        break
    fi
done
[[ -n $src ]] || fail "no matching driver source. Update $PACKAGE_NAME-dkms or provide /lib/modules/$kernelver/source"
echo "Building $PACKAGE_NAME for $kernelver from $src"
# A fresh tree also prevents a stale object from passing validation.
mkdir work || fail "use a fresh DKMS build directory"
mkdir -p "work/$dir"
cp "$src/$dir/"{Makefile,*.c,*.h} "work/$dir/"
args=(-C "$kernel_source_dir" -j"${3:-2}")
if grep -Fxq CONFIG_CC_IS_CLANG=y "$config"; then args+=(LLVM=1); fi
if [[ $param == mt7921e ]]; then
    cp "$src/$dir/../"*.h "work/$dir/../"
    args+=(M="$PWD/work" CONFIG_MT7921_COMMON= CONFIG_MT7921S= CONFIG_MT7921U=)
    source ./mt7921-abi.sh
    check_mt7921_sources
else
    args+=(M="$PWD/work/$dir")
fi
[[ -s $patchfile ]] || fail "missing or empty $patchfile"
patch --directory=work -p1 --batch --forward --fuzz=0 < "$patchfile" ||
    fail "$patchfile does not apply cleanly. Refusing to build; update $PACKAGE_NAME-dkms"

# Give even unchanged sibling modules a distinct version for DKMS's
# per-module version check and for read-only diagnostics in sysfs.
marker="$PACKAGE_VERSION-${PACKAGE_RELEASE:?packaged dkms.conf required (PACKAGE_RELEASE is added by the PKGBUILD)}-airdrop"
sed -i "/^MODULE_LICENSE(/a MODULE_VERSION(\"$marker\");" "work/$dir/"*.c
if [[ $param == mt7921e ]]; then check_mt7921_btf; fi
make "${args[@]}" modules

# Fail the entire build on any missing, unexpected or unmarked module.
cd "work/$dir"
for name in "${expected[@]}"; do
    [[ $(modinfo -F version "./$name.ko") == "$marker" ]] || fail "missing or unmarked $name"
    [[ $(modinfo -F vermagic "./$name.ko") == "$kernelver "* ]] || fail "wrong vermagic for $name"
done
built=(*.ko)
(( ${#built[@]} == ${#expected[@]} )) || fail "unexpected module set, check dkms.conf against this kernel"
modinfo -F parmtype "./$param.ko" | grep -Fxq 'awdl_ba:bool' || fail "$param lacks awdl_ba"
