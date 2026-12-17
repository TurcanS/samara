# Persistent AirDrop Wi-Fi drivers

These are optional Arch packages, independent of the CLI package. Install only the one for
your adapter. A failed build leaves that target without a new override. Keep a bootable
known-good kernel and a local console available before changing the driver.

| Package | Intended adapter | Replaces |
| --- | --- | --- |
| `airdrop-rtw89-dkms` | Realtek RTL8852BE | The five 8852BE modules and all other configured rtw89 siblings sharing the core |
| `airdrop-mt7921-dkms` | MediaTek MT7921/MT7922 PCIe | Only `mt7921e`. The distro provides `mt7921-common` and the rest of mt76 |

**Packaged build targets** are modular Linux 7.3.7, 7.3.8 and 7.3.9 with matching headers
and unmodified upstream driver interfaces. Later 7.3.x requires the corresponding full
source tree or an updated source package. Other series and older kernels are excluded.
Both packages built unprivileged against 7.3.7-2-cachyos and 7.3.8-arch1-1.
Installation, Secure Boot, reboot and radio operation need separate testing. The measurements in [driver notes](../driver/README.md)
are from temporary builds.

## MT7921 on Linux 7.3+

Since Linux 7.3-rc1 (commit `6f6c9800e54c`), MT792x drivers no longer advertise
active monitor mode. The helper falls back to `awdlmon`. **Shared mode is unsupported**:
auto mode no longer chooses it (it borrows even when Wi-Fi is already on channel 149), and
`--mode shared` is refused before anything changes. `airdrop-helper plan` shows why
(`active_monitor_why`, `auto`). Borrow relies on the hidden group owner acknowledging frames. This is unverified on
MT7921. The patch does not restore active monitor mode. The 30.6 MB/s send and
21 MB/s receive measurements were on **Linux 7.2.5** with a temporary build.
Throughput and transfer reliability on 7.3+ remain unmeasured.

### Hard limit on MediaTek ABI checks

Only `mt7921e` is rebuilt. It shares private data with the kernel's `mt76`,
`mt792x-lib` and `mt7921-common`. The build requires an unpatched rebuild to
match the in-tree module's nonempty `srcversion` and compares available mt76
headers in the target build and source directories. With `bpftool` (Arch package
`bpf`) and target BTF data, it also checks the sizes of shared device, PHY and
station structures at compile time. Mismatches stop the build. On a kernel with
module BTF (`CONFIG_DEBUG_INFO_BTF_MODULES=y`, the Arch and CachyOS default) this is the
only check on the shared `mt76.h`/`mt792x.h` headers, so `bpftool` is a hard dependency
and a missing tool or missing BTF data refuses the build. Only a kernel without module
BTF skips the size checks, with a warning in `make.log`.

**These checks cannot prove ABI compatibility.** The source hash omits parent
headers. Equal sizes can hide changed offsets or semantics, and kernel headers
often omit driver sources. A mismatch can silently corrupt memory, especially
without `CONFIG_MODVERSIONS`. Use stock drivers if the distribution changes
private mt76 interfaces or you cannot establish source compatibility. Never
bypass a failed check.

## Install on Arch or CachyOS

1. Stop AirDrop sessions. If you used a legacy loader's `install-boot`, run the matching
   `scripts/rtw89-load.sh uninstall-boot` or `scripts/mt7921-ratefix.sh uninstall-boot`
   from that checkout first. Remove any competing out-of-tree packages for the same modules.
   Check `dkms status` for third-party builds providing any of the same modules.
   Package names vary, so pacman cannot reliably detect these conflicts.
   Keep the distribution's kernel, modules and firmware installed.
2. Install DKMS 3.5.1 or newer and **matching headers for each kernel**. On stock Arch use
   `linux-headers`. On CachyOS use e.g. `linux-cachyos-headers` and the kernel's matching
   LLVM toolchain (`clang llvm lld`). For Secure Boot, follow the
   [key enrolment steps](#secure-boot) before switching.
3. From the project root build both source packages as your normal user. Install **one**
   of the two files. The application has its own separate `packaging/PKGBUILD`.

```sh
sudo pacman -S --needed base-devel dkms linux-headers   # substitute your headers and toolchain
cd packaging/dkms
makepkg
sudo pacman -U ./airdrop-rtw89-dkms-0.2.0-2-any.pkg.tar.zst
# MediaTek instead: sudo pacman -U ./airdrop-mt7921-dkms-0.2.0-2-any.pkg.tar.zst
cd ../..
```

4. Arch's DKMS hooks build for installed kernel/header pairs and refresh depmod.
   Check `dkms status` and read hook errors even if pacman succeeded. For the **target**
   release (the name under `/usr/lib/modules`, which may differ from `uname -r` after
   an upgrade), verify the paths before rebooting.

```sh
k=7.3.7-2-cachyos  # replace with the target release
for m in rtw89_core rtw89_pci rtw89_8852b_common rtw89_8852b rtw89_8852be; do
    modinfo -k "$k" -n "$m"
done
# MediaTek instead: modinfo -k "$k" -n mt7921e
```

   Expect every selected module under `updates/dkms/`. Arch's depmod search order gives
   `updates` priority over in-tree modules. No persistent blacklist, modprobe options or
   service is needed. If paths disagree, check for competing packages, rebuild the entire
   package and run `sudo depmod -a "$k"` before proceeding. **Never load a mixed Realtek
   stack.** The patch changes `struct rtw89_dev` and the kernel may accept incompatible
   modules even when the releases match.
5. If Wi-Fi modules are in the initramfs, regenerate the images after any change
   (`sudo mkinitcpio -P` on mkinitcpio systems, or use your distribution's image generator).
   Reboot. The running kernel retains its old modules until reboot or full reload.

```sh
scripts/airdrop-dkms.sh status
scripts/airdrop-dkms.sh check
airdrop doctor
```

The CLI package installs this script as `airdrop-dkms`. It is read-only and needs no root. It shows the standard DKMS build cache when
readable, the paths selected on disk and the loaded modules. `check` returns 1 if neither
supported device module is loaded or a loaded stack fails the checks. A cache entry alone
does not imply installation. Doctor reports the build selected for the interface on the
running kernel. For Realtek the DKMS row and script check only the five RTL8852BE
modules, even though the package overrides all configured rtw89 siblings.
Both compare the loaded and selected `<pkgver>-<pkgrel>-airdrop` module markers. An unmarked
manual build may also expose `awdl_ba`. Its normal idle value is `N`. The helper saves,
enables and restores this parameter per session. Leave it off at boot. The MediaTek
injected-rate fixes also work with aggregation off.

## Secure Boot

On systems using shim and a kernel that trusts Machine Owner Keys (MOK), install
`mokutil` and check `mokutil --sb-state`. Verify the DKMS signing certificate path
in `/etc/dkms/framework.conf`. For the [default DKMS setup](https://github.com/dkms-project/dkms#secure-boot),
run `sudo dkms generate_mok` if the signing key pair is absent. Confirm the
certificate belongs to your machine, then run `sudo mokutil --import /var/lib/dkms/mok.pub`.
Set a one-time password, reboot, choose **Enroll MOK** in MokManager, check the
certificate and confirm with that password. After reboot verify with
`mokutil --test-key /var/lib/dkms/mok.pub`. Keep the private key protected.
For boot chains without MOK support, use the distribution's kernel signing procedure.
Check build logs for signing failures. If the kernel rejects the driver, use
[TTY recovery](#remove-reload-or-recover-from-a-tty).

## Kernel upgrades and build failures

Each package includes a non-blocking pacman hook. Before a kernel install or
upgrade it checks incoming `usr/lib/modules/*/vmlinuz` paths against the snapshots
currently installed. A simultaneous package update may change that list. To
disable the warning, mask the corresponding `airdrop-rtw89-kernel.hook` or
`airdrop-mt7921-kernel.hook` with a symlink to `/dev/null` in `/etc/pacman.d/hooks/`.
The build checks always apply.

Keep the headers and kernel in sync. DKMS rebuilds on package and kernel changes, including
distro release bumps. Check the new release as above before booting it. Installing an updated
driver package reruns the hooks. A manual retry after fixing prerequisites is
`sudo dkms install airdrop-rtw89/0.2.0 -k "$k"` (substitute the family/version shown by
`dkms status`). See `/var/lib/dkms/airdrop-rtw89/0.2.0/build/make.log` on failure.

The split PKGBUILD downloads two SHA-256-pinned kernel.org archives as the build user.
It packages only the relevant trees. For a clean chroot or standalone packaging
checkout, use the contents of `makepkg --source` from `packaging/dkms`. The source
archive includes regular copies of all local files, including the linked patches
and guide. The driver directories in 7.3.8 and 7.3.9 compare
byte-for-byte equal, so they share a snapshot. Arch headers supply Kbuild and exported
symbols but normally omit driver C files. DKMS uses the **target** build tree or
`/lib/modules/<release>/source` first if it contains the driver, otherwise the snapshot
for the exact upstream patch release. For kernels with downstream driver changes, provide
that distribution's matching source via its kernel source package. The release string
cannot identify private driver changes. Never point the link at an unrelated or user-writable
tree. DKMS runs as root and does no network fetching.

A different series is skipped by `BUILD_EXCLUSIVE_KERNEL` and may have no build log.
A later 7.3 release without matching sources fails instead of falling back to an older
snapshot. Missing sources, mismatched
headers, a patch conflict (zero fuzz), missing modules, incorrect vermagic or a missing
`awdl_ba` cause a failed build before DKMS can install anything. A newly installed kernel
then uses stock modules. An already installed older override may remain on an existing
kernel. Inspect `dkms status` and `modinfo` first. Avoid forcing installation. Update
the package with matching sources and a reviewed patch, or stay on stock.

### Test a package without installing

From `packaging/dkms` after `makepkg`, unpack a trusted local package into a fresh
directory and invoke its build command as a normal user. Adjust the family and target
kernel as needed. The wrapper checks the module set, versions and parameter metadata.

```sh
k=$(uname -r)
scratch=$(mktemp -d)
bsdtar -xf ./airdrop-rtw89-dkms-0.2.0-2-any.pkg.tar.zst -C "$scratch" usr/src
bash "$scratch/usr/src/airdrop-rtw89-0.2.0/build.sh" "$k" "/usr/lib/modules/$k/build" 4
```

## Remove, reload or recover from a TTY

If Wi-Fi breaks after an upgrade, boot the known-good kernel or use a local TTY
(Ctrl+Alt+F3). If the driver prevents boot, edit the boot entry once and append
`module_blacklist=rtw89_core,rtw89_pci,rtw89_8852be` or `module_blacklist=mt7921e`.
This also blocks the stock driver for that boot. Remove the override offline and reboot
without that argument.

For a pacman installation, remove the relevant package. Its hook runs DKMS removal
and restores any modules DKMS archived. For a manual registration or stale entry use
the matching `dkms remove` line with the version from `dkms status`. Leaving the package
installed allows future hooks to register it again.

```sh
dkms status
sudo pacman -R airdrop-rtw89-dkms     # or airdrop-mt7921-dkms
# Manual/stale registration only:
# sudo dkms remove airdrop-rtw89/0.2.0 --all
# sudo dkms remove airdrop-mt7921/0.2.0 --all
k=7.3.7-2-cachyos                    # affected release, repeat for each
sudo depmod -a "$k"
modinfo -k "$k" -n rtw89_core         # or mt7921e
```

Recheck the full stack as above. Paths should now lead to the distribution's
`kernel/drivers/` tree. If originals are missing, reinstall the matching kernel package
from the local pacman cache with `sudo pacman -U /path/to/kernel-package.pkg.tar.zst`.
Regenerate affected initramfs images and reboot. Keep the rollback kernel until Wi-Fi works.

For a live reload **only** from a local console with no AirDrop sessions, a matching
running kernel, no boot blacklist and no other rtw89 users, disconnect Wi-Fi first.
This interrupts networking. Stop on any failure and reboot. Do not force removal.

```sh
# Realtek: remove the dependent first. modprobe -r also removes unused dependencies.
sudo modprobe -r rtw89_8852be
# Confirm no rtw89 modules remain before loading the stock stack.
lsmod | grep '^rtw89'
# Only if the previous command printed nothing:
sudo modprobe rtw89_8852be

# MediaTek alternative:
# sudo modprobe -r mt7921e && sudo modprobe mt7921e
```
