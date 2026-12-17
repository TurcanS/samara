//! What each Wi-Fi driver needs for AirDrop. Everything that depends on which driver drives
//! the card is decided here, from facts read once (`Profile::read`): the helper asks it how to
//! run a session, `recover` which driver knobs to reset, and `airdrop doctor` what to tell the
//! user. Every fact comes from world-readable files under a root directory, `/` on a real
//! system and a fixture tree in the tests (`airdrop-helper plan --root DIR`).

use crate::msg::Mode;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// srcversion of our HT-capable mt7921e builds known by name (see driver/README.md). Add the
/// value after rebuilding the module for another kernel.
pub const MT7921_HT_SRCVERSIONS: [&str; 1] = ["199C7E82F589E3F103CBEC5"];
/// A note `scripts/mt7921-ratefix.sh load` leaves: the srcversion of the HT build it loaded.
/// Trusted only when root-owned and not group/world-writable (the helper runs as root).
const MT7921_HT_MARK: &str = "run/airdrop-mt7921-ht";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// MediaTek MT7921/MT7922 (`mt7921e`): our patched build adds HT injection and `awdl_ba`.
    Mt7921,
    /// Realtek rtw89 (`rtw89_8852be`, ...): the stock driver honours injected HT/VHT rates;
    /// our build adds `awdl_ba`.
    Rtw89,
    /// Anything else: stock behaviour.
    Other,
}

/// How a session registers the peers it talks to on the hidden access point (OWL `-g`/`-G`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stations {
    /// No station entries: OWL injects plain frames at its own rate.
    None,
    /// Station entries without Block Ack (`-g`): the chip has an address entry for the peer,
    /// frames keep OWL's radiotap rate.
    Plain,
    /// Station entries, Block Ack asked by OWL in AWDL's format (`-G`) and the driver's
    /// `awdl_ba` switched on: the firmware picks the rate and aggregates.
    BlockAck,
}

/// The Linux release from which MT792x drivers (mt7921e/u/s, mt7925e/u: MT7921, MT7922, MT7925) no
/// longer offer active monitor: upstream commit 6f6c9800e54c, in v7.3-rc1 (docs/HARDWARE.md).
pub const MT792X_NO_ACTIVE_MONITOR: (u32, u32) = (7, 3);

/// Whether the card can run an active monitor interface: one that acknowledges unicast to its
/// address. Shared mode needs it, or the iPhone retries every frame (docs/HARDWARE.md C5); borrow
/// mode lets the hidden access point acknowledge instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveMonitor {
    /// None: not known (no answer from the kernel, and no rule for this driver).
    pub available: Option<bool>,
    /// Where the answer comes from, in words for the user.
    pub why: String,
}

/// What the user asked for (`--mode`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    /// Borrow, or shared when the station already sits on the wanted channel and the card can.
    Auto,
    Shared,
    Borrow,
}

/// The mode a session runs in, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub mode: Mode,
    pub why: String,
}

/// Pick the session's mode. `station`: the channel Wi-Fi is connected on, if any; `want`: the
/// channel AirDrop would run on; `monitor`: asked only when the answer depends on it.
///
/// Auto chooses shared only when the card is known to have an active monitor: without one the
/// iPhone's frames go unacknowledged, while borrow works on every driver (the hidden access
/// point acknowledges). An explicit shared on a card known to lack it is refused before
/// anything changes; an unknown card is tried as before (the session warns if it fails).
pub fn decide(ask: Ask, station: Option<u32>, want: u32, monitor: impl FnOnce() -> ActiveMonitor) -> Result<Decision, String> {
    let borrow = |why: String| Ok(Decision { mode: Mode::Borrow, why });
    match ask {
        Ask::Borrow => borrow("borrow mode asked for".into()),
        Ask::Shared => {
            let m = monitor();
            match m.available {
                Some(false) => Err(format!(
                    "shared mode needs an active monitor interface to acknowledge the iPhone's frames, and {}. Use --mode \
                     borrow (Wi-Fi pauses for the session and reconnects afterwards)",
                    m.why
                )),
                Some(true) => Ok(Decision { mode: Mode::Shared, why: format!("shared mode asked for; {}", m.why) }),
                None => Ok(Decision { mode: Mode::Shared, why: format!("shared mode asked for; active monitor unknown: {}", m.why) }),
            }
        }
        Ask::Auto if station != Some(want) => borrow(match station {
            Some(c) => format!("auto: Wi-Fi is on channel {c}, AirDrop runs on {want}"),
            None => format!("auto: Wi-Fi is not connected, AirDrop runs on {want}"),
        }),
        Ask::Auto => {
            let m = monitor();
            if m.available == Some(true) {
                Ok(Decision { mode: Mode::Shared, why: format!("auto: Wi-Fi is already on channel {want} and {}", m.why) })
            } else {
                borrow(format!("auto: Wi-Fi is on channel {want}, but shared mode needs an active monitor and {}", m.why))
            }
        }
    }
}

/// `7.3` from `7.3.7-2-cachyos`, `7.3.0-rc1`, `7.10`.
fn release_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(['.', '-', '+']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// A driver of the MT792x family (mt7921e, mt7921u, mt7921s, mt7925e, mt7925u).
fn mt792x(driver: &str) -> bool {
    driver.starts_with("mt7921") || driver.starts_with("mt7925")
}

/// One driver, as found.
#[derive(Clone, Debug, Serialize)]
pub struct Profile {
    /// Root for kernel and DKMS diagnostics, including fixture-based session plans.
    #[serde(skip)]
    root: PathBuf,
    /// The kernel driver bound to the Wi-Fi interface (`mt7921e`, `rtw89_8852be`; empty if none).
    pub driver: String,
    pub family: Family,
    /// mt7921e only: the loaded module's srcversion, and the one `modinfo` finds on disk.
    srcversion: Option<String>,
    disk_srcversion: Option<String>,
    /// mt7921e only: the loaded build sends injected frames at HT rates.
    ht_build: bool,
    /// The `awdl_ba` parameter of the loaded driver build (our builds only), as a path on the
    /// real system.
    pub agg_param: Option<String>,
    /// mt7921e only: `awdl_bw` (a refuted experiment, kept until the next rebuild).
    pub bw_param: Option<String>,
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl Profile {
    /// Read the facts for `iface` under `root` (`/` normally). Never fails: what cannot be read
    /// counts as absent.
    pub fn read(root: &Path, iface: &str) -> Self {
        let at = |p: &str| root.join(p);
        let real = |p: &str| -> String { Path::new("/").join(p).display().to_string() };
        let driver = std::fs::read_link(at(&format!("sys/class/net/{iface}/device/driver")))
            .ok()
            .and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let family = if driver == "mt7921e" {
            Family::Mt7921
        } else if driver.starts_with("rtw89_") {
            Family::Rtw89
        } else {
            Family::Other
        };
        let param = |module: &str, name: &str| {
            let rel = format!("sys/module/{module}/parameters/{name}");
            at(&rel).exists().then(|| real(&rel))
        };
        let (agg_param, bw_param) = match family {
            Family::Mt7921 => (param("mt7921e", "awdl_ba"), param("mt7921e", "awdl_bw")),
            Family::Rtw89 => (param("rtw89_core", "awdl_ba"), None),
            Family::Other => (None, None),
        };
        let (mut srcversion, mut disk_srcversion, mut ht_build) = (None, None, false);
        if family == Family::Mt7921 {
            srcversion = read_trim(&at("sys/module/mt7921e/srcversion"));
            disk_srcversion = modinfo_field(root, "mt7921e", "srcversion");
            ht_build = agg_param.is_some();
            if let Some(loaded) = &srcversion {
                let mark = at(MT7921_HT_MARK);
                let trusted = std::fs::metadata(&mark).is_ok_and(|m| m.mode() & 0o022 == 0 && (m.uid() == 0 || root != Path::new("/")));
                ht_build |= MT7921_HT_SRCVERSIONS.contains(&loaded.as_str()) || (trusted && read_trim(&mark).as_deref() == Some(loaded.as_str()));
            }
        }
        Self { root: root.to_owned(), driver, family, srcversion, disk_srcversion, ht_build, agg_param, bw_param }
    }

    /// The chip holds injected frames to a peer it has no station entry for: rtw89 sends them
    /// under the access point's own mac_id, 17 at a time every ~140 ms (0.2 MB/s). With the
    /// iPhone registered as a station of our GO (OWL `-g`) the same frames go out at 5.6 MB/s
    /// (2026-11-22, `probe/sessions/*-p0-A` vs `*-p0-B`).
    pub fn needs_station(&self) -> bool {
        self.family == Family::Rtw89
    }

    /// The loaded build has `awdl_ba`: aggregated sending is possible (E-TXAGG, E-RTW89 F1).
    pub fn can_aggregate(&self) -> bool {
        self.agg_param.is_some()
    }

    /// OWL's automatic rate ladder may start at HT rates (`auto-ht`), else the legacy one
    /// (`auto`, at most 54 Mbit/s). Only mt7921e needs our build to keep an injected HT rate
    /// (stock: 1 Mbit/s CCK, the rate-fixed build: legacy only). Every other driver gets the HT
    /// ladder: drivers that honour radiotap rates (rtw89, ath9k, rt2800, iwlwifi for injected
    /// frames, mt76x2) then send at MCS 15 / 40 MHz instead of 54 Mbit/s, about five times
    /// faster; one that ignores the rate sends at its own rate either way, and one that
    /// mishandles HT loses frames and the ladder steps down to 24/12 Mbit/s.
    pub fn ht_rates(&self) -> bool {
        self.family != Family::Mt7921 || self.ht_build
    }

    /// Before the first reboot, modinfo can already select DKMS while stock is still loaded.
    pub fn stock_mt7921(&self) -> bool {
        self.family == Family::Mt7921
            && !self.ht_build
            && ((self.srcversion.is_some() && self.srcversion == self.disk_srcversion) || dkms_version(&self.root, "mt7921e").is_some())
    }

    /// What a borrow session tells the user about its driver before it starts, if anything.
    pub fn borrow_notice(&self) -> Option<&'static str> {
        self.stock_mt7921().then_some("the stock Wi-Fi driver is loaded: sending to an iPhone may be slow (see `airdrop doctor`)")
    }

    /// Borrow mode: how peers become stations of the hidden access point. `tx_agg`: the client
    /// asks for aggregated sending (`send`, API 11); `tx_sta`: forced station entries without
    /// Block Ack (an experiment flag). Returns the choice and, when it is not the obvious one,
    /// why (for the helper's log).
    pub fn stations(&self, tx_agg: bool, tx_sta: bool) -> (Stations, Option<String>) {
        if tx_sta || (self.needs_station() && !self.can_aggregate()) {
            return (Stations::Plain, Some("stations: peers become stations of the access point, without Block Ack (OWL -g)".into()));
        }
        // rtw89 with our build: every session aggregates (the parameter also stops mac80211's
        // own Block Ack attempts, send and receive alike).
        if !tx_agg && !self.needs_station() {
            return (Stations::None, None);
        }
        if self.can_aggregate() {
            return (Stations::BlockAck, None);
        }
        // The client asks for it on every send: not having the build is normal.
        let why = if self.family == Family::Mt7921 {
            format!("tx-agg: the loaded mt7921e has no awdl_ba parameter, sending single frames. {}", self.driver_hint("mt7921"))
        } else {
            format!(
                "tx-agg: aggregated sending needs the patched mt7921e; driver {} sends single frames",
                if self.driver.is_empty() { "?" } else { &self.driver }
            )
        };
        (Stations::None, Some(why))
    }

    /// The GO's beacon carries HT/VHT Capabilities and Operation: the MT7921 firmware sends to a
    /// station of an access point without them at 20 MHz (E-TXAGG, 2026-11-16).
    pub fn full_beacon(&self, tx_agg: bool) -> bool {
        self.can_aggregate() && (tx_agg || self.needs_station())
    }

    /// The driver parameters a session may change, with the value they go back to.
    pub fn session_params(&self) -> Vec<(String, i64)> {
        self.agg_param.iter().chain(self.bw_param.iter()).map(|p| (p.clone(), 0)).collect()
    }

    fn release(&self) -> Option<String> {
        read_trim(&self.root.join("proc/sys/kernel/osrelease"))
    }

    fn kernel(&self) -> String {
        self.release().unwrap_or_else(|| "running kernel".into())
    }

    /// Can the card run an active monitor? `advertised`: the kernel's answer
    /// (`NL80211_FEATURE_ACTIVE_MONITOR`), None when it could not be asked (a fixture root, no
    /// nl80211). That answer wins; without it the driver family and kernel decide: MT792x has it
    /// before Linux 7.3 and not from 7.3 on, stock rtw89 has none, anything else is unknown.
    pub fn active_monitor(&self, advertised: Option<bool>) -> ActiveMonitor {
        let driver = if self.driver.is_empty() { "the Wi-Fi driver" } else { &self.driver };
        let release = self.release();
        let version = release.as_deref().and_then(release_version);
        let kernel = release.as_deref().unwrap_or("this kernel");
        let (maj, min) = MT792X_NO_ACTIVE_MONITOR;
        let mt792x_gone = mt792x(&self.driver) && version.is_some_and(|v| v >= MT792X_NO_ACTIVE_MONITOR);
        let gone = || format!("{driver} on Linux {kernel} has none (MT792x lost it in Linux {maj}.{min}, commit 6f6c9800e54c)");
        let (available, why) = match advertised {
            Some(true) => (Some(true), format!("{driver} advertises active monitor")),
            Some(false) if mt792x_gone => (Some(false), gone()),
            Some(false) => (Some(false), format!("{driver} does not advertise active monitor")),
            None if mt792x(&self.driver) => match version {
                Some(_) if mt792x_gone => (Some(false), gone()),
                Some(_) => (Some(true), format!("{driver} offers active monitor before Linux {maj}.{min}")),
                None => (None, format!("{driver} offers active monitor only before Linux {maj}.{min}; kernel version unknown")),
            },
            None if self.family == Family::Rtw89 => (Some(false), format!("{driver} has no active monitor")),
            None => (None, format!("not known for {driver}")),
        };
        ActiveMonitor { available, why }
    }

    fn driver_hint(&self, family: &str) -> String {
        if packaged_kernel(&self.kernel()) {
            format!("Check airdrop-{family}-dkms and matching kernel headers")
        } else if family == "mt7921" {
            "For a matching temporary build, run `scripts/mt7921-ratefix.sh load` from the source folder".into()
        } else {
            "From the source folder run `scripts/rtw89-build.sh`, then `scripts/rtw89-load.sh load`".into()
        }
    }

    /// `airdrop doctor`'s rows about the driver: (ok / problem / information, label, detail).
    pub fn doctor_rows(&self) -> Vec<(Option<bool>, String, String)> {
        let mut rows = vec![];
        let driver = &self.driver;
        if driver.starts_with("mt7") {
            rows.push((
                None,
                "MediaTek tuning".into(),
                "power saving is switched off while AirDrop runs (it silently stops monitor reception on mt76 cards)".into(),
            ));
        }
        match self.family {
            Family::Rtw89 if self.can_aggregate() => rows.push((
                Some(true),
                format!("{driver} driver"),
                "AirDrop build loaded (awdl_ba): the iPhone is a client of the hidden access point, Block Ack in AWDL's format, \
                 firmware aggregation when sending (measured 40 MB/s to an iPhone 17)"
                    .into(),
            )),
            Family::Rtw89 if driver != "rtw89_8852be" => {
                rows.push((None, format!("{driver} driver"), "stock driver, single frames. The AirDrop aggregation build was tested on RTL8852BE".into()))
            }
            Family::Rtw89 => rows.push((
                None,
                format!("{driver} driver"),
                format!(
                    "stock driver: each session registers the iPhone as a client of the hidden access point (measured with an \
                         iPhone 17: send 5.5 MB/s, single frames at HT rates, receive 20.5 MB/s). For aggregation: {}",
                    self.driver_hint("rtw89")
                ),
            )),
            Family::Other if !driver.is_empty() => rows.push((
                None,
                format!("{driver} driver"),
                "sending uses HT rates (MCS 15, 40 MHz) and steps down by itself when the iPhone stops acknowledging; single \
                 frames, no aggregation. If transfers are slow, docs/wiki/Faster-on-your-card.md shows how to find out why"
                    .into(),
            )),
            Family::Other => {}
            Family::Mt7921 => {
                let (ok, detail) = if self.can_aggregate() {
                    (Some(true), "aggregation build loaded (measured 30 MB/s to an iPhone 17 at 80 MHz on Linux 7.2.5)".into())
                } else {
                    let build = if self.ht_build {
                        "HT build loaded without aggregation"
                    } else if self.srcversion.is_some() && self.disk_srcversion.is_some() && !self.stock_mt7921() {
                        "rate-fixed build loaded without HT rates"
                    } else {
                        "stock module loaded, injected frames may be slow"
                    };
                    (None, format!("{build}. {}", self.driver_hint("mt7921")))
                };
                rows.push((ok, "mt7921e driver".into(), format!("{detail}. On Linux 7.3+ there is no active monitor. Borrow only, speed unverified")));
            }
        }
        if let Some(detail) = self.dkms_status() {
            rows.push((None, "AirDrop DKMS".into(), detail));
        }
        rows
    }

    /// The package marks every module. awdl_ba alone also matches a temporary insmod build.
    fn dkms_status(&self) -> Option<String> {
        let (family, modules): (_, &[&str]) = match self.driver.as_str() {
            "mt7921e" => ("mt7921", &["mt7921e"]),
            "rtw89_8852be" => ("rtw89", &["rtw89_core", "rtw89_pci", "rtw89_8852b_common", "rtw89_8852b", "rtw89_8852be"]),
            _ => return None,
        };
        let kernel = self.kernel();
        let package = format!("airdrop-{family}-dkms");
        let disk: Vec<_> = modules.iter().map(|m| dkms_version(&self.root, m)).collect();
        let loaded: Vec<_> =
            modules.iter().map(|m| read_trim(&self.root.join(format!("sys/module/{m}/version"))).filter(|v| v.ends_with("-airdrop"))).collect();
        let detail = if disk.iter().all(Option::is_none) {
            let now = if loaded.iter().any(Option::is_some) {
                "DKMS still loaded"
            } else if self.can_aggregate() {
                "temporary AirDrop build loaded"
            } else {
                "no DKMS modules loaded"
            };
            let base = format!("airdrop-{family}");
            let cache = self.root.join(format!("var/lib/dkms/{base}"));
            let mut built = false;
            let mut installed = false;
            if let Ok(versions) = std::fs::read_dir(cache) {
                for version in versions.flatten() {
                    installed |= version.path().join("source").is_dir();
                    let dir = version.path().join(&kernel).join(std::env::consts::ARCH).join("module");
                    built |= has_entry(&dir, &format!("{}.ko", modules[0]), Path::is_file);
                }
            }
            installed |= has_entry(&self.root.join("usr/src"), &format!("{base}-"), Path::is_dir);
            if built {
                format!("{now}, {package} built but not selected. Check dkms status and depmod priority")
            } else if installed {
                let reason = if packaged_kernel(&kernel) { "check matching headers and build errors" } else { "outside the packaged 7.3.7–7.3.9 sources" };
                format!("{now}, {package} installed, not built for {kernel} ({reason}). See /var/lib/dkms/{base}/*/build/make.log if present")
            } else if packaged_kernel(&kernel) {
                format!("{now}. For persistence install {package} and matching headers")
            } else {
                format!("{now}. No packaged snapshot for this kernel (7.3.7–7.3.9 only)")
            }
        } else if disk[0].is_none() || !disk.iter().all(|v| v == &disk[0]) {
            format!("incomplete or mixed {package} on disk. Rebuild or remove the whole package before reboot")
        } else if loaded == disk && self.can_aggregate() {
            format!("{package} installed and loaded (awdl_ba)")
        } else {
            format!("{package} installed, matching build not loaded. Check initramfs and reboot")
        };
        Some(format!("{kernel}: {detail}. See /usr/share/doc/samara/DKMS.md or docs/DKMS.md in the source folder"))
    }
}

fn has_entry(dir: &Path, prefix: &str, matches: fn(&Path) -> bool) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| entries.flatten().any(|entry| entry.file_name().to_string_lossy().starts_with(prefix) && matches(&entry.path())))
}

fn packaged_kernel(kernel: &str) -> bool {
    matches!(kernel.split(['-', '+']).next(), Some("7.3.7" | "7.3.8" | "7.3.9"))
}

fn dkms_version(root: &Path, module: &str) -> Option<String> {
    modinfo_field(root, module, "version").filter(|v| v.ends_with("-airdrop"))
}

/// What modprobe would select for the running kernel. Fixtures supply `modinfo/<module>.<field>`.
fn modinfo_field(root: &Path, module: &str, field: &str) -> Option<String> {
    if root != Path::new("/") {
        return read_trim(&root.join(format!("modinfo/{module}.{field}")));
    }
    let tool = ["/usr/bin/modinfo", "/usr/sbin/modinfo", "/bin/modinfo", "/sbin/modinfo"].into_iter().map(PathBuf::from).find(|p| p.is_file())?;
    let out =
        std::process::Command::new(tool).args(["-F", field, module]).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, write};
    use std::os::unix::fs::symlink;

    #[test]
    fn doctor_distinguishes_a_temporary_build_from_a_complete_dkms_stack() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let put = |path: &str, value: &str| {
            let file = root.join(path);
            create_dir_all(file.parent().unwrap()).unwrap();
            write(file, value).unwrap();
        };
        let laptop = |iface: &str, driver: &str| {
            let device = root.join(format!("sys/class/net/{iface}/device"));
            create_dir_all(&device).unwrap();
            symlink(driver, device.join("driver")).unwrap();
        };
        laptop("wifi0", "rtw89_8852be");
        put("proc/sys/kernel/osrelease", "7.3.7-test");
        put("sys/module/rtw89_core/parameters/awdl_ba", "N");
        let status = || Profile::read(root, "wifi0").dkms_status().unwrap();
        assert!(status().contains("temporary"));
        put(&format!("var/lib/dkms/airdrop-rtw89/0.2.0/7.3.7-test/{}/module/rtw89_core.ko.zst", std::env::consts::ARCH), "");
        assert!(status().contains("built but not selected"));
        let modules = ["rtw89_core", "rtw89_pci", "rtw89_8852b_common", "rtw89_8852b", "rtw89_8852be"];
        for m in modules {
            put(&format!("modinfo/{m}.version"), "0.2.0-airdrop");
        }
        assert!(status().contains("not loaded"));
        for m in modules {
            put(&format!("sys/module/{m}/version"), "0.2.0-airdrop");
        }
        assert!(status().contains("installed and loaded"));
        put("modinfo/rtw89_pci.version", "0.1.0-airdrop");
        assert!(status().contains("mixed"));

        laptop("wifi1", "mt7921e");
        put("modinfo/mt7921e.srcversion", "ABCD");
        put("sys/module/mt7921e/srcversion", "STOCK");
        put("modinfo/mt7921e.version", "0.2.0-2-airdrop");
        let pending = Profile::read(root, "wifi1");
        assert!(pending.borrow_notice().is_some());
        assert!(pending.dkms_status().unwrap().contains("reboot"));
        assert!(pending.stations(true, false).1.unwrap().contains("airdrop-mt7921-dkms"));
        put("sys/module/mt7921e/parameters/awdl_ba", "N");
        put("sys/module/mt7921e/srcversion", "ABCD");
        put("sys/module/mt7921e/version", "0.2.0-1-airdrop");
        assert!(Profile::read(root, "wifi1").dkms_status().unwrap().contains("not loaded"));
        put("sys/module/mt7921e/version", "0.2.0-2-airdrop");
        let profile = Profile::read(root, "wifi1");
        assert!(profile.ht_rates());
        assert!(profile.borrow_notice().is_none());
        assert!(profile.doctor_rows().iter().any(|(_, _, detail)| detail.contains("7.2.5") && detail.contains("unverified")));
        assert!(profile.doctor_rows().iter().any(|(_, _, detail)| detail.contains("airdrop-mt7921-dkms installed and loaded")));
    }

    #[test]
    fn hints_follow_the_kernel_and_distinguish_an_unbuilt_package() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        let device = root.join("sys/class/net/wifi0/device");
        create_dir_all(&device).unwrap();
        symlink("mt7921e", device.join("driver")).unwrap();
        for dir in ["sys/module/mt7921e", "modinfo", "proc/sys/kernel"] {
            create_dir_all(root.join(dir)).unwrap();
        }
        write(root.join("sys/module/mt7921e/srcversion"), "RATE").unwrap();
        write(root.join("modinfo/mt7921e.srcversion"), "STOCK").unwrap();
        let p = Profile::read(root, "wifi0");
        let release = root.join("proc/sys/kernel/osrelease");
        write(&release, "7.2.5-test").unwrap();
        assert!(p.doctor_rows().iter().any(|(_, _, d)| d.contains("rate-fixed") && d.contains("mt7921-ratefix.sh load")));
        assert!(p.stations(true, false).1.unwrap().contains("mt7921-ratefix.sh load"));
        assert!(p.driver_hint("rtw89").contains("rtw89-build.sh"));
        write(&release, "7.3.9+test").unwrap();
        assert!(p.dkms_status().unwrap().contains("install airdrop-mt7921-dkms"));
        let src = root.join("usr/src/airdrop-mt7921-0.2.0");
        create_dir_all(&src).unwrap();
        assert!(p.dkms_status().unwrap().contains("check matching headers"));
        write(&release, "7.3.10-test").unwrap();
        let detail = p.dkms_status().unwrap();
        assert!(detail.contains("installed, not built for 7.3.10-test") && detail.contains("make.log"));
        assert!(!detail.contains("install airdrop-"));
        std::fs::remove_dir(src).unwrap();
        create_dir_all(root.join("var/lib/dkms/airdrop-mt7921/0.2.0/source")).unwrap();
        write(&release, "7.4.0-test").unwrap();
        assert!(p.dkms_status().unwrap().contains("outside the packaged"));
    }

    /// A /sys with wifi0 bound to `driver`, on Linux `release` (None: unreadable).
    fn machine(driver: &str, release: Option<&str>) -> (tempfile::TempDir, Profile) {
        let fixture = tempfile::tempdir().unwrap();
        let device = fixture.path().join("sys/class/net/wifi0/device");
        create_dir_all(&device).unwrap();
        symlink(driver, device.join("driver")).unwrap();
        if let Some(r) = release {
            create_dir_all(fixture.path().join("proc/sys/kernel")).unwrap();
            write(fixture.path().join("proc/sys/kernel/osrelease"), format!("{r}\n")).unwrap();
        }
        let profile = Profile::read(fixture.path(), "wifi0");
        (fixture, profile)
    }

    #[test]
    fn active_monitor_follows_the_kernel_then_the_driver_rule() {
        let (_f, mt72) = machine("mt7921e", Some("7.2.5-1-tuf"));
        let (_g, mt73) = machine("mt7921e", Some("7.3.7-2-cachyos"));
        let (_h, mt7925) = machine("mt7925e", Some("7.3.0-rc1"));
        let (_i, mt_unknown) = machine("mt7921e", None);
        let (_j, rtw) = machine("rtw89_8852be", Some("7.3.7"));
        let (_k, iwl) = machine("iwlwifi", Some("7.3.7"));
        // without the kernel's answer: the rule
        assert_eq!(mt72.active_monitor(None).available, Some(true));
        let gone = mt73.active_monitor(None);
        assert_eq!(gone.available, Some(false));
        assert!(gone.why.contains("6f6c9800e54c") && gone.why.contains("7.3.7-2-cachyos"), "{}", gone.why);
        assert_eq!(mt7925.active_monitor(None).available, Some(false));
        assert_eq!(mt_unknown.active_monitor(None).available, None);
        assert_eq!(rtw.active_monitor(None).available, Some(false));
        assert_eq!(iwl.active_monitor(None).available, None);
        // the kernel's answer wins over the rule
        assert_eq!(iwl.active_monitor(Some(true)).available, Some(true));
        assert_eq!(mt72.active_monitor(Some(false)).available, Some(false));
        assert!(mt73.active_monitor(Some(false)).why.contains("6f6c9800e54c"));
        assert!(!rtw.active_monitor(Some(false)).why.contains("6f6c9800e54c"));
        assert_eq!(release_version("7.10.1"), Some((7, 10)));
        assert_eq!(release_version("garbage"), None);
    }

    #[test]
    fn auto_shares_only_with_an_active_monitor_and_the_station_on_the_channel() {
        let (_f, mt72) = machine("mt7921e", Some("7.2.5"));
        let (_g, mt73) = machine("mt7921e", Some("7.3.7"));
        let (_h, rtw) = machine("rtw89_8852be", Some("7.2.5"));
        let (_i, other) = machine("iwlwifi", Some("7.3.7"));
        let auto = |p: &Profile, station: Option<u32>| decide(Ask::Auto, station, 149, || p.active_monitor(None)).unwrap();
        // station on 149
        assert_eq!(auto(&mt72, Some(149)).mode, Mode::Shared);
        let d = auto(&mt73, Some(149));
        assert_eq!(d.mode, Mode::Borrow);
        assert!(d.why.contains("active monitor") && d.why.contains("6f6c9800e54c"), "{}", d.why);
        assert_eq!(auto(&rtw, Some(149)).mode, Mode::Borrow);
        assert_eq!(auto(&other, Some(149)).mode, Mode::Borrow, "unknown: borrow works everywhere");
        assert_eq!(decide(Ask::Auto, Some(149), 149, || other.active_monitor(Some(true))).unwrap().mode, Mode::Shared);
        // station elsewhere or not connected: borrow, and the card is not even asked
        for station in [Some(36), Some(6), None] {
            let d = decide(Ask::Auto, station, 149, || panic!("not needed")).unwrap();
            assert_eq!(d.mode, Mode::Borrow);
            assert!(d.why.contains("149"));
        }
    }

    #[test]
    fn explicit_shared_is_refused_only_where_active_monitor_is_known_missing() {
        let (_f, mt72) = machine("mt7921e", Some("7.2.5"));
        let (_g, mt73) = machine("mt7921e", Some("7.3.7"));
        let (_h, rtw) = machine("rtw89_8852be", Some("7.3.7"));
        let (_i, other) = machine("iwlwifi", None);
        let shared = |p: &Profile| decide(Ask::Shared, Some(36), 149, || p.active_monitor(None));
        assert_eq!(shared(&mt72).unwrap().mode, Mode::Shared);
        let refused = shared(&mt73).unwrap_err();
        assert!(refused.contains("--mode borrow") && refused.contains("6f6c9800e54c"), "{refused}");
        assert!(shared(&rtw).unwrap_err().contains("rtw89_8852be has no active monitor"));
        let unknown = shared(&other).unwrap();
        assert!(unknown.mode == Mode::Shared && unknown.why.contains("unknown"));
        assert_eq!(decide(Ask::Borrow, Some(149), 149, || panic!("not needed")).unwrap().mode, Mode::Borrow);
    }
}
