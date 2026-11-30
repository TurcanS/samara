//! What each Wi-Fi driver needs for AirDrop. Everything that depends on which driver drives
//! the card is decided here, from facts read once (`Profile::read`): the helper asks it how to
//! run a session, `recover` which driver knobs to reset, and `airdrop doctor` what to tell the
//! user. Every fact comes from world-readable files under a root directory, `/` on a real
//! system and a fixture tree in the tests (`airdrop-helper plan --root DIR`).

use serde::Serialize;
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

/// One driver, as found.
#[derive(Clone, Debug, Serialize)]
pub struct Profile {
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
        let driver = std::fs::read_link(at(&format!("sys/class/net/{iface}/device/driver"))).ok()
            .and_then(|l| l.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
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
            disk_srcversion = modinfo_srcversion(root, "mt7921e");
            if let Some(loaded) = &srcversion {
                let mark = at(MT7921_HT_MARK);
                let trusted = std::fs::metadata(&mark).is_ok_and(|m| m.mode() & 0o022 == 0 && (m.uid() == 0 || root != Path::new("/")));
                ht_build = MT7921_HT_SRCVERSIONS.contains(&loaded.as_str()) || agg_param.is_some()
                    || (trusted && read_trim(&mark).as_deref() == Some(loaded.as_str()));
            }
        }
        Self { driver, family, srcversion, disk_srcversion, ht_build, agg_param, bw_param }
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

    /// The distribution's own mt7921e is loaded (the same srcversion modprobe would load).
    pub fn stock_mt7921(&self) -> bool {
        self.family == Family::Mt7921 && self.srcversion.is_some() && self.srcversion == self.disk_srcversion
    }

    /// What a borrow session tells the user about its driver before it starts, if anything.
    pub fn borrow_notice(&self) -> Option<&'static str> {
        self.stock_mt7921().then_some("the stock Wi-Fi driver is loaded: sending to an iPhone will be several times slower (see `airdrop doctor`)")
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
            "tx-agg: the loaded mt7921e has no awdl_ba parameter (scripts/mt7921-ratefix.sh load); sending single frames".to_string()
        } else {
            format!("tx-agg: aggregated sending needs the patched mt7921e; driver {} sends single frames",
                    if self.driver.is_empty() { "?" } else { &self.driver })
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

    /// `airdrop doctor`'s rows about the driver: (ok / problem / information, label, detail).
    pub fn doctor_rows(&self) -> Vec<(Option<bool>, String, String)> {
        let mut rows = vec![];
        let driver = &self.driver;
        if driver.starts_with("mt7") {
            rows.push((None, "MediaTek tuning".into(),
                "power saving is switched off while AirDrop runs (it silently stops monitor reception on mt76 cards)".into()));
        }
        match self.family {
            Family::Rtw89 if self.can_aggregate() => rows.push((Some(true), format!("{driver} driver"),
                "AirDrop build loaded (awdl_ba): the iPhone is a client of the hidden access point, Block Ack in AWDL's format, \
                 firmware aggregation when sending (measured 40 MB/s to an iPhone 17). Back to stock: <source folder>/scripts/rtw89-load.sh \
                 revert, or reboot".into())),
            Family::Rtw89 => rows.push((None, format!("{driver} driver"),
                "stock driver: each session registers the iPhone as a client of the hidden access point (measured with an \
                 iPhone 17: send 5.5 MB/s, single frames at HT rates; receive 20.5 MB/s); aggregated sending needs our rtw89 \
                 build: <source folder>/scripts/rtw89-build.sh, then scripts/rtw89-load.sh load".into())),
            Family::Other if !driver.is_empty() => rows.push((None, format!("{driver} driver"),
                "sending uses HT rates (MCS 15, 40 MHz) and steps down by itself when the iPhone stops acknowledging; single \
                 frames, no aggregation. If transfers are slow, docs/wiki/Faster-on-your-card.md shows how to find out why".into())),
            Family::Other => {}
            Family::Mt7921 if self.srcversion.is_some() => {
                let load = "<source folder>/scripts/mt7921-ratefix.sh load";
                let rate_fixed = self.disk_srcversion.is_some() && self.srcversion != self.disk_srcversion;
                rows.push(if self.can_aggregate() {
                    (Some(true), "mt7921e driver".into(), "fast build with aggregated sending loaded (measured 30 MB/s to an iPhone 17 at 80 MHz)".into())
                } else if self.ht_build {
                    (None, "mt7921e driver".into(), format!("fast build loaded, without aggregated sending: about 5 MB/s to an \
                        iPhone instead of 30. Until the next reboot: {load}"))
                } else if rate_fixed {
                    (None, "mt7921e driver".into(), format!("rate-fixed build loaded, without the fast (HT) rates: sending tops \
                        out near 1 MB/s instead of 5. Until the next reboot: {load}"))
                } else {
                    (None, "mt7921e driver".into(), format!("stock module: sending to an iPhone is many times slower, and shared \
                        mode on 5 GHz cannot transmit. Until the next reboot: {load}"))
                });
            }
            Family::Mt7921 => {}
        }
        rows
    }
}

/// The srcversion of `module` on disk. On a real system `modinfo` says; a fixture root carries
/// the answer in `modinfo/<module>.srcversion`.
fn modinfo_srcversion(root: &Path, module: &str) -> Option<String> {
    if root != Path::new("/") {
        return read_trim(&root.join(format!("modinfo/{module}.srcversion")));
    }
    let tool = ["/usr/bin/modinfo", "/usr/sbin/modinfo", "/bin/modinfo", "/sbin/modinfo"].into_iter().map(PathBuf::from).find(|p| p.is_file())?;
    let out = std::process::Command::new(tool).args(["-F", "srcversion", module])
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}
