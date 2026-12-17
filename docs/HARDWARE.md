# HARDWARE — which Wi-Fi chips could run airdrop, and what each would need

Research only, as of 2026-12-15. Nothing in this file was run on a radio. Nothing was compiled.

**2026-12-16 review:** an independent fact-check was applied
after each point was re-checked against its source. Main changes: the MT792x active-monitor removal is in **v7.3**,
not 7.4 (§2); the rtw89 patch fails **three** hunks on 7.4-rc7, one of them in our own code (§2); the pinned "rc7"
commit was post-rc7 (Sources); MediaTek regulatory can be self-managed (§4); several owly-based checklist passes were
downgraded (ch 44 is not 149/80, single frames are not aggregation); Intel's GO-concurrent and IBSS-only claims were
corrected (§3); a risks section was added (§9a); the ranking was revised (§8). Nothing in the review was disputed.

## Evidence levels

Three levels, used throughout. A claim never gets a higher level than its evidence supports.

| Level | Meaning |
|---|---|
| **theoretical** | Source code, documentation or someone else's report points that way. Our stack has not run on the chip. |
| **compiles** | We built our patch for the chip. **No new candidate chipset in this file has reached this level** (we build only for the two on-air chips below). One step below it was done: `git apply --check` of our two patches against Linux 7.4-rc7 (results in §2). |
| **on-air confirmed** | Measured with our stack and an iPhone. Only two chips: MT7921 (`mt7921e`, patched build, **kernel 7.2.5 only**, `docs/EXPERIMENTS.md`) and RTL8852BE (`rtw89_8852be`, stock driver and our build, kernels 7.3.x). |

Field reports from **owly** (t4t5/owly) are labelled **"owly on-air"**. owly is a different AWDL stack: its current
Rust stack runs an IBSS cell, a hidden AP or shared mode, injects single frames and moves photo-sized files. Some
entries in its `drivers.toml` were measured with the **legacy omdrop-owl** stack instead; those are marked
"owly (legacy omdrop-owl)" here. owly's own `status` label (`tested`, `untested`, `broken`) is quoted as given, even when
its notes describe a working run. owly reports show the chip can do AWDL with *some* stack. They say nothing about our
borrow layout, station entries, Block Ack or 80 MHz on 149 (most owly runs are on ch 6 or 44). For our stack they stay
**theoretical**.

## Sources

- **Kernel source:** Linux **7.4-rc7**, torvalds/linux commit `0c2bc7e77f8a` ("Linux 7.4-rc7", 2026-12-13). The first
  version of this file pinned `741be8d29b7e` (2026-12-14), which is a *post*-rc7 merge; the rtw89, mt76 and iwlwifi
  files cited were compared and are identical in both. Paths below are relative to that tree,
  e.g. `drivers/net/wireless/intel/iwlwifi/mvm/tx.c:294`. To view one:
  `https://github.com/torvalds/linux/blob/0c2bc7e77f8a46125d6da37a048612fe7dd4be24/<path>#L<line>`.
  When I checked when something landed, I fetched the file at tags `v6.13` … `v7.4-rc1` and noted the first tag that had it.
  Local trees used for cross-checks: `vendor/mt76-driver/linux-src` (7.2.5) and the CachyOS 7.3.7 source.
- **Ours:** the repo at `c099fa2` plus the uncommitted working tree. Paths are relative to the repo root.
- **owly:** the vendored copy at `vendor/refs/owly` (commit `0f2ca40`, 2026-10-31), and upstream `drivers.toml` / `cards.toml` at
  `b611c30` (2026-12-08). Fetched from
  `https://raw.githubusercontent.com/t4t5/owly/main/crates/owly-radio/drivers.toml` and `…/hardware/cards.toml`.
- **Web:** forum and vendor-community posts, linked where cited. These are anecdotes, not documentation, and are marked as such.

---

## 1. What the design depends on

These are the capabilities borrow mode uses (`docs/HELPER.md`, `docs/FINDINGS.md`). Each chipset section has
a checklist with these IDs.

| ID | Capability | Where it is used | What happens without it |
|---|---|---|---|
| C1 | A **P2P-GO vif on ch 149 at 80 MHz**, alone on the radio, with a beacon we write ourselves. The helper creates only `IFTYPE_P2P_GO` (`crates/airdrop-helper/src/nl80211.rs:49`), never a plain AP; it falls back to HT40 if 80 MHz is refused (`radio.rs:153-189`) | `radio::start_go` (`crates/airdrop-helper/src/radio.rs:130`) | The radio does not stay on 149. The MT7921's CNM firmware ignores a monitor's channel (E0.10). |
| C2 | **Monitor vifs beside that GO, on its channel context**, that receive the iPhone's AWDL action frames (broadcast, foreign BSSID `00:25:00:ff:94:73`) and its unicast data | `build_radio` (`crates/airdrop-helper/src/session.rs:412`) | No sync and no peer: nothing works. |
| C3 | **Injection with radiotap rate control** (HT, ideally VHT) through the monitor vif. mac80211 sends the frame through the vif whose MAC is addr2, here the GO (`net/mac80211/tx.c:2520`) | OWL `-r auto-ht` | Legacy rates only, or a dropped frame. Stock mt7921e sends at 1 Mbit/s CCK, which never airs on 5 GHz. |
| C4 | **Injection allowed on 149**, and the **whole 80 MHz block of 149** (149-161) usable in the regulatory domain. mac80211 refuses injection on a channel where the regulatory domain forbids beaconing (`cfg80211_reg_can_beacon`, `net/mac80211/tx.c:2575`) | `no_ir` preflight (`session.rs:581`, `:613`) | Frames are dropped silently (`docs/EXPERIMENTS.md`); or the GO silently runs at 40 MHz. |
| C5 | **ACKs for unicast sent to our AWDL MAC.** Either an active monitor (`NL80211_FEATURE_ACTIVE_MONITOR`), or the GO with the same MAC | `build_radio` falls back to the GO in borrow mode (`session.rs:428-439`). Shared mode needs the active monitor: `Profile::active_monitor` + `decide` (`crates/airdrop-link/src/driver.rs`) keep auto off shared and refuse `--mode shared` without it | The iPhone retries every frame, and transfers fail. |
| C6 | **A station entry for the peer on the GO**, so the chip queues injected unicast under the peer, not the AP | OWL `-g`/`-G`; `Profile::needs_station` (`crates/airdrop-link/src/driver.rs:108`) | rtw89 sent 0.2 MB/s instead of 5.6 (E-RTW89 Phase 0). Other drivers are unknown. |
| C7 | **Firmware A-MPDU and rate control for injected traffic** after OWL's ADDBA in AWDL format. This needs a driver hook (`awdl_ba`) | `driver/rtw89-awdl.diff`, `driver/mt7921-awdl.diff` | Single frames: about 5.5 MB/s instead of 30-40 (E-TXAGG, E-RTW89 F1). |
| C8 | **Answering the peer's ADDBA as recipient** (RX A-MPDU) | OWL `-A` | Receive drops from about 21 to a few MB/s (P2.2/P2.3, E-VHT80). |
| C9 | **Scan suppression** (`NL80211_CMD_ABORT_SCAN` on the station's wdev) | `ScanGuard::start` (`crates/airdrop-helper/src/scan_guard.rs:22`) | The radio spends up to 70 % of the time off-channel (P2.7). |
| C10 | **Interface combinations** that allow the GO plus one or two monitors. Monitor is a *software* iftype in mac80211 (`net/mac80211/main.c:1382-1383`), so it does not count. The GO must be allowed while the station is down; the helper keeps the station interface up (disconnected, `session.rs:661-668`) | `iw phy` | The GO cannot start. |

---

## 2. Patch portability check (done here, nothing built)

Command: `git apply --check --reject -v <patch>` against Linux 7.4-rc7 (`0c2bc7e77f8a`). Re-run 2026-12-16.

| Patch | Result | Note |
|---|---|---|
| `driver/mt7921-awdl.diff` | **applies** (offsets of 5 and 7 lines) | Touches `mt7921/{mt7921.h,pci.c,pci_mac.c}` only. |
| `driver/rtw89-awdl.diff` | **does not apply. Three hunks fail** | (1) `core.c` ~4018: `rtw89_core_rx_to_mac80211()` renamed `skb_ppdu` to `skb` (context drift). (2) `core.c` ~4716: `struct rtw89_txq.flags` is now a bitmap (`DECLARE_BITMAP(flags, NUM_OF_RTW89_TXQ_FLAGS)`, `core.h:1324`) and upstream calls `test_bit(…, rtwtxq->flags)`; the hunk's context uses `&rtwtxq->flags`, and so does **our added code** (`set_bit`/`clear_bit`/`test_bit(RTW89_TXQ_F_AMPDU, &rtwtxq->flags)`, diff lines 72, 76, 169). That part is an API change in our own code, not only context. (3) `core.h` ~7548: the context above `struct rtw89_dev` changed (near `write32_mask`). |

**This is not "compiles".** Nobody built either patch on 7.4. The rtw89 rebase is still small, but it is not purely mechanical:
every `&rtwtxq->flags` in our hunks must become `rtwtxq->flags`.

### MT792x active monitor is gone from v7.3 on (affects the MT7921 we already support)

Upstream commit `6f6c9800e54cc7a9c5530797892b8b877335cf3c` ("wifi: mt76: mt792x: do not advertise active monitor") is **in
v7.3-rc1 and v7.3, absent in v7.2** (checked: `mt792x_core.c:823` at `v7.3-rc1`; absent at `v7.2` and in the local 7.2.5
tree; present in the local CachyOS 7.3.7 tree). It sets `no_active_monitor = true` for every mt792x chip, which covers
MT7921, MT7922 and MT7925, **PCIe and USB** (`mt792x_core.c:823`, `mt76/mac80211.c:443-444`). Its message reads: "mt792x
firmware does not honor it: entering active monitor mode stops RX". nl80211 then refuses `flags active` with `EOPNOTSUPP`
(`net/wireless/nl80211.c:5100-5102`).

- **State of our evidence:** every MT7921 measurement on record ran on **kernel 7.2.5** (`docs/EXPERIMENTS.md`: test machine
  `7.2.5-1-tuf-aggressive`; driver `mt7921e-ratefix-agg-7.2.5-…`). A ratefix build for `7.3.0-4-tuf-edge` exists, but no
  session in `probe/sessions` records a 7.3 kernel. So on **any kernel ≥ 7.3** — including what the DKMS package targets —
  the MT7921 runs a layout we have never measured on that chip.
- **What it does to us (theoretical):** creating `awdlact` fails. In borrow mode the helper falls back to `awdlmon` and lets
  the GO acknowledge (`session.rs:412-443`, the `Err(Stop::Failed(e)) if self.borrow` arm). That is the layout rtw89 measured at
  40.5 MB/s, but it is **unmeasured on MT7921**. **Shared mode** would lose `awdlact`, so since 2026-12-17 auto mode never
  chooses it on a card whose nl80211 feature flags lack `NL80211_FEATURE_ACTIVE_MONITOR` (or, without that answer, an MT792x
  driver on a kernel ≥ 7.3, or rtw89), and the helper refuses `--mode shared` there before anything changes (`--radio plain`
  still forces it, for experiments). `airdrop-helper plan` reports `active_monitor_why` and the `auto` choice.
- **Trace tooling:** the trace script at `c099fa2` recorded TX with `tcpdump -i awdlact -Q out` (line 70), so on the
  fallback path `tx.pcap` silently vanished. The trace rewrite (3f234bb, merged to `main` in 3c9e86e) captures TX on every
  monitor vif, including `awdlmon`; use it for any ≥ 7.3 measurement.
- **To do (proposal):** run the MT7921 acceptance test (§9) on a ≥ 7.3 kernel before calling it supported there, with the
  branch's trace script.

---

## 3. Intel iwlwifi (AX200, AX201, AX210, AX211, BE200)

### Driver architecture
- One PCIe transport and closed firmware. The op mode is chosen per device: **iwlmvm** for AX200/AX201/AX210/AX211 (and older),
  **iwlmld** for Wi-Fi 7 parts (BZ family or newer with an FM RF, e.g. BE200/BE201): `iwl_drv_is_wifi7_supported()`
  (`drivers/net/wireless/intel/iwlwifi/iwl-drv.c:181-185`, selected at `:1913-1915`).
- Both op modes use firmware rate control (`HAS_RATE_CONTROL`, `mvm/mac80211.c:398`, `mld/mac80211.c:261`) and firmware A-MPDU
  through mac80211 BA sessions (`AMPDU_AGGREGATION`, `mvm/mac80211.c:355`, `mld/mac80211.c:249`).
- Regulatory is **self-managed through LAR**: `REGULATORY_WIPHY_SELF_MANAGED` (`mvm/mac80211.c:545-547` when LAR is supported,
  `mld/mld.c:70`; iwlmld *requires* LAR, `mld/mac80211.c:473-475`). **`iw reg set <country>` has no effect on these phys.** The
  `lar_disable` module parameter no longer exists in 7.4 (only `power_scheme` in `mvm/ops.c:45` and `mld/mld.c:811`).

### Monitor mode
- Monitor goes through a *virtual monitor vif* (`WANT_MONITOR_VIF`, `mvm/mac80211.c:352`, `mld/mac80211.c:246`). The firmware gets
  a promiscuous "listener" MAC context only for that virtual vif (`MAC_FILTER_IN_PROMISC | …_CONTROL_AND_MGMT | …_ACCEPT_GRP`,
  `mvm/mac-ctxt.c:746-751`).
- **mac80211 deletes the virtual monitor as soon as a non-monitor vif comes up** (`net/mac80211/iface.c:1585-1588`). It only
  creates one while every open vif is a monitor (`iface.c:1556-1559`). Our helper keeps the station interface up (disconnected)
  during borrow (`session.rs:661-668`), so there is always a non-monitor vif.
- `configure_filter` handles `FIF_ALLMULTI` (it sets the multicast filter's `pass_all`) and then reports no flags back
  (`*total_flags = 0`: `mvm/mac80211.c:2009-2034`, `mld/mac80211.c:899-923`). It offers no `FIF_OTHER_BSS`/`FIF_CONTROL`, so a
  plain monitor cannot ask for other-BSS frames.
- **Active monitor is not advertised.** Only mt76 sets `NL80211_FEATURE_ACTIVE_MONITOR` in the trees checked
  (`drivers/net/wireless/mediatek/mt76/mac80211.c:443-444`; no match under `intel/`).
- With a GO up, the firmware has only the AP MAC context. Its filter adds just probe requests and beacons
  (`mvm/mac-ctxt.c:1275-1278`). There is no `ACCEPT_GRP`, so broadcast action frames with a foreign BSSID are most likely not
  passed up (theoretical; see the owly AX211 concurrent report below, which suggests otherwise on ch 6).

### Injection and rate control
- Radiotap rates are honoured for injected frames: legacy, HT and **VHT including 80/160 MHz**, SGI, LDPC and antennas.
  See `iwl_mvm_get_inject_tx_rate` (`mvm/tx.c:294-345`) and `iwl_mld_get_inject_tx_rate` (`mld/tx.c:559-611`, used at `:620`).
- **Possible VHT NSS off-by-one (theoretical, from reading):** both functions encode `ieee80211_rate_get_vht_nss(rate)`, which
  is 1-based (1 = one stream), straight into `RATE_MCS_NSS_MSK`, which `fw/api/rs.h:632-645` defines as a 1-bit "NSS==2"
  indicator. A 1-stream VHT request would then go out as 2 streams and a 2-stream one as 1. The HT branch in `mld/tx.c`
  derives NSS as `idx > 7` (0-based) instead. Needs an on-air check before any VHT injection on Intel is trusted.
- An injected unicast data frame that goes out through the GO with **no station entry** lands in `iwl_mvm_get_ctrl_vif_queue`.
  That function triggers `WARN_ONCE` and uses the management queue (`mvm/tx.c:672-696`). With a station entry, mac80211 attaches
  the station (`net/mac80211/tx.c:1295`) and the frame takes the station's queue.
- An injected frame flagged `IEEE80211_TX_CTL_AMPDU` without a station hits `WARN_ON_ONCE` and is dropped (`mvm/tx.c:790`).

### Checklist

| ID | Result | Evidence |
|---|---|---|
| C1 GO on 149/80 alone | **FAIL in many setups (field observation, firmware- and country-dependent)** | Field report: with the station down the firmware falls back to the world domain and **all of 5 GHz is No-IR** (AX201 EINVAL on every 5 GHz cell, AX200 on 149): owly `drivers.toml` `[drivers.iwlwifi]`. The same entry (upstream `drivers.toml:86`) reports that a scan taught the AX201 its country (GB) again and it then started a cell on 149. Source: channels the firmware does not mark ACTIVE get NO_IR (`iwl-nvm-parse.c:1636-1637`); what the firmware marks is not visible in source. Users report hostapd fails on AX200/AX210 at 5 GHz with "NO-IR", e.g. [Intel community: AX210 unable to enable AP](https://community.intel.com/t5/Wireless/Intel-AX210-Gentoo-Linux-OS-Unable-To-Enable-AP-Operation-at-Any/m-p/1329233), [AX200 5 GHz hotspot](https://community.intel.com/t5/Wireless/Wi-Fi-6-AX200-cannot-open-the-5G-frequency-band-for-hotspot-use/m-p/1314171), [Arch forum](https://bbs.archlinux.org/viewtopic.php?id=312274) (anecdotal). An Intel moderator called the adapters client-only in those threads. |
| C2 monitor beside GO receives AWDL | **unknown; FAIL likely beside a lone GO** | Source: the virtual monitor is removed when the GO comes up (above). owly field reports: 8265 "with a hidden AP forced in the cell's place … hears no AWDL action frames"; associated 9560 on 149 "received none". **But** owly (legacy omdrop-owl) AX211 `8086:51f0` ran a GO on ch 6 beside the station on 36 and worked both ways (upstream `drivers.toml:99-106`), so a GO layout can receive AWDL on at least one Intel part. |
| C3 injection with HT/VHT rate | PASS (theoretical) for HT; VHT NSS possibly swapped (above) | `mvm/tx.c:294-345`, `mld/tx.c:559-611` |
| C4 injection on 149 | **FAIL unless the firmware's country allows it** | No-IR is decided by the firmware's LAR, not by `iw reg set`. A cell scan taught the AX201 its country (GB), and 149 then worked (owly). This depends on the country. |
| C5 ACK to our MAC | PASS only via the GO or IBSS MAC context; there is no active monitor | `nl80211.c:5100-5102` |
| C6 station entry | needed, and possible: `NEW_STATION` on AP/GO is standard | `mvm/tx.c:694-696` shows why it is needed |
| C7 A-MPDU for injected traffic | **unknown / FAIL as is** | No hook like `awdl_ba`. Aggregation needs mac80211's BA state machine plus firmware queue setup (`iwl_mvm_sta_tx_agg_*`). The iPhone never answers mac80211's own ADDBA (E-TXAGG). |
| C8 RX BA as recipient | likely PASS once frames arrive (the firmware handles reorder) | not checked further |
| C9 scan abort | PASS (theoretical): standard `cancel_hw_scan` | — |
| C10 combos | GO allowed: `{STA≤1, AP\|P2P≤1, P2P-dev≤1}`. AP needs `#channels=1`; P2P allows 2 (`mvm/mac80211.c:34-70`). iwlmld allows STA≤2 and 4 interfaces (`mld/mac80211.c:38-98`). | source |

(Removed 2026-12-16: a secondhand quote "AX211 monitor mode never ACKs" from an omdrop-owl wiki search summary; no permalink
was found.)

### What is known to work on Intel (owly on-air, not our stack)
owly's Rust stack runs Intel in **exclusive mode: an IBSS (ad-hoc) cell on AWDL's BSSID**. iwlwifi supports ADHOC
(`mvm/mac80211.c:526-531`, `mld/mac80211.c:317-322`). It works **on channel 6 only** on AX200, AX201, AX211, BE200, 9260 and
9560. Example: a 2.4 MB photo took 17 s one way and 10.5 s the other. On 149 an iPhone never engaged with the cell.
Separately, **owly (legacy omdrop-owl)** ran AX211 `8086:51f0` (XPS 9320, kernel 7.2.8) in "concurrent" mode: station on 36, GO
on 6, both directions with an iPhone; one 3.4 MB photo stalled (HTTP 408), and the driver warned about injecting while
unassociated (upstream `drivers.toml:99-106`). Older Intel parts assert on IBSS start (7265, 3168) or stall (8265). Sources:
vendored `vendor/refs/owly/crates/owly-radio/drivers.toml` and upstream `drivers.toml` at `b611c30`; reports
`vendor/refs/owly/hardware/reports/owly-test-iwlwifi-*.json` (AX200 `8086:2723`, AX210 `8086:2725`, AX201 `8086:02f0`, all
"exclusive, channel 6").

### Firmware restrictions
- LAR / No-IR on 5 GHz when not associated: the firmware decides, and there is no override in 7.4. Channels that are "GO
  concurrent" (`NVM_CHANNEL_GO_CONCURRENT` → `IEEE80211_CHAN_IR_CONCURRENT`, `iwl-nvm-parse.c:1649-1660`) let a GO start on a
  No-IR channel when **a station is associated to an AP on the same channel or on the same UNII band**, or when a GO already
  operates on such a channel (`net/wireless/chan.c:1623-1735`). So a station associated on 36-48 does *not* open 149 (UNII-1 vs
  UNII-3), but one associated anywhere in 149-165 might. Either way it is shared-mode territory (station connected), not borrow.
- **Injection is checked against the matched vif's iftype with plain `cfg80211_reg_can_beacon`, without the concurrency
  relaxation** (`net/mac80211/tx.c:2575`). So a GO that starts under GO-concurrent may still have its injected frames dropped.
  This needs measuring.
- Closed firmware: there is no equivalent of our TXD-level patches, and the firmware may reject A-MPDU to a station that never
  associated (unknown).

### Patch portability
**Not portable.** Our two patches touch mt76 and rtw89 internals. An Intel equivalent would need (1) a radio layout that
receives AWDL: an IBSS on the AWDL BSSID (owly Rust stack, ch 6) or a GO beside the station (owly legacy omdrop-owl AX211, ch 6)
both have field evidence, our GO-alone-plus-monitor layout has none; (2) a way onto 149 under LAR; (3) an iwlmvm/iwlmld hook
that runs the A-MPDU setup for a peer from OWL's ADDBA response. Estimate: weeks, high risk, and blocked first on (2), which no
driver patch can fix.

### Kernel notes
AX2xx use iwlmvm on every 7.x kernel checked. Wi-Fi 7 parts use iwlmld whenever `CONFIG_IWLMLD` is set (7.4 `iwl-drv.c:1913`).

### Expected limitations (theoretical)
Channel 6 only, at a small fraction of 5 GHz throughput (the iPhone gives ch 6 about 1 slot in 16, per owly). No aggregation.

### Physical hardware needed
Yes, for every claim above.

---

## 4. MediaTek MT7922 (`mt7921e`) and MT7925 (`mt7925e`)

### Regulatory on MediaTek can be self-managed (applies to MT7921, MT7922, MT7925)
`mt7921/regd.c:401-419` and `mt7925/regd.c:461-479` set `REGULATORY_WIPHY_SELF_MANAGED | REGULATORY_DISABLE_BEACON_HINTS`
when `MT7921_REGD_SUPPORTED` / `MT7925_REGD_SUPPORTED` holds, which depends on the firmware's capabilities (CLC). On such a
device `iw reg set` has no effect, as on Intel. Our MT7921 honoured `iw reg set` (`docs/EXPERIMENTS.md`), but that is one device and one
firmware. **Detect per device** (`iw reg get` shows a `phy#N (self-managed)` block) rather than assuming.

### MT7922, same driver as our MT7921
- **Architecture:** bound by `mt7921e`. PCI IDs `0x7922`, `0x0616` (AMD RZ616) and ITTIM `0x7922` use the MT7922 firmware
  (`drivers/net/wireless/mediatek/mt76/mt7921/pci.c:18-27`). Same connac2 TX descriptor and MCU path as the MT7921.
- **Our patch already covers it:** every rate hunk tests `mt76_chip(mdev) == 0x7961 || is_mt7920(mdev) || is_mt7922(mdev)`
  (`mt7921-awdl.diff`, `mt7921e_tx_prepare_skb` hunk). `awdl_ba` uses the generic
  `mt76_connac_mcu_sta_ba(..., MCU_UNI_CMD(STA_REC_UPDATE))`. `Profile::read` keys on the driver name `mt7921e`
  (`driver.rs:74`), so the MT7922 gets `Family::Mt7921`.
- **Stock behaviour matches the MT7921:** owly: "MT7921 (14c3:7961) and MT7922 (14c3:0616) … send injected unicast at 1 Mbit/s
  whatever rate is asked for, and not at all on 5 GHz" (owly's `mt7921e` entry is `status = "untested"`). owly-on-air on
  channel 6 only; shared mode fails ([owly #14](https://github.com/t4t5/owly/issues/14)).

| ID | MT7922 | Evidence |
|---|---|---|
| C1 | PASS (theoretical): same CNM firmware family and the same combos code (`mt792x_core.c:22-130`) | source |
| C2 | PASS (theoretical, same as MT7921 on 7.2.5) | on-air on MT7921 only |
| C3 | PASS with our build (theoretical); FAIL stock (owly) | patch hunk; owly |
| C4 | **detect per device**: `iw reg` applies unless the firmware makes the phy self-managed (above) | `mt7921/regd.c:401-419` |
| C5 | active monitor on ≤ 7.2; **GO only from 7.3** | §2 above |
| C6-C8 | PASS (theoretical, same code) | patch |
| C9-C10 | same as MT7921 | — |

- **Firmware differences:** a separate `WIFI_RAM_CODE_MT7922` image. Whether it honours fixed-rate TXDs and
  `STA_REC_UPDATE` BA the way the MT7921 firmware does is **unknown** until measured.
- **Portability estimate:** **0-1 day** (rebuild only). The profile already recognises a new build: `ht_build` is set when the
  loaded `mt7921e` has an `awdl_ba` parameter, or when a trusted mark file names its srcversion (`driver.rs:91-99`), so no
  srcversion has to be added to `MT7921_HT_SRCVERSIONS` for an agg build.
- **Limitations:** as for the MT7921 (send about 30 MB/s, receive about 21 MB/s, measured on 7.2.5 with active monitor), if the
  firmware behaves the same. The MT7922 supports 160 MHz, which we do not use.

### MT7925 (and MT7927/MT7928 on the same driver)
- **Architecture:** `mt7925e` / `mt7925u`, connac3. A different TXD writer (`mt7925/mac.c`), a different PCI TX prepare
  (`mt7925/pci_mac.c:9-55`) and different MCU commands. Shares `mt792x_core` with the MT7921, including the v7.3 active-monitor
  change.
- **Injection:** `mt7925e_tx_prepare_skb` has **no `RATE_INJECT` handling**. Unicast data gets no fixed rate; only non-data,
  multicast or `USE_MINRATE` frames do (`mt7925/mac.c:702-704`), and then at the vif's basic/mcast/beacon rate
  (`mac.c:845-866`). Which WCID an injected frame uses: with a station entry, the station's; **without one, a frame matched to
  the GO vif uses the vif's own WCID** (`mvif->sta.deflink.wcid`, `mt792x_core.c:168-194`); only frames with no vif fall to the
  global WCID. So injected unicast data goes at the firmware's rate for that WCID. owly-on-air (shared mode) measured about
  490 kB/s send against 1.3 MB/s receive, "at most one every 2.5 ms" (upstream `drivers.toml`, `[drivers.mt7925e]`).
- **BA hook port:** a TX BA MCU call exists (`mt7925_mcu_uni_tx_ba`, `mt7925/mcu.c:761`; used for `AMPDU_TX_OPERATIONAL` at
  `mt7925/main.c:1512-1516`). The RX hook would go on `.rx_skb = mt7925_queue_rx_skb` (`mt7925/pci.c:602`). That is the same shape
  as our mt7921 hook, written against connac3 types. The rate hunks are not needed if station entries plus firmware rate control
  work (the rtw89 lesson). **But see §9a:** mac80211 asks TX status for every injected frame, and on MT7925 a TX-status PID
  sets `BA_DISABLE` in the descriptor (`mt7925/mac.c:820-825`), so a port must clear that request or handle it first.

| ID | MT7925 | Evidence |
|---|---|---|
| C1 | unknown (combos allow AP/GO: `mt792x_core.c:98-113`) | source |
| C2 | owly-on-air in **shared** mode (station MAC). Beside a GO: unknown. MT7927 monitor "never hears the phone" (owly, `broken`) | owly `drivers.toml` |
| C3 | **FAIL for radiotap rate** (ignored); firmware rate instead | `mt7925/mac.c:702-704` |
| C4 | **detect per device** (self-managed when the firmware supports it) | `mt7925/regd.c:461-479` |
| C5 | GO only (no active monitor from v7.3) | §2 |
| C6 | possible; **probably the key lever** (theoretical, by analogy with rtw89 Phase 0) | — |
| C7 | needs a new hook, about 150-250 lines, plus the TX-status/BA interaction (§9a) | `mcu.c:761`, `mac.c:820-825` |
| C8 | likely PASS (firmware) | — |
| C9-C10 | standard; MT7927 sets `NO_VIRTUAL_MONITOR` instead of `WANT_MONITOR_VIF` (`mt792x_core.c:837-840`) | source |

- **Known quirk (owly):** "Wi-Fi stops receiving after a monitor interface is removed (an mt76 firmware bug), so Owly reconnects
  it at the end of every session". Borrow mode reconnects anyway, but recovery must stay robust.
- **Portability estimate:** 2-4 days for the hook, plus a first measurement with stock `mt7925e` and `--tx-sta`.
- **Kernel notes:** MT7927/MT7928 support is recent (MT7928 firmware download landed 2026-07-31, commit `4f8ded4d5f0e`). Use ≥ 7.3.

---

## 5. Realtek RTL8852CE (`rtw89_8852ce`) and RTL8922AE (`rtw89_8922ae`)

### What in `driver/rtw89-awdl.diff` is chip-common
The whole patch lives in `rtw89/core.c` and `core.h` (`driver/README.md`). The functions it calls, and the chip ops they reach:

| Call | Chip-specific? | 8852B (ours) | 8852C | 8922A |
|---|---|---|---|---|
| `rtw89_core_tx_update_injection` (rate from radiotap) | gen-aware table `rtw89_hw_rate[chip_gen]` (`core.c:336-351`, `:1234-1270`) | AX table | AX table | **BE table** (`RTW89_HW_RATE_V1_*`) |
| `rtw89_core_tx_get_mac_id` (why C6 matters) | common (`core.c:796-814`) | same | same | same; an MLO branch exists but is not taken for a non-MLD GO |
| TX descriptor writer (`chip->ops->fill_txdesc`, consumes the AMPDU/rate fields we set) | **chip op** | `rtw89_core_fill_txdesc` (`rtw8852b.c:888`) | **`rtw89_core_fill_txdesc_v1`** (`rtw8852c.c:3103`) | **`rtw89_core_fill_txdesc_v2`** (`rtw8922a.c:3170`) |
| `rtw89_chip_h2c_ampdu_cmac_tbl` (inline, `fw.h:5826`) | chip op | **NULL** (`rtw8852b.c:924`): aggregation is driven by the TX descriptor only | **NULL** (`rtw8852c.c:3132`) | **`rtw89_fw_h2c_ampdu_cmac_tbl_g7`** (`rtw8922a.c:3182`): sends an H2C that our 8852BE never ran |
| `rtw89_phy_ra_recalc_agg_limit` | common | — | — | — |
| `h2c_ba_cam` (RX side, not touched by us) | chip op | `rtw89_fw_h2c_ba_cam` | `rtw89_fw_h2c_ba_cam` | `rtw89_fw_h2c_ba_cam_v1` |

So the **8852CE shares the injection, station and aggregation hook with the 8852BE, but its descriptor is written by a
different function (`_v1`)** (theoretical, from source). Whether `_v1` turns our `ampdu_map`/`RTW89_TXQ_F_AMPDU` state into the
same aggregation fields is plausible but unmeasured. The **8922AE also runs the BE-gen CMAC-table H2C** (`fw.c:4687-4751`), the
`_v2` descriptor writer and the V1 rate table. Those are untested by us, and they are where a firmware difference would show.

**Patch defect for 8922A:** `rtw89_fw_h2c_ampdu_cmac_tbl_g7` can fail (`-ENOMEM` on skb allocation, or the H2C send error,
`fw.c:4687-4751`), and `rtw89_chip_h2c_ampdu_cmac_tbl` returns that error. Our patch (`driver/rtw89-awdl.diff` ~line 79-82)
ignores the return value and logs `awdl_ba: … aggregation on` regardless. On the 8852B/8852C the op is NULL, so this never
mattered. Before an 8922AE test: check the return, log failure, and do not treat the dmesg line as proof of aggregation.

Interface combinations come from common code: `{STA≤2, AP|GO|P2P-client≤1, P2P-dev≤1}` on 1 channel, and an MCC combo with 2
channels when the chip has 2 chanctx (`core.c:168-214`, `:7695-7700`). Monitor is not in `interface_modes` (`core.c:7519-7523`);
mac80211 adds it as a software iftype. There is no active monitor (the GO ACKs, as on our 8852BE).

### Checklist

| ID | RTL8852CE | RTL8922AE |
|---|---|---|
| C1 (GO on 149/80) | theoretical (common code). owly-on-air (`tested`): shared mode, and exclusive on the ThinkBook 16 G7; channel and width not recorded, so not evidence for 149/80 | **unknown for 149/80.** owly-on-air (`tested`): **hidden AP on ch 44**, both directions (report `owly-test-rtw89_8922ae-1792838474.json`, kernel 7.3.0-cachyos, country IL set in owly's config) |
| C2 | owly-on-air (shared and exclusive), channel not recorded | owly-on-air on ch 44 (hidden AP, so a monitor beside an AP received there) |
| C3 | PASS (theoretical, same injection code as 8852BE) | PASS (theoretical, BE rate table) |
| C4 | `iw reg` applies, as on 8852BE. Note: rtw89 also has its own per-country tables (`regd.c`) and ACPI policies; not checked further. Check the whole 80 MHz block of 149 | same, unknown |
| C5 | GO | GO |
| C6 | PASS (theoretical; the same fallback to the vif mac_id applies, so station entries are needed) | same |
| C7 | theoretical: rebuild, same hook, **different descriptor writer (`_v1`)**. owly's runs are single-frame, so they say nothing here | rebuild **plus** first run of the `_g7` H2C and `_v2` descriptor: unknown; return value currently ignored |
| C8 | likely PASS | likely PASS |
| C9 | PASS (common) | PASS |
| C10 | PASS (common) | PASS |

### Firmware H2C differences for BA
- 8852B/8852C (AX): there is no per-station CMAC A-MPDU table command. Our `ampdu_map` / `RTW89_TXQ_F_AMPDU` bits make the TX path
  set the descriptor's aggregation fields (written by `fill_txdesc` on 8852B, `fill_txdesc_v1` on 8852C).
- 8922A (BE): `rtw89_fw_h2c_ampdu_cmac_tbl_g7` writes the BA window into the CMAC control table. Our patch fills
  `ampdu_params[tid].agg_num` before calling it, so the window should be set. **Unknown** whether the BE firmware also requires a
  BA-CAM entry or a state that only mac80211's session sets up.

### Portability estimate
- **Mechanical:** rebase the patch for 7.4 (§2, including the `rtwtxq->flags` bitmap change), then extend
  `scripts/rtw89-build.sh` and `scripts/rtw89-load.sh`. Both hard-code the 8852BE stack
  (`STACK=(rtw89_core rtw89_pci rtw89_8852b_common rtw89_8852b rtw89_8852be)`, `rtw89-load.sh:18`, `rtw89-build.sh:29`) and switch
  off 8852C/8922A (`rtw89-build.sh:60-63`). The stacks needed are `rtw89_core rtw89_pci rtw89_8852c rtw89_8852ce` (Makefile
  `:72-78`) and `rtw89_core rtw89_pci rtw89_8922a rtw89_8922ae` (`:84-88`). Since `rtw89_core` is shared, **all chip modules of
  the loaded stack must come from one tree** (no MODVERSIONS).
- **8852CE:** about half a day (scripts), plus verifying aggregation on air (§9). **8922AE:** about 1 day, plus the return-value
  fix and whatever the `_g7` H2C turns up.

### Kernel notes
8852CE and 8922AE are in-tree on every kernel we target. The 8922AE may advertise MLO (`support_mlo`, `core.c:7690-7693`); a GO is
not an MLD, so this should not matter (theoretical).

### Expected limitations
The same as the 8852BE if the firmware and descriptor path match: send about 40, receive about 25 MB/s (theoretical). The 8922AE
is the least predictable.

---

## 6. USB adapters (dedicated second radio)

| Chip (example adapter) | In-tree driver (first tag seen) | Active monitor | Radiotap rate honoured | 80 MHz 5 GHz | AWDL field evidence |
|---|---|---|---|---|---|
| **MT7612U** (e.g. Netgear A6210, Alfa AWUS036ACM) | `mt76x2u` (long in tree) | **yes** (mt76 sets the feature; mt76x02 is not mt792x) | yes: host rate control uses `info->control.rates` (`mt76x02_mac.c:340-395`) | yes, 2x2 VHT | **owly on-air (`tested`), active-monitor mode, ch 149**: a 3 MB photo in about 5 s; "its active monitor answers A-MPDUs with a Block Ack itself"; MCS 4 beat 12 Mbit/s. **Caveat:** our layout gives the GO and `awdlact` the same MAC, which `mt76x02_add_interface` may refuse with `EBUSY` (§9a) |
| MT7610U | `mt76x0u` | yes | yes (same mt76x02 code) | yes, **1x1** (our HT caps advertise 2 streams, §9a) | none found |
| MT7921AU (e.g. Alfa AWUS036AXML) | `mt7921u` (`mt7921/usb.c:16-30`) | ≤ 7.2 yes, **≥ 7.3 no** (mt792x) | **no** (stock connac2: 1 Mbit/s, as on PCIe). Our patch is **PCIe only** (`mt7921e_tx_prepare_skb`); USB uses `mt7921_usb_sdio_tx_prepare_skb` (`mt7921/usb.c:160`) | yes | none for AWDL |
| RTL8852BU | `rtw89_8852bu` (v6.17) | no | yes (rtw89 core) | yes | **owly on-air, but owly labels it `untested`**: as a second card beside a connected built-in one, hidden AP, ch 149, both directions; nothing heard on 44. **Ships in USB storage mode (`0bda:1a2b`) until `usb_modeswitch`** |
| RTL8832AU (`0bda:8832`) | `rtw89_8852au` (v6.19, `rtw8852au.c:50`) | no | yes | yes | **none found** (a different chip from the 8852BU; do not borrow its evidence) |
| RTL8832CU / 8852CU | `rtw89_8852cu` (v6.19) | no | yes | yes | none found |
| RTL8812BU (TP-Link Archer T3U Plus) | `rtw88_8822bu` (present at v6.13, the earliest tag checked) | no | rtw88: not checked | yes | **owly on-air exclusive, ch 44, as a second card**; shared: phone never connects (upstream `drivers.toml` `[drivers.rtw88_8822bu]`) |
| RTL8812AU / 8821AU | `rtw88_8812au` / `rtw88_8821au` (present at v6.13) | no | not checked | yes | RTL8821AU: **owly broken**, "AWDL syncs … no data gets through" ([owly #93](https://github.com/t4t5/owly/issues/93)) |

Notes:
- The rtw89 USB stack is the only one with a TX report (`tx_rpt_enabled = true` only in `rtw89/usb.c:1236`; `docs/EXPERIMENTS.md` E-RTW89).
  That is a difference from our PCIe measurements, with unknown effect.
- `driver/rtw89-awdl.diff` is core-only, so it **should apply to rtw89 USB chips too** (theoretical). The build scripts would need
  the USB stack (`rtw89_usb`, `rtw89_8852bu` …; Makefile `:61-62`, `:108`).
- 1-stream adapters: our OWL HT caps (`0000ee111bffff00`, MCS 0-15) and VHT caps advertise two spatial streams. On a 1x1 adapter
  the iPhone may send 2-stream rates we cannot receive. Check `iw phy` antenna/stream count and set the caps to match.
- USB 2.0 ports cap at roughly 35-40 MB/s of payload in practice. Use a USB 3 port for 80 MHz adapters (general knowledge, not
  measured here).
- Buying guides are mostly SEO content. Check chipset tables directly, e.g. morrownr/USB-WiFi
  ([ecosyste.ms index](https://awesome.ecosyste.ms/projects/github.com%2Fmorrownr%2Fusb-wifi)).

### Second-radio design with the existing `wifi_iface` option

**What already works (from code reading; not run):**
- `airdrop config set wifi_iface wlan1` (`crates/airdrop/src/config.rs:80`, `:145`; `--iface` in `cli.rs:204`) reaches the helper as
  `up --iface wlan1` (`crates/airdrop/src/link.rs:208`).
- The helper takes the phy from that interface. The GO, monitors, scan guard (`ScanGuard::start(&self.args.iface, wiphy)`,
  `session.rs:673`), the driver profile (`Profile::read(.., &args.iface)`, `session.rs:342`) and recovery (`recover --iface`,
  `link.rs:129`) all follow it. The built-in `wlan0` is never touched, so **Wi-Fi stays connected.**

**What would change:**
- **No Wi-Fi pause.** That is the real gain: about 1.5 s faster start and no reconnect.
- **The time-share does not change.** The bound measured on receive is the *iPhone's* presence on our channel (P2.5: "the iPhone's
  own presence"; README Limits). In borrow mode our single radio already sits on 149 all session. A second radio of ours therefore
  does not raise throughput (theoretical). Throughput then depends on the adapter (C3/C6/C7).

**Code changes needed (proposals, not made):**
1. **Mode decision** (`link.rs:193-205`): `auto` compares the channel of `wifi_iface` with 149. A dedicated, unconnected `wlan1`
   always picks borrow and prints "Wi-Fi is paused", which is false. Add `Mode::Dedicated`, or detect "this iface carries no NM
   connection and is not the default route", and say so.
2. **NetworkManager** (`pause_wifi`, `session.rs:628-662`): on an idle `wlan1` it only turns autoconnect off. Better: set the
   dedicated interface **unmanaged** for the session. The `nm_released` / `set_managed` restore path still exists
   (`session.rs:205-208`), so NM does not scan it or put it in its own powersave. Restore on teardown as now.
3. **Scan guard:** keep it. It aborts scans on `wlan1`'s wiphy only, which is correct.
4. **`doctor`:** list every wireless phy and its driver profile, and warn when `wifi_iface` is the interface with the default
   route while a second capable phy exists. For USB rtw89, detect the storage-mode ID (`0bda:1a2b`) and point at `usb_modeswitch`.
5. **BLE:** unchanged (hci0). **mDNS/HTTP:** unchanged (`awdl0`, link-local).
6. **Profile:** add the families below, so a USB MT7612U is not treated as "Other".

---

## 7. Proposed `driver.rs` Profile changes per family (proposals only; nothing edited)

Today: `Family::{Mt7921, Rtw89, Other}` (`crates/airdrop-link/src/driver.rs:20-28`), chosen by driver name (`:74-82`).

| Family (proposal) | Match | `needs_station()` | `ht_rates()` | `can_aggregate()` / `agg_param` | `full_beacon` | Other |
|---|---|---|---|---|---|---|
| `Mt7921` (exists) | `mt7921e` (also MT7922) | false today. **Measure `--tx-sta` on MT7922 once** | build-dependent (exists; `awdl_ba` param or trusted mark, `driver.rs:91-99`) | `mt7921e/awdl_ba` | as now | **≥ 7.3: expect no `awdlact`**; doctor should say borrow uses the unmeasured GO-ACK path and shared mode lacks ACKs |
| `Mt7921Usb` | `mt7921u` | unknown → **true** (cheap, as on rtw89) | **false** (stock 1 Mbit/s; the patch is PCIe-only) | none | false | doctor: "USB MT7921 needs a port of the rate patch" |
| `Mt7925` | `mt7925e`, `mt7925u` | **true** (theoretical: the radiotap rate is ignored, so the firmware rate needs a station) | irrelevant (the rate is ignored); keep `auto-ht` so action frames are unaffected | a future `mt7925e/awdl_ba` | **gated**: today `full_beacon` = `can_aggregate() && (tx_agg \|\| needs_station())` (`driver.rs:164-168`), so with no aggregation the MT7925 would get no HT/VHT beacon even with `needs_station` true; decide explicitly | owly: monitor removal breaks RX until reconnect; TX-status BA suppression (§9a) |
| `Mt76x2` | `mt76x2u`, `mt76x2e`, `mt76x0u`, `mt76x0e` | false (host rate control applies the radiotap rate) | true | none | false | has an active monitor: keep `awdlact`, **but** same-MAC `EBUSY` (§9a) may force a different MAC or the GO-ACK path; owly says MCS 4 is a good fixed rate on MT7612U; consider a lower ladder start; 1x1 `mt76x0u` needs 1-stream caps |
| `Rtw89` (exists) | `rtw89_*` | true (exists) | true | `rtw89_core/awdl_ba` | as now | **add a `chip` field** (`8852b`, `8852c`, `8922a`, `…u`) so doctor names the build script's stack, and so `rtw89-load.sh` can pick the stack |
| `Rtw88` | `rtw88_*` | unknown → true | unknown | none | false | owly: shared mode fails on 8822BU/8821CE; borrow-like only |
| `Iwlwifi` | `iwlwifi` | true (`mvm/tx.c:694-696`) | HT true; VHT suspect (`mvm/tx.c:294-345`, NSS encoding) | none | false | **borrow on 5 GHz is likely impossible** (LAR No-IR; AP context filters AWDL). The `iw reg set` hint is useless (self-managed). Doctor should say so and offer `--channel 6`, which still needs a working GO RX: owly's legacy AX211 GO-on-6 result is the only evidence. Long term: an IBSS radio layout |

Also, independent of family: the No-IR error text (`session.rs:602`, `:621`, `:690`) recommends `sudo iw reg set`. For a
self-managed wiphy (`iw reg get` shows a `phy#N (self-managed)` block) — Intel always, MediaTek depending on firmware — the hint
should say the firmware decides.

---

## 8. Ranked recommendation (revised 2026-12-16)

| Rank | Chipset | Feasibility level | Expected (theoretical) | Top blockers |
|---|---|---|---|---|
| — | MT7921 (`mt7921e`) | **on-air confirmed on 7.2.5** (send 30.6 / receive 21.0 MB/s) | — | **active monitor gone from v7.3** (§2): ≥ 7.3 is unmeasured; rebuild per kernel |
| — | RTL8852BE (`rtw89_8852be`) | **on-air confirmed** (stock 5.5 / 20.5; our build 40.5 / 25.2 MB/s) | — | patch rebase for 7.4, three hunks incl. the TXQ bitmap (§2) |
| 1 | **RTL8852CE** (`rtw89_8852ce`) | theoretical (same hook as 8852BE, `_v1` descriptor; owly on-air shared and exclusive, channel not recorded) | about as the 8852BE if `_v1` aggregates | build/load scripts hard-code the 8852BE stack; aggregation via `_v1` unverified |
| 1 | **MT7922** (`mt7921e`) | theoretical (our patch already names `is_mt7922`; owly on-air ch 6 stock) | about as the MT7921 | separate firmware image; no active monitor on ≥ 7.3; possibly self-managed regulatory |
| 3 | **RTL8922AE** (`rtw89_8922ae`) | theoretical (owly on-air with a hidden AP on ch 44) | send gain likely; aggregation unproven | BE-gen `ampdu_cmac_tbl_g7` H2C (return ignored by our patch), `_v2` descriptor and V1 rates never run by us |
| 4 | **RTL8852BU (USB, rtw89)** as a second radio — strongest USB option | theoretical (owly on-air on 149 as a second card; owly label `untested`) | the gain is no Wi-Fi pause; speed bounded by USB and the rtw89 USB TX path | USB mode switch; scripts for USB stacks; USB TX report path; `Mode::Dedicated` work |
| 5 | RTL8832AU (USB, rtw89) | theoretical, **no AWDL field evidence** | as the 8852BU if the code paths hold | same as 8852BU, plus no report at all |
| 6 | **MT7612U (USB, mt76x2u)** as a second radio | theoretical (owly on-air on 149, active monitor, hardware Block Ack answers) | single frames, so probably several MB/s send; receive could be decent | **same-MAC `EBUSY`** in our layout (§9a); no firmware A-MPDU for injected TX without a new hook; old chip, 802.11ac only |
| 7 | MT7925 (`mt7925e`) — speculative | theoretical (owly on-air shared; slow send) | unknown; needs station entries plus a new hook | radiotap rate ignored; TX-status BA suppression; monitor-removal RX bug; MT7927 monitor broken (owly) |
| 7 | MT7921AU (USB) — speculative | theoretical | slow until the rate patch is ported to the USB path | patch is PCIe-only; no active monitor ≥ 7.3 |
| 9 | Intel AX2xx / BE2xx | theoretical; **likely not feasible on 5 GHz** | ch 6, single frames (owly) | LAR No-IR on 5 GHz without association (field observation); AP context likely drops AWDL group frames; no active monitor; possible VHT NSS bug; closed firmware |
| — | RTL8812AU/8821AU, RTL8812BU (rtw88) | theoretical / owly broken (8821AU) / owly exclusive only, ch 44 (8812BU) | low | rtw88 shared mode fails (owly); not worth buying |

**Recommendation:** first validate the **RTL8852CE** and **MT7922** (equal first). Each needs only a rebuild and has the best chance
of reaching parity; the MT7922 run doubles as the first ≥ 7.3 measurement of the MT792x GO-ACK path. Then the **RTL8922AE** for
Wi-Fi 7 laptops, after fixing the `_g7` return check. For a USB second radio, the **RTL8852BU** is the strongest option (rtw89, so
our patch applies, and owly ran it on 149); the RTL8832AU is a separate, unreported chip. Buy an **MT7612U** only as a cheap
fallback, and expect to work around the same-MAC restriction. MT7925 and MT7921AU are speculative. **Do not spend on Intel**
until someone shows a GO or IBSS cell on 149 that hears AWDL frames.

---

## 9. Hardware shopping and validation plan

### Shopping (in order)
1. An M.2 2230 **RTL8852CE** card, for a laptop with a swappable slot. Check `10ec:c852` in `lspci -nn` on arrival.
2. An M.2 2230 **MT7922** (AMD RZ616, `14c3:0616`).
3. An **RTL8922AE** (`10ec:8922`), M.2 or on a desktop board.
4. A USB **RTL8852BU** (e.g. `35bc:0108`; expect `0bda:1a2b` storage mode until `usb_modeswitch`). Plug it into a USB 3 port.
   An RTL8832AU (`0bda:8832`) is an alternative with no field report.
5. Optional: a USB **MT7612U** (`0e8d:7612`).
6. Optional, for a negative result only: whatever **Intel AX210/AX211** is at hand. Do not buy one.

Swapping M.2 cards on laptops with a BIOS whitelist does not work. Check before buying.

### Per-chipset acceptance test (the minimal sequence)

Same for every chipset. Record the results as an `E-HW-<chip>` entry in `docs/EXPERIMENTS.md`. Keep the iPhone off the home ch 36
network (EXPERIMENTS C-2), and give it a fresh random GO MAC per session (that is the default). Use the trace script rewrite now on `main` (3c9e86e), which captures TX on `awdlmon` too.

```sh
# 0. facts (save the output)
uname -r; lspci -nnk | grep -A3 -i net; lsusb; iw list | sed -n '/valid interface combinations/,/^$/p'; iw reg get
iw phy <phy> channels | sed -n '/5745 MHz/,/5805 MHz/p'   # whole 80 MHz block of 149: no No-IR, no "No 80MHz"
# 1. stock driver first
airdrop doctor                                  # every [ERR] explained; driver row names the right family
target/release/airdrop-helper plan --iface <if> # profile: family, stations, aggregation, beacon (no root)
airdrop -v find                                 # iPhone listed within 30 s of opening the share sheet
airdrop receive                                 # then AirDrop one photo from the iPhone: saved, size matches
NAME=send-stock DUR=120 scripts/airdrop-trace.sh send --mode borrow -r "<phone>" probe/testfiles/big_buck_bunny_720p_h264.mov
NAME=rx-stock   DUR=120 scripts/airdrop-trace.sh --mode borrow     # iPhone sends the 417 MB file
python3 -I scripts/analyze-trace.py probe/sessions/*-send-stock probe/sessions/*-rx-stock
# record per run: GO width actually used (helper log "80 MHz" vs "80 MHz refused … 40 MHz"), and whether awdlact exists
# 2. our build (rtw89: rtw89-build.sh + rtw89-load.sh load with that chip's stack; MT7922: mt7921-ratefix.sh load)
#    repeat step 1; also: journalctl -k | grep awdl_ba ; iw dev awdlgo station dump   (tx bitrate shows width/MCS)
#    aggregation must be shown on air (A-MPDU subframes / Block Ack in a capture, or tx MPDUs-per-PPDU), not by the log line
# 3. teardown: Wi-Fi back within 5 s; `airdrop recover` is a no-op afterwards
```

| Chip | Pass (minimum to call it supported) | Stretch (parity) | Specific things to watch |
|---|---|---|---|
| RTL8852CE | stock: send ≥ 5, receive ≥ 15 MB/s | build: send ≥ 30 MB/s **with A-MPDUs seen on air** | `_v1` descriptor actually aggregating |
| MT7922 | ratefix build: send ≥ 5 MB/s at HT | agg build: send ≥ 25 MB/s, 80 MHz in station dump | on ≥ 7.3: `no active monitor` log line and receive still ≥ 15 MB/s; `iw reg get` self-managed? |
| RTL8922AE | stock: both directions complete | build: aggregation seen on air and send > 2× stock | firmware errors after the `_g7` H2C (`dmesg | grep rtw89`), after adding the return check |
| RTL8852BU / 8832AU (second radio) | `wifi_iface=wlan1`, built-in Wi-Fi **stays connected** (ping the router during the session), photo both ways | send ≥ 20 MB/s | mode switch; USB 2 vs 3 port; rtw89 USB TX reports |
| MT7612U | photo both ways on 149 | receive ≥ 10 MB/s | `awdlact` created or `EBUSY`; fixed MCS 4 vs the ladder |
| MT7925 | stock `--tx-sta`: both directions | send > 2 MB/s (owly: 0.49) | Wi-Fi RX after teardown (owly bug); BA disabled on frames with TX status |
| Intel (negative test) | `airdrop doctor` explains why 149 is unavailable | — | `iw phy` No-IR on 149 with the station down; whether `awdlmon` hears any AWDL action frame beside the GO (expected: none on 5 GHz) |

**Every result above needs physical hardware and an iPhone.** None of it can be confirmed from source.

### 9a. Risks found in review (theoretical, from source)

| Risk | Chips | Evidence | Mitigation / check |
|---|---|---|---|
| Same-MAC interfaces refused: `mt76x02_add_interface` derives a BSS index from the MAC and returns `EBUSY` if it is taken, so an active monitor with the GO's MAC may fail to come up | MT7612U, MT7610U (mt76x02) | `mt76x02_util.c:298-337` | Watch for `EBUSY` on `awdlact`; the helper then falls back to the GO-ACK path in borrow mode |
| Block Ack suppressed when TX status is requested: a TX-status PID sets `MT_TXD3_BA_DISABLE`; mac80211 sets `IEEE80211_TX_CTL_REQ_TX_STATUS` on every injected frame; the driver also starts its own mac80211 BA sessions for QoS data | MT7925 | `mt7925/mac.c:820-825`, `net/mac80211/tx.c:2453-2454`, `mt7925/mac.c:908-921` | Any MT7925 aggregation port must handle all three; measure on air |
| No virtual monitor vif | MT7927 | `mt792x_core.c:837-840` | Monitor behaviour differs from MT7925; owly already reports it broken |
| No active monitor on ≥ 7.3 | all mt792x (MT7921/7922/7925, PCIe and USB) | §2 | First ≥ 7.3 measurement on MT7921/MT7922 |
| TX capture missing on the fallback path | every chip without `awdlact` | `scripts/airdrop-trace.sh:70` at `c099fa2` | Fixed on `main` (3f234bb via 3c9e86e: TX captured on every monitor vif) |
| "aggregation on" logged without aggregation | rtw89 8922A (return ignored); any chip (log ≠ air) | §5; `driver/rtw89-awdl.diff` ~79 | Verify A-MPDUs in a capture, not by dmesg |
| Only `IFTYPE_P2P_GO` is created | drivers that allow AP but not P2P-GO in their combinations | `nl80211.rs:49` | Check `iw list` combinations for P2P-GO specifically |
| 80 → 40 MHz fallback is silent in results | all | `radio.rs:153-189` | Record the width per run (helper log); compare like with like |
| `full_beacon` gated on `can_aggregate()` | MT7925 and any future family that needs a station but has no hook | `driver.rs:164-168` | Decide per family (§7) |
| Self-managed regulatory | Intel always; MediaTek per firmware | §3, §4 | `iw reg get` per device; fix the No-IR hint |
| 1-stream adapters vs our 2-stream caps | MT7610U and other 1x1 parts | OWL HT/VHT caps | Match caps to `iw phy` |
| USB storage mode on first plug | RTL8852BU | owly `[drivers.rtw89_8852bu]` | `usb_modeswitch`; doctor hint |

---

## 10. Open questions (unknowns to resolve on hardware)

1. MT7922 firmware: does it honour our fixed-rate TXD fields and `STA_REC_UPDATE` BA like the MT7921's?
2. RTL8922AE: does the BE firmware aggregate after `ampdu_cmac_tbl_g7`, without a mac80211 session? Does the H2C ever fail?
3. **MT7921 on ≥ 7.3** (no active monitor): is borrow mode with `awdlmon` + GO ACKs as fast as the 7.2.5 numbers? Does shared mode
   still work at all?
4. MT7925: does a station entry alone lift the send rate, as it did on rtw89? Does the TX-status BA suppression block aggregation?
5. Intel: can an IBSS cell or a GO on 149 (when LAR allows it) be made attractive to an iPhone? owly saw none engage on 149.
6. Second radio: does the iPhone's presence on 149 change when our laptop's other radio sits on ch 36? It should not; check it.
7. RTL8852CE: does `rtw89_core_fill_txdesc_v1` turn our AMPDU state into on-air A-MPDUs?
8. MT7612U: does our same-MAC layout hit `EBUSY`?

### Top 3 next steps (2026-12-16)
1. **Measure MT7921 on a ≥ 7.3 kernel** (we have the hardware): borrow send/receive with the GO-ACK fallback, and shared mode,
   using the merged trace script (3c9e86e). This is the support claim the DKMS package depends on.
2. **Rebase `driver/rtw89-awdl.diff` to 7.4** (three hunks, `rtwtxq->flags` bitmap) and **check the `ampdu_cmac_tbl` return value**
   before logging "aggregation on"; build it (reaching "compiles" for 8852C/8922A stacks needs only the build, not the cards).
3. **Buy and run the RTL8852CE and MT7922** through §9, verifying aggregation on air and recording width and regulatory mode.
