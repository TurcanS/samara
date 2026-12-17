# UPSTREAM: getting rid of our out-of-tree Wi-Fi driver patches

Design document, 2026-12-17. Nothing here was built, sent to a list or run on a radio. Every proposed kernel
change below is a **proposal**. No mailing list, maintainer or issue tracker was contacted.

## Evidence labels

| Label | Meaning |
|---|---|
| **[V-src]** | I read it in kernel source myself. The location is given. |
| **[V-git]** | I read it in a commit, a mailing-list message or a tag fetched from the network. The commit id is given. |
| **[D]** | A measurement or finding recorded in this repo's docs (`docs/EXPERIMENTS.md`, `docs/HARDWARE.md`, `driver/README.md`, `docs/DKMS.md`). I did not re-run it. Its conditions are given with it. |
| **[S]** | Speculation, a design proposal or a prediction. Nobody has tested it. |

## Sources

- **Kernel tree read:** the CachyOS 7.3.9 source (makepkg
  checkout `9433745`). Every file cited below was compared byte for byte with upstream stable **v7.3.9**
  (`gregkh/linux` tag `v7.3.9` = `d88db0afbbce4f1e9d73fcd16ec4ed872b6a5bc5`, 2026-12-14). All 13 files were
  identical: `net/wireless/nl80211.c`, `include/uapi/linux/nl80211.h`, `net/mac80211/{iface,cfg,rx,tx,agg-tx,nan}.c`,
  `net/mac80211/ieee80211_i.h`, `drivers/net/wireless/mediatek/mt76/{mt792x_core,mac80211,mt76_connac_mac}.c` and
  `drivers/net/wireless/realtek/rtw89/core.c`. Line numbers are those of v7.3.9. The other files cited (`agg-rx.c`,
  `mt7921/main.c`, `rtw89/mac80211.c`, `MAINTAINERS`) come from the same local tree but were not compared.
- **Tags:** torvalds `v7.3` = `c03c1a14507d`, `v7.2` = `8d3ae59288f1`. I fetched `nl80211.h` and `mt792x_core.c` at
  both tags only to date the NAN and active-monitor changes.
- **Upstream commits** (GitHub API on `torvalds/linux` and `openwrt/mt76`):
  `6f6c9800e54cc7a9c5530797892b8b877335cf3c` (mt792x: do not advertise active monitor; `openwrt/mt76` copy
  `9de658490af7`), `feb3a036d1cd` (mac80211: fix monitor filter refcount leak), `8105f9b8a887` (mac80211: TXQs for
  active monitor), `c6e6a0c8be57` (nl80211: MU-MIMO air sniffer API), `9d40f7e32774` (mac80211: opt out of virtual
  monitor).
- **Mailing list:** the lore thread of `<20260722011302.113060-1-lucid_duck@justthetip.ca>`, fetched as an mbox. It
  holds two messages. Lore's search page was blocked by a bot check, so **I could not search the list for later
  discussion**.
- **Ours:** `driver/mt7921-awdl.diff` and `driver/rtw89-awdl.diff`, both byte-identical to their
  copies in `packaging/dkms/`. Also `docs/HARDWARE.md`, `docs/DKMS.md`, `docs/EXPERIMENTS.md`,
  `driver/README.md` and `packaging/owl-airdrop.patch`.

---

## 0. Summary

- **Most of what the patches do is one missing feature.** User space (OWL) negotiates a Block Ack session with the
  iPhone in AWDL's frame format. mac80211 can neither send nor accept that format. Both patches therefore sniff the
  peer's ADDBA response in the driver's RX path and switch firmware aggregation on behind mac80211's back. The
  feature upstream lacks is: **"user space tells mac80211 that a TX Block Ack session with this station and TID was
  negotiated elsewhere, with these parameters."** mac80211 already applies TX BA state to injected QoS data sent to a
  station (`net/mac80211/tx.c:1300-1321`) [V-src]. Drivers already implement `ampdu_action`. With that one feature
  both drivers would need no AWDL-specific code [S].
- **The rest is ordinary driver fixes** that are useful without AirDrop. MT7921 ignores radiotap rates on injected
  frames. rtw89 forces a fixed rate on injected frames that carry no rate. Both drivers start a mac80211 BA session
  because of injected traffic. Each can be sent on its own and none needs new API [S].
- **Active monitor is not on the critical path.** In borrow mode the hidden P2P-GO shares the AWDL MAC and sends
  the ACKs. That layout is measured on rtw89 [D], so on rtw89 the active monitor matters only for shared mode. Upstream
  removed active monitor from MT792x in v7.3 (`6f6c9800e54c`). The author had asked for that patch to be dropped
  before it was applied (§2.4) [V-git].
- **A native AWDL interface type is not realistic in the near term.** cfg80211 has no AWDL or Apple support at all.
  Its NAN framework now has the right *shape* (user-space schedules, a data interface, per-peer stations), but it
  needs firmware NAN support, which neither of our chips advertises (§2.5).
- **Claims are narrow.** Only two chips have on-air numbers. The MT7921 numbers are from kernel 7.2.5 only. The
  proposed API has never been built, so no on-air result exists for it (§3.4).

---

## 1. Inventory of what we carry

### 1.1 `driver/mt7921-awdl.diff` (mt76, `mt7921e` only, 373 lines)

It touches `mt7921/{mt7921.h,pci.c,pci_mac.c}`. It applies to 7.4-rc7 with offsets but was never built there
([D] HARDWARE §2).

| # | Hunk | What it does | Why AirDrop needs it | Hack or feature? |
|---|---|---|---|---|
| M1 | `mt7921e_queue_rx_skb()` wraps `.rx_skb`. Also adds `mt7921e_awdl_ba_queue()`, a work item, module parameter `awdl_ba` and a hard-coded BSSID `00:25:00:ff:94:73` | When `awdl_ba` is on, it peeks at every received frame. An unprotected unicast BACK action frame with AWDL's BSSID is acted on: an ADDBA response with status 0 calls `mt76_connac_mcu_sta_ba(..., enable, tx=true)` for that station and TID with the peer's window (capped at 64). A DELBA from the recipient switches it off | The iPhone accepts BA only from OWL's AWDL-format request. mac80211's own requests went unanswered ([D] E-TXAGG live result) | **Hack.** Apple's BSSID is hard-coded. It snoops the RX path under mac80211. All state is global (one static `mt7921e_awdl_ba_dev`, 8 slots, shared by every device). Any frame with that BSSID can toggle firmware state, even a spoofed one. **The need behind it is generic:** an externally negotiated TX BA session (§2.1) |
| M2 | `mt7921e_tx_prepare_skb()`: injected QoS data without a radiotap rate, while `awdl_ba` is on | Clears `IEEE80211_TX_CTL_REQ_TX_STATUS`. Sets the TID bit in `wcid->ampdu_state`, so `mt76_connac2_tx_check_aggr()` (`mt76_connac_mac.c:1154-1178` [V-src]) never calls `ieee80211_start_tx_ba_session()` | Without it, mac80211 sessions start towards a peer that never answers them, and the queue stalls ([D] E-TXAGG live result: about 5 requests, each stopping the queue for its 1 s wait) | **Hack.** It misuses a driver state bit. The generic parts are "injected traffic must not trigger BA negotiation" (§2.2) and "TX status for injected frames is expensive" (§2.6) |
| M3 | `awdl_bw` module parameter: forces 40/80 MHz in TXD6 for those frames | Fixed width, firmware rate | It was tried, to get 80 MHz | **Refuted lever, drop it.** "The firmware ignores `FIXED_BW` on a frame whose rate it picks" ([D] E-TXAGG re-run with the asking fix, 2026-11-16). Width came from the HT/VHT elements in the GO beacon (user space) |
| M4 | Legacy injected rate (MT7961/MT7920/MT7922): radiotap legacy rate → `MT_TXD6_TX_RATE` through `USE_MINRATE` and a TXD rewrite | Honours the radiotap legacy rate | Stock `mt7921e` sends injected unicast at 1 Mbit/s CCK, which never airs on 5 GHz ([D] HARDWARE C3, owly report) | **Feature / bug fix.** No mt76 driver handles `IEEE80211_TX_CTRL_RATE_INJECT`: grep finds no match under `drivers/net/wireless/mediatek/mt76/` in v7.3.9 [V-src]. **Provenance:** this hunk comes from shaecodes-wilde/mt76 `fix/mt7921-family-driver` (`driver/README.md`). Upstreaming it needs that author's sign-off, or our own rewrite |
| M5 | HT injected rate: MCS 0-15, 40 MHz and SGI as asked, with `MT_TXD6_FIXED_BW` | Honours radiotap HT rates | OWL's `-r auto-ht` for unicast before aggregation | **Feature.** VHT and HE are missing, and reviewers will ask for them |
| M6 | `pci.c`: `mt7921e_awdl_ba_cancel()` on remove | Cleans up M1 | — | Goes away with M1 |

### 1.2 `driver/rtw89-awdl.diff` (rtw89 core, 233 lines, against 7.3.5)

It touches `rtw89/core.{c,h}` and adds `struct rtw89_awdl_ba` to `struct rtw89_dev`. That is why the whole module
stack must be swapped together ([D] `driver/README.md`). Three hunks fail on 7.4-rc7. One failure is in our own code:
`rtwtxq->flags` became a bitmap ([D] HARDWARE §2).

| # | Hunk | What it does | Why | Hack or feature? |
|---|---|---|---|---|
| R1 | Module parameter `awdl_ba` and a hard-coded AWDL BSSID | Gates everything below | — | **Hack.** Module parameters for protocol behaviour are generally unwelcome in wireless drivers [S] |
| R2 | `rtw89_core_tx_update_desc_info()`: call `rtw89_core_tx_update_injection()` only if `IEEE80211_TX_CTRL_RATE_INJECT` is set (when `awdl_ba` is on) | An injected frame without a radiotap rate keeps firmware rate control | Stock code fixes a rate for **every** injected frame (`core.c:1325-1326` → `:1226-1262`, `use_rate = true`, `dis_data_fb = true` [V-src]). Without a radiotap rate, `rates[0]` holds no requested rate, so stock sends at the lowest legacy rate of the band with fallback disabled [V-src, reading; not measured] | **Feature / bug fix**, if the `awdl_ba` gate is removed (§2.3) |
| R3 | `rtw89_awdl_ba_rx()` in `rtw89_core_rx_to_mac80211()` (`core.c:3997` [V-src]). It queues to a wiphy work item, which sets `ampdu_params[tid].agg_num`, `ampdu_map` and `RTW89_TXQ_F_AMPDU`, then runs `rtw89_chip_h2c_ampdu_cmac_tbl()` and `rtw89_phy_ra_recalc_agg_limit()` | The same as M1, done per device and under the wiphy lock | Same as M1 | **Hack** with the same generic need as M1. **Defect:** it ignores the H2C return value, which matters on the 8922A ([D] HARDWARE §5) |
| R4 | `rtw89_core_txq_check_agg()` (`core.c:4695` [V-src]): injected frames never queue `ba_work` (which calls `ieee80211_start_tx_ba_session()`, `core.c:4614` [V-src]). They get `IEEE80211_TX_CTL_AMPDU` when `RTW89_TXQ_F_AMPDU` is set | Stops mac80211 sessions caused by injection | [D] E-RTW89 Phase 0 B: 6 unanswered mac80211 ADDBA requests in a 40 s send, each stopping the queue for up to 1 s | **Partly a feature:** "injection must not trigger BA setup" (§2.2). rtw89 also already supports per-peer `NL80211_TID_CONFIG_ATTR_AMPDU_CTRL` (§2.2) |
| R5 | init/stop of the work item | — | — | Goes away with R3 |

### 1.3 What is *not* a kernel change

These are already done with stock nl80211 and need nothing upstream:
- the hidden P2P-GO (`NL80211_IFTYPE_P2P_GO`);
- the monitor pair;
- the station entry for the peer on the GO (`NL80211_CMD_NEW_STATION`, OWL `-g`/`-G`);
- the HT/VHT elements in the GO beacon;
- scan suppression (`NL80211_CMD_ABORT_SCAN`).

The station entry alone took stock rtw89 from 0.2 to 5.5 MB/s send ([D] E-RTW89 Phase 0, kernel 7.3.5). OWL answers
the iPhone's ADDBA request in user space (`-A`). Who sends the actual BlockAck frames on receive (firmware or
hardware) is not established in our docs. Receive is out of scope here (§2.7).

---

## 2. Proposed upstream shape

### 2.1 Core proposal: externally negotiated TX Block Ack sessions (cfg80211 + mac80211)

**Problem, from source:**
- mac80211 builds BACK action frames with `ieee80211_mgmt_ba()` (`net/mac80211/ieee80211_i.h:2310-2326` [V-src]). On
  an AP or GO, addr3 is the vif's own address. There is no way to use AWDL's BSSID.
- On receive, `ieee80211_accept_frame()` for `NL80211_IFTYPE_AP` (`net/mac80211/rx.c:4601-4620` [V-src]) drops a
  frame whose BSSID is not ours, unless it is a public action frame or a beacon. BACK is not public action, so the
  iPhone's ADDBA response never reaches `ieee80211_process_addba_resp()` (`agg-tx.c:977` [V-src]).
- Even with matching framing, the measured fact is that the iPhone did not answer mac80211's requests ([D]
  E-TXAGG live result). Whether those requests were transmitted at all could not be seen. OWL's requests, sent while
  the iPhone was in our slot, were accepted at once ([D] E-TXAGG probe result, E-RTW89 F1).

**Proposal [S]:** keep negotiation in user space, and let user space install the result in mac80211.

1. **nl80211** (`include/uapi/linux/nl80211.h`, `net/wireless/nl80211.c`). Names are placeholders:
   - Two commands, `NL80211_CMD_SET_TX_BA_SESSION` and `NL80211_CMD_DEL_TX_BA_SESSION`. Both take `NL80211_ATTR_IFINDEX`
     (an AP/P2P-GO, later perhaps NAN_DATA or IBSS) and `NL80211_ATTR_MAC` (an existing station). SET also takes a
     nested `NL80211_ATTR_TX_BA` with TID, buffer size, start sequence number, A-MSDU-in-A-MPDU allowed, and timeout.
     Both need `GENL_ADMIN_PERM`.
   - An ext feature, `NL80211_EXT_FEATURE_EXT_TX_BA`. mac80211 sets it when the driver has `AMPDU_AGGREGATION` and
     lacks `TX_AMPDU_SETUP_IN_HW`, because firmware that negotiates by itself cannot accept an outside session.
   - A per-station flag at `NEW_STATION` time: "BA is managed by user space". While it is set, mac80211 refuses
     `ieee80211_start_tx_ba_session()` for the station. mac80211 already has an internal refusal path:
     `WLAN_STA_BLOCK_BA` is checked at `agg-tx.c:648` [V-src]. This replaces M2 and R4.
2. **mac80211:** a new entry point next to `ieee80211_start_tx_ba_session()` (`agg-tx.c:603` [V-src]). It allocates
   `tid_tx`, calls `drv_ampdu_action(IEEE80211_AMPDU_TX_START)`, skips `ieee80211_send_addba_request()`, and goes
   straight to the operational path with the given buffer size and A-MSDU flag, as if a matching ADDBA response had
   arrived. Stop calls the usual `TX_STOP_*` without sending DELBA (user space sends its own).
   - `ieee80211_start_tx_ba_session()` already accepts AP, NAN_DATA and others (`agg-tx.c:639-645` [V-src]), and a
     P2P-GO is an AP vif in mac80211. So no new iftype plumbing is needed.
   - **Precedent** for "session negotiated outside mac80211": `ieee80211_manage_rx_ba_offl()` (`agg-rx.c:506-522`
     [V-src]) lets a driver whose firmware negotiated an **RX** session install it.
3. **Drivers:** nothing new [S]. mt7921 handles `IEEE80211_AMPDU_TX_OPERATIONAL` through
   `mt76_connac_mcu_sta_ba()`, which is exactly what M1 calls. rtw89 handles it through the same `ampdu_map` /
   `RTW89_TXQ_F_AMPDU` / CMAC-table path that R3 copies. Once mac80211 holds `tid_tx`, injected QoS data to the station
   gets `IEEE80211_TX_CTL_AMPDU` from `ieee80211_tx_prep_agg()` (`tx.c:1300-1321` [V-src]).
4. **User space (OWL):** after its own ADDBA response arrives, it calls SET. On DELBA or teardown it calls DEL. OWL
   already parses both frames.

**Open questions to settle before posting [S]:**
- **Sequence numbers.** `ieee80211_tx_h_sequence()` (`tx.c:866-915` [V-src]) returns early only when
  `info->control.vif` is a monitor, or with `IEEE80211_TX_CTRL_NO_SEQNO`. Injected frames are sent through the vif
  matched by addr2 (the GO). So mac80211 may overwrite OWL's sequence numbers for QoS data to a station. If it does,
  the SSN that OWL announced and the numbers on air must agree. Two options: user space passes the SSN and mac80211
  seeds the per-TID counter, or the API requires the radiotap NOSEQNO flag. **I did not trace which of these happens
  today**, or what each firmware does with sequence numbers under BA.
- Whether mt7921 and rtw89 `ampdu_action(TX_START)` paths assume an associated station. Our stations are added by
  user space on a GO that never saw an association, and E-TXAGG shows mac80211 could start sessions for them.
  `mt7921` source not re-read for this.
- **Alternative B, rejected:** a per-station BSSID override so that mac80211 itself sends and accepts AWDL-format BA.
  It is smaller in API terms. But it puts AWDL framing into mac80211, and it relies on in-kernel timing that the
  measurements suggest the iPhone ignores.
- **Alternative C, rejected:** "per-vif aggregation on the monitor/injection vif". BA state is per (station, TID), and
  injected frames already resolve to the station on the GO (`tx.c:2427-2445` vif selection by addr2; `tx.c:1292-1296`
  station lookup [V-src]). A monitor vif has no station to hang it on.

### 2.2 Injected traffic must not start BA sessions (drivers)

- **mt76:** `mt76_connac2_tx_check_aggr()` (`mt76_connac_mac.c:1154-1178` [V-src]) calls
  `ieee80211_start_tx_ba_session()` for any QoS data frame to an HT station, injected or not.
- **rtw89:** `rtw89_core_txq_check_agg()` queues `ba_work` (`core.c:4695-4730`, `:4614` [V-src]).
- **mac80211 itself** has `ieee80211_aggr_check()` (`tx.c:1229-1250` [V-src]). It applies only with a rate-control
  algorithm that has `RATE_CTRL_CAPA_AMPDU_TRIGGER`, so it does not apply to our firmware-rate-control chips [V-src,
  reading].

**Proposal [S]:** two small driver patches that skip auto-start when `IEEE80211_TX_CTL_INJECTED` is set. Rationale for
reviewers: a raw injected frame should not cause the kernel to negotiate on its own behalf. Measured cost when it
does: queue stalls of up to 1 s per unanswered request ([D] E-RTW89 Phase 0, E-TXAGG live result). If §2.1's station
flag lands, these two patches become a cleanup rather than a requirement.

**An existing knob that may already help on stock rtw89** [V-src, unmeasured]: rtw89 implements `set_tid_config`.
It advertises per-peer `NL80211_TID_CONFIG_ATTR_AMPDU_CTRL` (`rtw89/core.c:7543-7546`), and disabling it sets
`RTW89_TXQ_F_FORBID_BA` (`core.c:6015-6030`), which `rtw89_core_txq_check_agg()` checks first. So
`NL80211_CMD_SET_TID_CONFIG` on the iPhone's station with `AMPDU_CTRL=disable` should stop the stalls **with no driver
patch**. That is a cheap experiment: stock driver, `--tx-sta`, plus the TID config, against the 5.5 MB/s baseline.
mt76 does not implement `set_tid_config` (only ath10k and rtw89 do in v7.3.9 [V-src]).

### 2.3 Radiotap rates for injected frames (drivers)

- **rtw89 [S]:** apply the injected fixed rate only when `IEEE80211_TX_CTRL_RATE_INJECT` is set, with no module
  parameter. **Expected objection:** injectors that send without a rate now get firmware rate control instead of the
  lowest rate. That matters most for management frames with no station. Mitigation: keep today's behaviour when no
  rate is given *and* there is no station.
- **mt76 connac2 [S]:** honour `RATE_INJECT` for legacy, HT and (new work) VHT. Do it in the common connac2 TXWI writer
  rather than in `mt7921e_tx_prepare_skb()`, so that `mt7921u` and SDIO are covered. Our patch is PCIe only ([D]
  HARDWARE §6). Felix (mt76) would likely ask for the common placement [S]. M4's authorship must be settled first.
- **Prior art:** iwlwifi honours legacy, HT and VHT radiotap rates ([D] HARDWARE §3, `mvm/tx.c`, 7.4-rc7 source).
  mt76x02 uses `info->control.rates` ([D] HARDWARE §6).

### 2.4 Active monitor (`MONITOR_FLAG_ACTIVE`) and why MT792x lost it

**The existing API is the right one.** No new attribute is needed for "ACK a configured address":
- `NL80211_FEATURE_ACTIVE_MONITOR` is documented as "ensures that incoming unicast packets directed at the configured
  interface address get ACKed" (`nl80211.h:6814-6817` [V-src]).
- The address is the monitor vif's own MAC. mac80211 marks it valid for active monitors only (`iface.c:1499-1500`)
  and adds active monitors to the driver as real vifs (`iface.c:1517-1521`, `driver-ops.c:66-70`) [V-src].
- nl80211 refuses the flag without the feature (`nl80211.c:4958-4960`, `EOPNOTSUPP`) [V-src]. mac80211 refuses to flip
  it on a running interface (`cfg.c:101-116`) [V-src].
- `NL80211_ATTR_MU_MIMO_FOLLOW_MAC_ADDR` (`c6e6a0c8be57`, 2016) is **not** related. It tells a VHT MU-MIMO *sniffer*
  which station's spatial stream to follow (`nl80211.h:2629-2632`). It does not ACK anything, it requires
  `NL80211_EXT_FEATURE_MU_MIMO_AIR_SNIFFER` (`nl80211.c:4984-4995`), and only mt7615, mt7996 and iwlmvm set that
  feature [V-src]. It is prior art only for "a monitor configured with a peer address".
- Other drivers that advertise active monitor: ath9k, mt7601u, mac80211_hwsim, and mt76 except mt792x [V-src].

**Why it was removed from MT792x** [V-git]:
- Commit `6f6c9800e54c` ("wifi: mt76: mt792x: do not advertise active monitor", Devin Wittmayer). Authored
  2026-07-22, committed by Felix Fietkau 2026-08-01, first in v7.3. It adds `phy->no_active_monitor`
  (`mt792x_core.c:823`, `mac80211.c:444-445` [V-src]).
- The full rationale is one sentence: "mt792x firmware does not honor it: entering active monitor mode stops RX".
  No test setup is described.
- **The author asked for it to be dropped** about 3.5 hours later (`<20260722034852.147003-1-lucid_duck@justthetip.ca>`):
  "Please drop this one. I would rather fix active monitor on mt792x than remove the advertisement, and the two
  directions conflict." It was applied anyway. I found no reply explaining that, but lore search was unavailable to me.
- The same author later fixed a mac80211 refcount leak for active monitors (`feb3a036d1cd`, 2026-09-14: "the hardware
  filter is never reset").

**How this squares with our data:** on 7.2.5 the MT7921 ran our `awdlact` (`flags active`) beside a GO and still
received at 21 MB/s ([D] `docs/EXPERIMENTS.md` E-VHT80). So "stops RX" does not hold for *that* layout on *that* firmware. It
may well hold for a lone active monitor.

**Guess at the mechanism [S]:** an active monitor is a driver vif. On channel-context assignment, mt7921 turns the
firmware sniffer on for monitor vifs (`mt7921/main.c:1425-1427`, `mt7921_mcu_set_sniffer()` [V-src]). An active
monitor alone might leave the firmware in sniffer mode without a normal OMAC to receive with. Unverified.

**Proposal [S]:** do not build on active monitor for borrow mode. The GO-ACK path is measured on rtw89 at 40.5 / 25.2
MB/s ([D] E-RTW89 F1) and is **unmeasured on MT7921** ([D] DKMS.md, HARDWARE §2). If shared mode on MT792x matters
later, the evidence needed first is a local revert of `6f6c9800e54c` on 7.3, tested in two layouts: a lone active
monitor (to reproduce "stops RX") and active monitor beside a STA or GO. A patch that re-enables the feature only for
a layout that works would be a driver-internal fix through the mt76 tree, and would need the 2026-07 author's
agreement. They said they wanted the same thing.

### 2.5 A native AWDL (or NAN-like) interface type

- **No AWDL or Apple code exists** in `net/wireless`, `net/mac80211`, `include/net/cfg80211.h` or
  `include/linux/ieee80211.h` (grep for `awdl` and `apple`, case-insensitive, no match) [V-src].
- **NAN is the closest model** [V-src]:
  - `NL80211_IFTYPE_NAN` and `NL80211_IFTYPE_NAN_DATA` exist (`nl80211.h:3912-3915`; both already in v7.2 [V-git]).
  - User-space-supplied local and peer schedules exist (`NL80211_CMD_NAN_SET_LOCAL_SCHED`, `NAN_SET_PEER_SCHED`,
    `nl80211.h:1377-1417`; mac80211 `nan.c:280`, `:675`).
  - mac80211 allows TX BA sessions on NAN_DATA (`agg-tx.c:645`).
  - Drivers: iwlwifi **mld**, mac80211_hwsim, and mt7925 when the firmware reports `MT792x_FW_CAP_NAN` with CNM
    (`mt792x_core.c:796-805`, added in v7.3 [V-git]).
- An AWDL type would be NAN-shaped: user space runs sync and elections (OWL already does), the kernel provides a
  scheduled data interface with per-peer stations and BA. **Why it is not realistic soon [S]:**
  1. AWDL is undocumented and proprietary. Upstream has merged reverse-engineered *drivers*, but a cfg80211 interface
     type for one vendor's undocumented protocol, with no vendor behind it, would face a high bar.
  2. Its value is channel scheduling, which our borrow mode does not use (the radio sits on 149 all session, [D]
     `docs/EXPERIMENTS.md`).
  3. The NAN scheduling machinery needs firmware support. MT7921 and RTL8852BE do not advertise NAN.
- **Recommendation:** do not propose an AWDL iftype. Keep §2.1 iftype-agnostic so that the same command can serve
  NAN_DATA or IBSS peers later. That reuse is also the best argument for it on the list.

### 2.6 TX status on every injected frame (low priority)

`ieee80211_monitor_start_xmit()` sets `IEEE80211_TX_CTL_REQ_TX_STATUS` on every injected frame (`tx.c:2444-2445`
[V-src]). M2 clears it for aggregated QoS data, with the comment that one status report per frame is not wanted.
**Whether this costs throughput on MT7921 was never measured.** On MT7925, a TX-status PID sets `BA_DISABLE` ([D]
HARDWARE §9a), so there it would block aggregation outright.

A generic fix would be an opt-out for injectors. One shape is a radiotap TX flag, next to the existing NOACK and
NOSEQNO, that says "no TX status". That is new radiotap semantics and needs radiotap.org coordination [S]. **Do not
include it in the first series.** Measure first.

### 2.7 Receive-side Block Ack (out of scope)

Receive already works: 21.0 MB/s on MT7921 / 7.2.5, and 20.5 (stock) or 25.2 (our build) on RTL8852BE ([D]). OWL
answers the ADDBA request itself. If an RX analogue of §2.1 is wanted later, `ieee80211_manage_rx_ba_offl()` is the
model [V-src]. Not proposed.

---

## 3. Series plan

### 3.1 Order

Each step is independently useful. Steps 1-3 need no new uAPI and can go in parallel.

| Step | Patch(es) | Tree (maintainer, from `MAINTAINERS` in v7.3.9 unless marked) | Replaces |
|---|---|---|---|
| 1 | rtw89: honour `RATE_INJECT` (fixed rate only when radiotap asks; keep it for station-less frames) | rtw (`pkshih/rtw.git`, Ping-Ke Shih) → wireless-next | R2 |
| 2 | rtw89 and mt76 (two patches): no mac80211 BA auto-start for `IEEE80211_TX_CTL_INJECTED` | rtw; mt76 (`nbd168/wireless`, Felix Fietkau) → wireless-next | R4; half of M2 |
| 3 | mt76 connac2: radiotap legacy/HT (then VHT) rates for injected frames, in common code | mt76 → wireless-next | M4, M5 |
| 4 | cfg80211/nl80211: ext feature, SET/DEL TX BA commands, station "user-space BA" flag, uAPI docs | wireless-next (Johannes Berg) | — |
| 5 | mac80211: external TX BA install/teardown, honouring the station flag; mac80211_hwsim advertises it | wireless-next | M1, R3 (with step 6) |
| 6 | hostap `tests/hwsim` test cases and an `iw` patch for manual use (user-space repos, separate review) | hostap, iw | — |
| 7 | Only if step 5 needs driver changes: fixes to `ampdu_action` for stations added by user space on a GO | mt76, rtw | — |
| 8 | Optional, after measurement: the MT792x active-monitor rework (§2.4) | mt76 | — |

Not proposed: M3 (refuted), R1/M1 module parameters and the hard-coded BSSID, §2.6 (unmeasured), and an AWDL iftype.

### 3.2 Test evidence each step needs

- **All steps:** builds with `W=1`, `sparse` and `checkpatch.pl --strict`. Done on the latest wireless-next or driver
  tree, not on a distribution 7.3.
- **Step 1:** an on-air capture showing (a) injected frames with a radiotap rate going out at that rate, unchanged
  from today, and (b) injected QoS data to a station without a rate going out under firmware rate control (station
  dump rates vary, retries fall back). Plus a check that station-less injection (e.g. a deauth from aireplay-ng) still
  uses a low basic rate. Ideally 8852BE and 8852CE, since their descriptor writers differ ([D] HARDWARE §5).
- **Step 2:** before and after, on stock plus the patch, with a peer that ignores ADDBA. Count mac80211 ADDBA requests
  and the queue gaps (our `analyze-trace.py` gap statistics). Show that normal (non-injected) traffic still starts
  sessions.
- **Step 3:** an on-air capture per rate class (legacy, HT MCS 0-15 at 20/40 MHz with SGI, VHT once added), on MT7921
  and MT7922, PCIe and USB if covered. Today we only have the HT build's numbers on 7.2.5 ([D]), and none on USB.
- **Steps 4-5:** mac80211_hwsim tests (`tests/hwsim` in hostap is where wireless-next reviewers expect them):
  1. install a session, then check that injected QoS data to the station carries `IEEE80211_TX_CTL_AMPDU` (visible as
     A-MPDU flags in the hwsim radiotap);
  2. delete it;
  3. check that the station flag makes `ieee80211_start_tx_ba_session()` fail;
  4. bad input: unknown station, TID > 7, buffer size 0 or above the hardware maximum, a driver with
     `TX_AMPDU_SETUP_IN_HW`, no `CAP_NET_ADMIN`.
- **Real-hardware evidence for the cover letter:** OWL using the new command instead of `awdl_ba`, on MT7921 and
  RTL8852BE, on the same kernel, with sessions recorded through `scripts/airdrop-trace.sh`. Plus proof of aggregation
  **on air** (A-MPDU subframes or BlockAck frames in a capture, not a dmesg line, [D] HARDWARE §9a). **None of this
  exists yet.**

### 3.3 Likely reviewer objections, and our answers

| Objection (expected [S]) | Answer |
|---|---|
| "Data through monitor injection plus a hand-made station is a hack; do it as a real interface type." | Agreed long-term (§2.5). The API is iftype-agnostic and is useful for NAN_DATA and IBSS peers with user-space MLME. A precedent for sessions negotiated outside mac80211 exists (`ieee80211_manage_rx_ba_offl`). |
| "User space can lie: it installs a session the peer never agreed to." | Only `CAP_NET_ADMIN` can do that, and only for stations it added itself. The damage is to its own link: the peer drops A-MPDUs it never agreed to. Today's patches are worse, because a spoofed unprotected frame from anyone flips firmware state (M1/R3). |
| "Why not fix mac80211's own ADDBA so it works with this peer?" | AWDL uses a fixed foreign BSSID and slot timing that mac80211 does not know. Putting either into mac80211 is AWDL-specific (alternative B in §2.1), and the one measured attempt at in-kernel negotiation got no answer ([D]). |
| "SSN and sequence-number ownership is undefined for injected frames." | It has to be defined before posting (§2.1 open questions). This is the most likely technical blocker. |
| (rtw89) "What does the 8922A firmware do; and the 8852C `_v1` descriptor?" | Unknown ([D] HARDWARE §5). The proposal uses the driver's existing `ampdu_action` path. Test on more chips first. |
| (mt76) "Put the rate code in connac2 common code; add VHT; USB too." | Planned in step 3. |
| (mt76) "Active monitor was removed on purpose." | We do not ask to restore it (§2.4). |
| "Module parameters / hard-coded OUI-like constants." | None of that goes upstream. |

### 3.4 What we can claim, and what is unmeasured

**Measured, with conditions** ([D]; one iPhone, single runs unless noted, the 417 MB test video):

| Claim | Conditions | Source |
|---|---|---|
| MT7921 send 5.4 → 30.6 MB/s with station entry, OWL-negotiated BA and `awdl_ba` | kernel **7.2.5**, patched `mt7921e` (agg build), borrow mode with active monitor, 149 / 80 MHz, 2026-11-16 | EXPERIMENTS "E-TXAGG complete run" |
| MT7921 receive 21.0 MB/s | 7.2.5, active monitor | README, E-VHT80 |
| RTL8852BE send 0.2 → 5.5 MB/s with only a station entry (stock driver) | 7.3.5, borrow, GO ACKs | E-RTW89 Phase 0 |
| RTL8852BE send 40.5 MB/s, receive 25.2 MB/s with `rtw89-awdl.diff` | 7.3.5, one run each, 2026-11-22 | E-RTW89 F1 |
| mac80211's own ADDBA to the iPhone: no response seen; queue stalls | MT7921, E-TXAGG first build | E-TXAGG live result |
| `awdl_bw` has no effect | MT7921 | E-TXAGG re-run |

**Unmeasured. Do not claim these:**
- any MT7921 result on a kernel ≥ 7.3, including the GO-ACK fallback ([D] DKMS.md, HARDWARE §2);
- whether the DKMS packages work on the radio ("Installation, Secure Boot, reboot and radio operation need separate
  testing", DKMS.md);
- every other chip (MT7922, 8852CE, 8922AE, USB);
- the §2.1 API, which was never written;
- the §2.2 TID-config experiment on stock rtw89;
- the TX-status cost (§2.6);
- the cause of the MT792x "stops RX" report;
- repeatability: most numbers are single runs with one iPhone model and one location each.

---

## 4. Interim strategy (DKMS) and exit criteria

**Now** ([D] DKMS.md): `airdrop-rtw89-dkms` and `airdrop-mt7921-dkms` target 7.3.7-7.3.9, with
`BUILD_EXCLUSIVE_KERNEL`, ABI checks and `awdl_ba` off at boot.

**Interim work, in order [S]:**
1. Rebase `rtw89-awdl.diff` to 7.4: three hunks, including the `rtwtxq->flags` bitmap. Check the
   `ampdu_cmac_tbl` return value at the same time. Extend `BUILD_EXCLUSIVE_KERNEL` only after a build and a radio run
   on 7.4.
2. Drop M3 (`awdl_bw`) from the mt7921 patch.
3. Measure MT7921 on ≥ 7.3 (GO-ACK path). Without it, the MT7921 DKMS package has no measured support claim.
4. Run the stock-rtw89 TID-config experiment (§2.2). If it removes the stalls, the helper can use it on stock kernels.
5. Make the helper detect capabilities rather than modules: prefer `NL80211_EXT_FEATURE_EXT_TX_BA` once it exists,
   fall back to `/sys/module/*/parameters/awdl_ba`, and otherwise send single frames.

**Exit criteria, per package:**

| Package part | Can be dropped for kernel series *N* when |
|---|---|
| rtw89 R2 | Step 1 is in mainline release *N*, and a radio run on *N* shows firmware rate control for rate-less injected QoS data |
| rtw89 R4 | Step 2 (or the station flag from step 4/5) is in *N*, and a run on *N* shows no mac80211 ADDBA requests towards the iPhone |
| rtw89 R1/R3/R5 | Steps 4-5 are in *N*, OWL uses the command, and a run on *N* shows A-MPDUs on air at a send rate comparable to 40.5 MB/s with the same method |
| mt7921 M4/M5 | Step 3 is in *N*, verified on air on MT7921 |
| mt7921 M1/M2/M6 | Steps 4-5 (and 2) are in *N*, with an on-air run on MT7921 |
| **whole DKMS package** | all of the above for that driver are in *N*. `BUILD_EXCLUSIVE_KERNEL` then stops at *N-1*, and the package stays only for older series that distributions still ship |

Backports to stable are unlikely for new uAPI (steps 4-5) [S]. The bug-fix-shaped steps 1-3 could be offered with
`Fixes:` tags, but a plain behaviour change to injection is not obviously stable material. Plan on DKMS for every
series before the merge release.

---

## Appendix: kernel locations checked (v7.3.9)

| Topic | Location |
|---|---|
| Active monitor flag check | `net/wireless/nl80211.c:4934-4960` (`nl80211_parse_mon_options`) |
| MU-MIMO follow address | `net/wireless/nl80211.c:4984-4995`; `include/uapi/linux/nl80211.h:2615-2632`; `net/mac80211/cfg.c:61-90`; `ieee80211_i.h:992-994` |
| Active monitor doc | `include/uapi/linux/nl80211.h:6814-6817` |
| Active monitor in mac80211 | `net/mac80211/cfg.c:95-120`, `:235-250`; `iface.c:1499-1530`; `driver-ops.c:60-70`; `tx.c:1833`, `:4173` |
| MT792x removal | `drivers/net/wireless/mediatek/mt76/mt792x_core.c:823`; `mac80211.c:443-445` |
| mt7921 monitor sniffer | `mt7921/main.c:1425-1427` (not compared with upstream) |
| BA frame building / RX filter | `net/mac80211/ieee80211_i.h:2310-2326`; `rx.c:4601-4620`; `agg-tx.c:60-100`, `:603`, `:636-648`, `:977` |
| RX offload precedent | `net/mac80211/agg-rx.c:506-522` (not compared) |
| Injected TX path | `net/mac80211/tx.c:2427-2445`, `:1229-1250`, `:1285-1321`, `:866-915` |
| mt76 BA auto-start | `mt76_connac_mac.c:1154-1178`; no `RATE_INJECT` anywhere in `mt76/` |
| rtw89 injection, BA, TID config | `rtw89/core.c:1226-1262`, `:1325-1326`, `:3997`, `:4605-4625`, `:4695-4730`, `:6015-6030`, `:7543-7546`; `rtw89/mac80211.c:1569-1585` |
| NAN | `nl80211.h:3912-3915`, `:1377-1417`; `net/mac80211/nan.c:280`, `:675`; `mt792x_core.c:796-805` |
