# Discovery traces

Use the offline tools from the repository root with Python 3.11 or newer. They use only the standard library.
The session directories stay read-only during analysis. Keep the traces and detailed comparison output private.
They can contain addresses, device and file names, signed identity data, and full packet payloads.

## Reproduce the analysis

```sh
S=probe/sessions
python3 -I scripts/discovery-table.py --root "$S" --csv discovery.csv > discovery.md
python3 -I scripts/discovery-table.py --csv - "$S"/20261116-18*
python3 -I scripts/tx-compare.py "$S"/20261116-*mac-3 "$S"/20261116-*nowifi-3
python3 -I scripts/tx-compare.py "$S"/20261116-*bis-careful "$S"/20261116-*act-oldslow
python3 -I scripts/tx-compare.py "$S"/20261111-192203* "$S"/20261116-*mac-3
python3 -I scripts/tx-compare.py "$S"/20261116-*off36-1 "$S"/20261116-*gap-long
```

With no paths, the table uses every directory directly under `probe/sessions`. Pass individual directories to
select sessions. Markdown goes to stdout. `--csv FILE` adds a CSV file, and `--csv -` gives CSV alone.

## Capture a session

```sh
TRACE_DRY_RUN=1 NAME=example DUR=30 scripts/airdrop-trace.sh --mode borrow
```

Dry run prints the launch order without running sudo, the client or any radio command. A live run omits
`TRACE_DRY_RUN=1`. Run as your normal user. Live capture uses sudo for tcpdump and btmon, and the client
authorizes the helper as usual. Borrow mode pauses Wi-Fi. Receive mode accepts all offers. Run only in a
suitable test environment. This change was tested offline only.

* Default output is `probe/sessions/YYYYMMDD-HHMMSS[-NAME]/`. `OUT` can select a new or empty directory.
  `DUR` defaults to 45 seconds from seeing `awdl0` up. Ctrl-C stops early. `AIRDROP` selects a binary.
  Extra arguments pass through. Use `send` or `find` as the first argument for those modes.
  `BLESCAN=0` disables the script's bluetoothctl scan. The client may still scan.
* The helper creates `awdlmon` and optionally `awdlact`. OWL creates `awdl0`. To cover that interval, a
  full-length tcpdump on Linux `any` starts **before the client**. It needs Linux cooked v2 (SLL2).
  The filter excludes existing non-AWDL interface indices and keeps radiotap and link-local or local multicast
  IPv6. Other newly created interfaces can also match during startup. A missing `listening on` message
  or an early exit aborts the launch after at most ten seconds. Already-up AWDL captures use the same barrier.
* As each monitor comes up, two native tcpdumps start, one for all frames and one for outgoing frames.
  The script reports each listener. `air.pcap` is the plain monitor. `air-awdlact.pcap` is optional.
  The helper's OWL `-i` line selects `tx-awdlmon.pcap` or `tx-awdlact.pcap` for `tx.pcap`.
  That covers the plain-monitor fallback. `awdl0.pcap` holds Ethernet frames on the tap. All use `-s 0`.
* The startup capture stays active until the native captures report listening, including TX on the selected
  interface. On shutdown, each native capture gets only earlier records from the matching SLL2 ifindex,
  restricted to outgoing packets for TX. The script keeps `startup.pcap` for inspection. SLL2 omits Ethernet
  destinations, so the early tap prefix reconstructs those from multicast or EUI-64 IPv6 destinations.
  Unsupported layouts are skipped and reported. Kernel/driver support for preserving radiotap in cooked
  captures needs a hardware check. Inspect prefixes, drops and the first frames before trusting a live run.
  TX shows what reached the capture point. It cannot prove when a frame aired or that a peer heard it.
* `meta.jsonl` stores a Unix `wall` timestamp and a `monotonic` timestamp in seconds per event.
  It records kernel, loaded driver/module and srcversion, the Block Ack parameter `awdl_ba`, `iw dev` and
  `iw phy` snapshots, client command, helper arguments and OWL command. Unavailable sysfs or /proc fields
  can be null. `owl_start`, `visible`, and each incoming HTTP `request` (method and path, including
  repeated uploads) are timestamped on reading the verbose line. These are observation times.
  For send/find the client writes request dumps for Discover and Ask and only a reply dump for Upload.
  `request_dump` and `reply_dump` record detection time and file mtime (`dump_wall`).
  `capture_stop.dropped_by_kernel` comes from each tcpdump stderr log. Null means missing statistics.
  `prefix` records added/skipped counts. Warnings also go to stderr.
* The normal client log, OWL log, interface snapshot, Wi-Fi events, BLE snoop and dump directory remain.
  `trace-session.py` owns process lifetimes, barriers and timestamps. `discovery_trace.py` keeps packet
  reading, peer choice and TX deduplication consistent across tools without requiring capture privileges.

## Reading the table

A dash in Markdown or empty CSV field means unavailable or unobserved. Zero is an observed count.
Each directory contributes one row, including failed bring-up, send/find and non-client diagnostics.

| Columns | Meaning |
|---|---|
| `session`, `mode` | Directory and client role inferred from logs or request dumps. |
| `outcome`, `reason` | `transferred` has a logged completion. `discovered` has a Discover or Ask request (reply dump for send/find) without logged completion. Both count as discovery success. `failed` gives the last observable stage. `n/a` lacks client evidence. A stage alone cannot establish cause. |
| `initial` | First target action's channel sequence. More than four slots on 149 takes precedence. Otherwise the most frequent channel outside 0, 6 and 149 gives the inferred joined channel. Four 149 slots give `4-slot`, repeated infrastructure slots give `full`, one gives `light`. The 6/0/149 form is `idle`. Other or missing forms stay separate. This is a schedule proxy for association. |
| `afp_tu`, `periods_tu` | Initial and all distinct advertised action-frame periods, from sync TLV 0x04 bytes 7–8, in 1.024 ms time units. |
| `peers`, `multi` | Distinct non-local AWDL action transmitters and whether more than one was heard. Target selection prefers the first Discover/Ask source's EUI-64, then an iOS device, then unicast activity toward us and action count. Multiple peers make attribution uncertain. |
| `multicast` | At least one IPv6 multicast frame from the selected peer on the tap, including queries. |
| `tx_actions`, `tx_source` | Observed local actions and capture used. Zero in a mixed capture can mean that the monitor missed all local actions. |
| `owl_unix`, `clock` | OWL launch in Unix seconds. `helper` uses metadata. `estimate` uses the earliest air, tap or TX packet minus 1.5 s for legacy sessions. |
| `ble_unix`, `ble_s` | First inbound LE advertising report containing the Apple type-0x05 marker, absolute and relative to OWL. The advert can come from a different device or an already-open share sheet. |
| `awdl_s`, `tu440_s`, `adapt_s` | First target action, first 440 TU action and first sequence with more than four 149 slots. Each is in seconds from OWL, even for a late first observation. |
| `mdns_s`, `our_mdns_s` | First target and local mDNS responses with answers on the tap, in seconds from OWL. |
| `syn_s`, `our_syn_s` | First incoming and outgoing TCP SYN without ACK between the pair, in seconds from OWL. |
| `answered`, `pings` | Matched ICMPv6 echo replies and outgoing requests. Each identifier and sequence can be answered once per request. |
| `visible_s`, `request_s` | First “Visible as” and incoming Discover/Ask markers in seconds from OWL. These require metadata. |
| `from_visible_s`, `from_ble_s` | Seconds to that request from visibility and first BLE advert respectively. |

The readers support classic pcap, radiotap AWDL actions, ordinary IPv6 on Ethernet, and BlueZ monitor/H4
btsnoop. They skip incomplete TLVs and do not walk IPv6 extension headers for transport decoding. Legacy
400-byte snapshots may truncate data. The old script waited 1.5 s after noticing the tap and then started
tcpdump. Silence, polling and setup add unknown time. In particular, the estimated BLE offsets for November
11 at 16:41:22 and 19:22:03 are −9.088 and −8.657 s. The roughly −12 s values in the earlier analysis are
not reproducible with this origin. The original OWL launch instant cannot be recovered to milliseconds.

## Comparing transmissions

`tx-compare.py` labels the two directories A and B. `=` means the reported values match and `!` marks
a difference or missing evidence. It prefers `tx.pcap` and falls back to local frames in `air.pcap` using
the address from `iface.txt` or `owl.log`. RTL loopback and TX status can differ in radiotap and 802.11
duration and sequence control. The mixed-capture reader matches frame control, addresses and body within
50 ms (up to 8,192 recent frames). This retains the AWDL timestamp or data sequence. Identical retries can
also collapse. The November 30 20:29:23 capture has 1,450 local action observations and 725 after matching.

* Rates use the span of observed local AWDL traffic. Gaps are milliseconds. The PSF/MIF split is by
  action subtype. Sequence runs show start time from the first local action, count, sync master and slots.
  Slot histograms project the latest peer sync for at most one sequence. `?` means insufficient evidence.
* Per subtype, TLV order is printed as hex tag/decimal byte length. Distinct values include changing
  counters. Use `--raw` to expand sync timing bytes. A changed counter or address is expected across runs.
* The wireless and tap mDNS reports are separate. They include section counts and record order, decoded
  values, compression pointers, and gaps across responses. The early service rate uses intervals between
  AirDrop PTR responses during the first five seconds from the first such response. It excludes AAAA-only
  answers. OWL can queue packets into bursts, so tap and monitor rates can differ.

### Results on the recorded sessions

| Pair | Findings |
|---|---|
| mac-3 / nowifi-3 | Both tap traces start at 3.32 PTR responses/s with uncompressed PTR plus SRV, TXT and AAAA additional records, flags 139. mac-3 shows 289 actions at 24.23/s, 36.7% PSF. It starts with 33 two-slot frames and widens. nowifi-3 has no TX pcap and no local actions on the monitor, so an action comparison is unavailable. |
| bis-careful / act-oldslow | 24.13 / 24.15 actions/s and 36.9% / 36.7% PSF. Only bis-careful has MIF VHT TLV 0x11. Its first 50 actions have two 149 slots, then 118 have eleven. All 482 act-oldslow actions have two. Both tap PTR rates are 3.32/s with flags 139. |
| November 11 19:22:03 / November 16 mac-3 | Python has five compressed answers (PTR, SRV, TXT, AAAA, NSEC), 10.07 PTR responses/s. Rust has one PTR answer and three uncompressed additional records, 3.32/s. Both advertise flags 139. Four other Rust responses answer AAAA with two additionals. The Python capture lacks local action evidence. |
| off36-1 / gap-long | off36-1 starts with nine self-master actions advertising all 16 slots on 149, then follows a peer. gap-long has 106 four-slot and 618 two-slot actions. |

## Session counts

* November 16 has **9 discoveries and 13 failures in 22 receive sessions**. Failures show only 110 TU,
  no SYN, no 440 TU and 0/116 echoes answered. Seven receive peer multicast (`e57a`, `e57-control`,
  `e57b`, `e57c`, `gap-long`, `off36-1`, `mac-1`). Successes have 34/35 echoes answered.
* November 30 RTL has **10/11 discoveries**, including **5/6** starting with at most four 149 slots.
  The first target action at 20:29:23 comes late but shows the two-slot joined-36 form. That session succeeded.
* Across November 11, 12 and 16, joined-36 has **3/14** discoveries and idle **8/13**. The earlier 8/12
  excluded `184526-utm-hang`. Keep it as an idle failure with 0/9 replies. The injection warning alone
  is unreliable (commit `6de25e9`). Joined-40 sessions remain separate.
* November 11 `192203` reached Ask and reset during transfer without 440 TU or widening.
  November 12 `175426` has 6/6 replies and no SYN, consistent with an application-level discovery failure.
  `222213` has two peers. The table follows the requester for its schedule and traffic.

## All recorded directories

Generated with the first table command above. The 130 rows cover 83 receive, 36 send, three find and
eight directories without client evidence. The estimates and missing markers above apply throughout.

| session | mode | outcome | reason | initial | afp_tu | periods_tu | peers | multi | multicast | tx_actions | tx_source | owl_unix | clock | ble_s | awdl_s | mdns_s | our_mdns_s | syn_s | our_syn_s | tu440_s | adapt_s | answered | pings | visible_s | request_s | from_visible_s | from_ble_s | ble_unix |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20261102-234351-link | receive | transferred | - | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1793655834.084 | estimate | - | 48.071 | - | 2.272 | 54.372 | - | - | - | 0 | 0 | - | - | - | - | - |
| 20261102-234914-link2 | receive | transferred | - | joined-36 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793656157.512 | estimate | - | 2.933 | - | 3.239 | 3.868 | - | 18.517 | 17.713 | 0 | 0 | - | - | - | - | - |
| 20261103-000125-link3 | receive | discovered | no transfer recorded | joined-36 4-slot | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1793656893.755 | estimate | -6.392 | 13.498 | - | 2.257 | 43.565 | - | - | 44.322 | 0 | 0 | - | - | - | - | 1793656887.362 |
| 20261103-000923-link3b | receive | transferred | - | joined-36 4-slot | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793657367.338 | estimate | 4.722 | 15.929 | - | 2.335 | 93.119 | - | 94.008 | 94.008 | 0 | 0 | - | - | - | - | 1793657372.059 |
| 20261103-001137-contact | receive | transferred | - | joined-36 light | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793657500.022 | estimate | 29.601 | 2.340 | - | 2.476 | 29.115 | - | 47.304 | 29.597 | 0 | 0 | - | - | - | - | 1793657529.623 |
| 20261103-001303-photos3 | receive | failed | no SYN | joined-36 light | 110 | 110 | 1 | no | no | - | - | 1793657586.222 | estimate | 1.551 | 20.423 | - | 2.731 | - | - | - | - | 0 | 0 | - | - | - | - | 1793657587.773 |
| 20261103-001355-photos3 | receive | transferred | - | joined-36 light | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793657639.318 | estimate | -3.588 | 1.948 | - | 2.466 | 4.003 | - | 4.946 | 4.946 | 0 | 0 | - | - | - | - | 1793657635.731 |
| 20261103-001450-video | receive | failed | no SYN | joined-36 light | 110 | 110 | 1 | no | no | - | - | 1793657692.801 | estimate | 0.846 | 9.165 | - | 2.013 | - | - | - | - | 0 | 0 | - | - | - | - | 1793657693.647 |
| 20261103-001513-video | receive | discovered | transfer reset | joined-36 full | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793657717.190 | estimate | -3.851 | 1.544 | - | 2.597 | 3.029 | - | 3.500 | 3.500 | 0 | 0 | - | - | - | - | 1793657713.338 |
| 20261103-001657-tlsprobe | receive | discovered | no transfer recorded | joined-36 light | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793657819.097 | estimate | 0.755 | 9.035 | - | 2.095 | 15.305 | - | 16.233 | 16.233 | 0 | 0 | - | - | - | - | 1793657819.852 |
| 20261103-011710-go-receive | receive | failed | bring-up failed | joined-36 full | 110 | 110 | 1 | no | yes | - | - | 1793661515.478 | estimate | - | 1.539 | - | 2.248 | - | - | - | - | 0 | 0 | - | - | - | - | - |
| 20261103-011827-go-receive | receive | failed | no SYN | joined-36 full | 110 | 110 | 1 | no | yes | - | - | 1793661515.290 | estimate | -0.934 | 1.727 | - | 2.436 | - | - | - | - | 0 | 0 | - | - | - | - | 1793661514.356 |
| 20261103-134219-e0-find | find | failed | no devices | unseen | - | - | 0 | no | - | - | - | 1793706143.108 | estimate | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261103-135211-e0-3b | receive | failed | no peer action seen | unseen | - | - | 0 | no | - | - | - | 1793706737.416 | estimate | - | - | - | 2.136 | - | - | - | - | - | - | - | - | - | - | - |
| 20261103-135550-e0-3b2 | receive | failed | no peer action seen | unseen | - | - | 0 | no | - | - | - | 1793706962.525 | estimate | 8.374 | - | - | 2.504 | - | - | - | - | - | - | - | - | - | - | 1793706970.899 |
| 20261104-174509-e07b | find | failed | no devices | joined-36 full | 110 | 110 | 1 | no | yes | - | - | 1793807123.285 | estimate | - | 1.553 | 2.890 | - | - | 1.678 | - | - | 0 | 11 | - | - | - | - | - |
| 20261104-175015-e07b2 | find | failed | no devices | idle | 110 | 110 | 1 | no | yes | - | - | 1793807446.379 | estimate | - | 1.501 | 2.312 | - | - | 2.246 | - | - | 0 | 11 | - | - | - | - | - |
| 20261104-175321-e011 | receive | failed | no ping reply or SYN | idle | 110 | 110/440 | 1 | no | yes | - | - | 1793807609.418 | estimate | 6.800 | 1.500 | 2.786 | 2.579 | - | - | 14.357 | 14.357 | 0 | 22 | - | - | - | - | 1793807616.218 |
| 20261104-175704-e011b | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1793807831.595 | estimate | 4.794 | 1.737 | 3.142 | 2.799 | - | - | - | - | 0 | 18 | - | - | - | - | 1793807836.389 |
| 20261104-215345-e011c | receive | discovered | transfer reset | joined-40 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793822033.019 | estimate | 76.032 | 1.553 | 15.111 | 2.844 | 75.709 | - | 76.319 | 5.158 | 27 | 31 | - | - | - | - | 1793822109.051 |
| 20261104-215922-e011d | receive | failed | SYN but no request | joined-40 full | 110 | 110/440 | 5 | yes | no | 0 | air.pcap | 1793822371.832 | estimate | -0.262 | 1.500 | - | 2.116 | 5.025 | - | 5.567 | 3.636 | 26 | 28 | - | - | - | - | 1793822371.570 |
| 20261104-220125-e011d | receive | transferred | - | >4 on 149 | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1793822492.337 | estimate | 12.616 | 1.502 | 5.346 | 1.814 | 12.718 | - | 13.667 | 1.502 | 4 | 7 | - | - | - | - | 1793822504.953 |
| 20261104-220230-e011d | receive | discovered | transfer reset | >4 on 149 | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1793822557.671 | estimate | -6.784 | 1.513 | 62.766 | 2.061 | 5.078 | - | 6.018 | 1.513 | 27 | 30 | - | - | - | - | 1793822550.887 |
| 20261104-220619-e011e | receive | discovered | transfer reset | >4 on 149 | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1793822786.951 | estimate | -2.961 | 1.573 | - | 2.905 | 6.203 | - | 6.753 | 1.573 | 12 | 13 | - | - | - | - | 1793822783.991 |
| 20261104-221204-e011e | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793823131.343 | estimate | -1.911 | 1.752 | - | 2.030 | 4.444 | - | 6.032 | 1.752 | 4 | 6 | - | - | - | - | 1793823129.433 |
| 20261104-221324-e011e | receive | transferred | - | idle | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793823214.353 | estimate | -9.757 | 1.579 | - | 2.828 | 3.967 | - | 4.505 | 4.505 | 10 | 14 | - | - | - | - | 1793823204.597 |
| 20261104-221938-e011g | receive | discovered | transfer reset | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793823586.541 | estimate | 4.457 | 2.773 | - | 3.113 | 7.540 | - | 8.033 | 2.773 | 11 | 12 | - | - | - | - | 1793823590.998 |
| 20261104-223050-e011h | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793824264.339 | estimate | -0.591 | 1.685 | - | 2.815 | 3.627 | - | 4.256 | 1.685 | 15 | 15 | - | - | - | - | 1793824263.748 |
| 20261104-223904-e011i | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | no | 0 | air.pcap | 1793824761.199 | estimate | -1.148 | 1.500 | - | 2.556 | 17.595 | - | 18.146 | 1.500 | 13 | 15 | - | - | - | - | 1793824760.050 |
| 20261104-230218-e210a | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793826149.039 | estimate | 4.576 | 1.500 | - | 2.593 | 5.749 | - | 6.210 | 1.500 | 10 | 10 | - | - | - | - | 1793826153.615 |
| 20261105-010230-rx | receive | failed | no peer action seen | unseen | - | - | 0 | no | - | - | - | 1793833352.449 | estimate | 10.578 | - | - | 2.285 | - | - | - | - | - | - | - | - | - | - | 1793833363.026 |
| 20261105-010303-e210a | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793833398.573 | estimate | -14.966 | 2.841 | - | 2.113 | 3.325 | - | 3.951 | 3.951 | 21 | 24 | - | - | - | - | 1793833383.607 |
| 20261105-011607-e210a | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793834193.847 | estimate | 8.451 | 7.654 | - | 1.839 | 10.645 | - | 11.267 | 7.654 | 6 | 6 | - | - | - | - | 1793834202.298 |
| 20261105-102119-e210a | receive | transferred | - | joined-36 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793866896.462 | estimate | 19.678 | 2.098 | - | 2.117 | 19.139 | - | 29.183 | 6.237 | 22 | 26 | - | - | - | - | 1793866916.140 |
| 20261105-102635-e210a | - | n/a | no client log | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261105-102814-send1 | send | transferred | - | joined-36 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1793867309.919 | estimate | -14.288 | 2.139 | 2.126 | - | - | 1.612 | 9.465 | 3.119 | 11 | 11 | - | - | - | - | 1793867295.631 |
| 20261105-115318-send1 | send | failed | no Discover reply | idle | 110 | 110 | 2 | yes | yes | 0 | air.pcap | 1793872409.267 | estimate | - | 2.480 | 2.477 | - | - | 1.501 | - | - | 0 | 5 | - | - | - | - | - |
| 20261105-115401-send1 | send | failed | client exception | idle | 110 | 110 | 2 | yes | yes | 0 | air.pcap | 1793872447.991 | estimate | - | 2.021 | 11.987 | - | - | 2.144 | - | - | 0 | 10 | - | - | - | - | - |
| 20261105-115526-e210a | receive | transferred | - | >4 on 149 | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1793872533.379 | estimate | 0.388 | 1.581 | - | 2.350 | 3.621 | - | 15.137 | 1.581 | 8 | 8 | - | - | - | - | 1793872533.768 |
| 20261105-115624-send1 | send | transferred | - | >4 on 149 | 110 | 110/440 | 4 | yes | yes | 0 | air.pcap | 1793872592.957 | estimate | - | 1.697 | 2.745 | - | - | 2.746 | 9.433 | 1.697 | 10 | 10 | - | - | - | - | - |
| 20261108-121108-send-bbr | send | failed | no Discover reply | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794132677.267 | estimate | - | 1.508 | 31.920 | - | - | 1.500 | - | - | 0 | 12 | - | - | - | - | - |
| 20261108-121220-send-bbr | send | failed | no Discover reply | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794132755.629 | estimate | - | 2.334 | 9.155 | - | - | 2.114 | - | - | 0 | 5 | - | - | - | - | - |
| 20261108-121426-send-nobbr | send | transferred | - | joined-36 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794132879.407 | estimate | - | 1.526 | 3.663 | - | - | 2.047 | 7.728 | 1.975 | 13 | 14 | - | - | - | - | - |
| 20261108-121637-send-bbr2 | send | failed | no matching device | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794133013.667 | estimate | - | 1.901 | 9.225 | - | - | 2.188 | - | - | 0 | 15 | - | - | - | - | - |
| 20261108-124450-send-bbr3 | send | transferred | - | joined-36 light | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794134707.795 | estimate | - | 1.976 | 2.505 | - | - | 2.507 | 10.259 | 2.448 | 11 | 12 | - | - | - | - | - |
| 20261108-124748-send-ratefix | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794134877.267 | estimate | - | 1.513 | 2.559 | - | - | 1.515 | 8.788 | 1.513 | 6 | 7 | - | - | - | - | - |
| 20261111-162712-send-r24 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794407241.814 | estimate | - | 2.445 | 2.420 | - | - | 1.886 | 7.091 | 2.445 | 4 | 4 | - | - | - | - | - |
| 20261111-162823-send-r54 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794407310.643 | estimate | - | 1.707 | 3.411 | - | - | 1.501 | 7.798 | 1.707 | 3 | 3 | - | - | - | - | - |
| 20261111-162904-rx-ampdu | receive | failed | wrong channel | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261111-162934-rx-ampdu | receive | failed | wrong channel | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | 1794407382.339 |
| 20261111-163048-rx-ampdu | receive | transferred | - | >4 on 149 | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1794407455.816 | estimate | 5.784 | 5.431 | 6.945 | 2.000 | 7.150 | - | 17.045 | 5.431 | 10 | 11 | - | - | - | - | 1794407461.600 |
| 20261111-164122-rx-p16 | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794408099.636 | estimate | -9.088 | 1.651 | - | 2.731 | 4.249 | - | 4.746 | 4.746 | 14 | 14 | - | - | - | - | 1794408090.548 |
| 20261111-192142-rx-nowifi | receive | failed | no air capture or request | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | 1794417709.373 |
| 20261111-192203-rx-nowifi | receive | discovered | transfer reset | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794417732.333 | estimate | -8.657 | 1.878 | - | 1.500 | 3.928 | - | - | - | 17 | 21 | - | - | - | - | 1794417723.676 |
| 20261111-192338-rx-nowifi | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794417825.494 | estimate | -6.206 | 1.500 | - | 1.599 | - | - | - | - | 0 | 4 | - | - | - | - | 1794417819.289 |
| 20261111-192428-rx-nowifi | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794417876.513 | estimate | -6.275 | 1.823 | - | 1.510 | - | - | - | - | 0 | 8 | - | - | - | - | 1794417870.238 |
| 20261111-192517-send-54 | send | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794417924.000 | estimate | - | 2.050 | 5.718 | - | - | 2.706 | 8.810 | 4.155 | 14 | 15 | - | - | - | - | - |
| 20261111-192644-send-mcs7 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794418012.101 | estimate | - | 2.625 | 3.642 | - | - | 1.719 | 7.726 | 2.625 | 16 | 16 | - | - | - | - | - |
| 20261111-192803-send-mcs15 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794418090.777 | estimate | - | 1.500 | 1.902 | - | - | 1.700 | 7.100 | 1.500 | 9 | 9 | - | - | - | - | - |
| 20261112-003832-send-guard | send | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794436720.943 | estimate | - | 1.597 | 3.053 | - | - | 2.993 | 6.789 | 2.078 | 6 | 6 | - | - | - | - | - |
| 20261112-003918-rx-guard | receive | failed | application: echo OK, no SYN | >4 on 149 | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794436765.601 | estimate | - | 1.825 | 12.977 | 1.556 | - | - | - | 1.825 | 29 | 31 | - | - | - | - | - |
| 20261112-005411-send-hold | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794437658.560 | estimate | - | 1.504 | 2.154 | - | - | 4.570 | 8.397 | 1.504 | 5 | 5 | - | - | - | - | - |
| 20261112-005449-rx-guard2 | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794437702.406 | estimate | 9.095 | 1.851 | - | 1.500 | 9.734 | - | 19.538 | 8.042 | 11 | 13 | - | - | - | - | 1794437711.501 |
| 20261112-175426-e57a | receive | failed | application: echo OK, no SYN | >4 on 149 | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794498874.569 | estimate | 2.828 | 1.690 | - | 1.500 | - | - | - | 1.690 | 6 | 6 | - | - | - | - | 1794498877.396 |
| 20261112-184526-utm-hang | receive | failed | no ping reply or SYN | idle | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794501934.142 | estimate | -6.920 | 1.975 | - | 1.500 | - | - | - | - | 0 | 9 | - | - | - | - | 1794501927.222 |
| 20261112-184720-rx-guard | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794502049.124 | estimate | -8.657 | 1.802 | - | 1.500 | 2.821 | - | 3.315 | 3.315 | 5 | 5 | - | - | - | - | 1794502040.467 |
| 20261112-222213-rx-guard | receive | transferred | - | joined-40 full | 110 | 110/440 | 2 | yes | yes | 0 | air.pcap | 1794514944.533 | estimate | 26.025 | 34.504 | 35.820 | 1.500 | 54.232 | - | 35.038 | 35.038 | 14 | 15 | - | - | - | - | 1794514970.558 |
| 20261112-225237-other-iphone | receive | discovered | transfer reset | joined-40 full | 110 | 110 | 2 | yes | no | 0 | air.pcap | 1794516768.248 | estimate | 4.256 | 2.704 | - | 1.548 | 7.969 | - | - | - | 9 | 11 | - | - | - | - | 1794516772.503 |
| 20261113-222500-rust-send | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794601507.143 | estimate | -0.484 | 1.558 | 2.158 | - | - | 2.158 | 2.546 | 1.558 | 9 | 9 | - | - | - | - | 1794601506.659 |
| 20261114-225836-rx-base | receive | transferred | - | joined-11 4-slot | 220 | 110/220/440 | 2 | yes | yes | 0 | air.pcap | 1794689919.599 | estimate | 4.197 | 1.500 | 6.938 | 1.533 | 4.424 | - | 4.854 | 4.397 | 18 | 18 | - | - | - | - | 1794689923.795 |
| 20261114-230004-rx-vht80 | receive | transferred | - | joined-11 light | 220 | 110/220/440 | 2 | yes | yes | 0 | air.pcap | 1794690005.807 | estimate | 5.908 | 1.612 | - | 1.525 | 5.773 | - | 6.272 | 5.730 | 12 | 12 | - | - | - | - | 1794690011.716 |
| 20261116-091346-send-base | send | failed | authorization denied | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | 1794813241.602 |
| 20261116-091446-send-base | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794813291.330 | estimate | - | 1.785 | 2.429 | - | - | 2.094 | 2.833 | 1.785 | 3 | 3 | - | - | - | - | - |
| 20261116-091621-send-base | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794813386.120 | estimate | - | 1.500 | 2.019 | - | - | - | 1.957 | 1.500 | 25 | 25 | - | - | - | - | - |
| 20261116-091804-send-agg | send | failed | connection refused | >4 on 149 | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794813491.745 | estimate | - | 1.500 | 2.094 | - | - | 2.126 | - | 1.500 | 6 | 6 | - | - | - | - | - |
| 20261116-091840-send-agg | send | discovered | no transfer recorded | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794813522.684 | estimate | - | 1.500 | 1.565 | - | - | 1.524 | 5.121 | 1.500 | 14 | 24 | - | - | - | - | - |
| 20261116-095118-ba-probe | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794815489.602 | estimate | - | 1.500 | 4.065 | 2.383 | - | 7.024 | 8.261 | 1.500 | 9 | 9 | - | - | - | - | - |
| 20261116-100233-send-agg2 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794816160.092 | estimate | - | 1.500 | 1.555 | - | - | 1.560 | 1.960 | 1.500 | 14 | 14 | - | - | - | - | - |
| 20261116-100935-send-agg-bw80 | send | discovered | no transfer recorded | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794816578.530 | estimate | - | 1.500 | 16.999 | - | - | 2.308 | 19.042 | 17.471 | 33 | 37 | - | - | - | - | - |
| 20261116-103839-send-agg-bw80 | send | failed | no Discover reply | idle | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794818322.564 | estimate | - | 36.502 | - | - | - | 37.549 | - | - | 0 | 1 | - | - | - | - | - |
| 20261116-103936-send-agg-bw80 | send | failed | connection refused | idle | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794818380.049 | estimate | - | 1.546 | - | - | - | 5.538 | - | - | 10 | 10 | - | - | - | - | - |
| 20261116-104023-send-agg-bw80 | send | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794818427.793 | estimate | - | 1.533 | 27.209 | - | - | 6.146 | 26.617 | 26.617 | 24 | 24 | - | - | - | - | - |
| 20261116-104623-send-agg-bcn | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794818785.184 | estimate | - | 1.500 | 1.969 | - | - | 2.243 | 2.948 | 1.500 | 5 | 5 | - | - | - | - | - |
| 20261116-104701-send-agg-bcn | send | discovered | upload interrupted | >4 on 149 | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794818829.821 | estimate | - | 1.500 | - | - | - | 1.894 | - | 1.500 | 5 | 6 | - | - | - | - | - |
| 20261116-110005-send-agg-bcn2 | send | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794819610.977 | estimate | - | 1.506 | 1.501 | - | - | 1.861 | 2.546 | 1.506 | 5 | 5 | - | - | - | - | - |
| 20261116-170843-e57a | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794841727.520 | estimate | 2.767 | 1.519 | 25.108 | 1.500 | - | - | - | - | 0 | 8 | - | - | - | - | 1794841730.287 |
| 20261116-171140-e57-control | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794841901.752 | estimate | 2.642 | 1.778 | 3.355 | 1.500 | - | - | - | - | 0 | 15 | - | - | - | - | 1794841904.393 |
| 20261116-171252-e57b | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794841974.169 | estimate | -0.563 | 1.722 | - | 1.500 | - | - | - | - | 0 | 15 | - | - | - | - | 1794841973.606 |
| 20261116-172521-e57-control2 | receive | transferred | - | joined-36 4-slot | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794842724.020 | estimate | 3.695 | 1.505 | 1.500 | 1.520 | 3.771 | - | 4.053 | 4.053 | 3 | 3 | - | - | - | - | 1794842727.715 |
| 20261116-172542-e57c | receive | failed | no ping reply or SYN | joined-36 light | 110 | 110 | 1 | no | yes | 0 | air.pcap | 1794842743.646 | estimate | -1.056 | 1.796 | - | 1.500 | - | - | - | - | 0 | 15 | - | - | - | - | 1794842742.589 |
| 20261116-173014-nowifi-1 | receive | transferred | - | joined-36 full | 110 | 110/440 | 1 | no | yes | 0 | air.pcap | 1794843015.917 | estimate | 1.037 | 1.647 | - | 1.500 | 2.660 | - | 3.139 | 3.139 | 2 | 2 | - | - | - | - | 1794843016.953 |
| 20261116-173029-nowifi-2 | receive | failed | no ping reply or SYN | joined-36 light | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794843030.912 | estimate | -1.052 | 1.844 | - | 1.500 | - | - | - | - | 0 | 8 | - | - | - | - | 1794843029.860 |
| 20261116-173106-nowifi-3 | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | no | 0 | air.pcap | 1794843067.437 | estimate | 0.246 | 1.500 | - | 1.576 | - | - | - | - | 0 | 8 | - | - | - | - | 1794843067.684 |
| 20261116-173503-gap-long | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 724 | tx.pcap | 1794843304.527 | estimate | 1.878 | 1.693 | 6.407 | 1.582 | - | - | - | - | 0 | 8 | - | - | - | - | 1794843306.405 |
| 20261116-173541-gap-short | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | no | 724 | tx.pcap | 1794843342.866 | estimate | 0.473 | 1.628 | - | 1.618 | - | - | - | - | 0 | 8 | - | - | - | - | 1794843343.339 |
| 20261116-173853-off36-1 | receive | failed | no ping reply or SYN | joined-36 full | 110 | 110 | 1 | no | yes | 459 | tx.pcap | 1794843534.761 | estimate | 2.407 | 1.529 | 3.099 | 1.566 | - | - | - | - | 0 | 5 | - | - | - | - | 1794843537.168 |
| 20261116-180019-mac-1 | receive | failed | no ping reply or SYN | idle | 110 | 110 | 1 | no | yes | 723 | tx.pcap | 1794844822.148 | estimate | -0.977 | 1.882 | - | 1.568 | - | - | - | - | 0 | 8 | - | - | - | - | 1794844821.171 |
| 20261116-180101-mac-2 | receive | failed | no ping reply or SYN | idle | 110 | 110 | 1 | no | no | 724 | tx.pcap | 1794844862.519 | estimate | 0.241 | 1.897 | - | 1.585 | - | - | - | - | 0 | 8 | - | - | - | - | 1794844862.761 |
| 20261116-180155-mac-3 | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 289 | tx.pcap | 1794844916.718 | estimate | 0.423 | 1.686 | - | 1.614 | 2.712 | - | 3.187 | 2.664 | 4 | 4 | - | - | - | - | 1794844917.141 |
| 20261116-180824-bis-base | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 266 | tx.pcap | 1794845306.155 | estimate | 1.886 | 1.768 | - | 1.546 | 1.865 | - | 2.228 | 1.768 | 2 | 3 | - | - | - | - | 1794845308.041 |
| 20261116-180844-bis-ht40 | receive | failed | no ping reply or SYN | idle | 110 | 110 | 1 | no | no | 482 | tx.pcap | 1794845326.277 | estimate | -1.565 | 1.625 | - | 1.522 | - | - | - | - | 0 | 5 | - | - | - | - | 1794845324.712 |
| 20261116-180916-bis-careful | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 168 | tx.pcap | 1794845361.090 | estimate | -2.868 | 2.456 | - | 1.596 | 1.913 | - | 3.460 | 3.460 | 2 | 2 | - | - | - | - | 1794845358.222 |
| 20261116-181127-act-base | receive | transferred | - | >4 on 149 | 440 | 440 | 1 | no | yes | 73 | tx.pcap | 1794845488.987 | estimate | -0.691 | 1.500 | - | 1.737 | 1.812 | - | 1.500 | 1.500 | 1 | 1 | - | - | - | - | 1794845488.296 |
| 20261116-181139-act-r54 | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 95 | tx.pcap | 1794845500.408 | estimate | -0.510 | 1.550 | - | 1.573 | 2.582 | - | 3.074 | 3.074 | 1 | 1 | - | - | - | - | 1794845499.898 |
| 20261116-181152-act-old | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 144 | tx.pcap | 1794845513.646 | estimate | -0.924 | 1.952 | - | 1.541 | 3.500 | - | 3.980 | 3.980 | 2 | 2 | - | - | - | - | 1794845512.723 |
| 20261116-181210-act-oldslow | receive | failed | no ping reply or SYN | idle | 110 | 110 | 1 | no | no | 482 | tx.pcap | 1794845535.438 | estimate | -3.550 | 1.644 | - | 1.668 | - | - | - | - | 0 | 5 | - | - | - | - | 1794845531.888 |
| 20261116-181430-long | receive | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 1354 | tx.pcap | 1794845672.179 | estimate | 3.377 | 1.748 | - | 1.650 | 3.825 | - | 4.244 | 3.334 | 17 | 17 | - | - | - | - | 1794845675.556 |
| 20261122-104635-rtw-send | send | discovered | no transfer recorded | >4 on 149 | 110 | 110/440 | 1 | no | yes | 1436 | air.pcap | 1795337196.614 | estimate | - | 1.830 | 2.479 | - | - | 1.978 | 2.404 | 1.830 | 18 | 18 | - | - | - | - | - |
| 20261122-112732-p0-A | - | n/a | no client log | no sequence | - | - | 1 | no | - | 1880 | air.pcap | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261122-112824-p0-B | - | n/a | no client log | no sequence | - | - | 1 | no | - | 1774 | air.pcap | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261122-112925-p0-C | - | n/a | no client log | no sequence | - | - | 1 | no | - | 1874 | air.pcap | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261122-114036-p0-C | - | n/a | no client log | no sequence | - | - | 1 | no | - | 1768 | air.pcap | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261130-202923-rx-exp3 | receive | transferred | - | joined-36 full | 110 | 110 | 1 | no | yes | 725 | air.pcap | 1796063365.026 | estimate | 15.382 | 13.484 | - | 1.725 | 15.553 | - | - | 16.027 | 6 | 6 | - | - | - | - | 1796063380.409 |
| 20261130-203005-rx-exp7 | receive | transferred | - | >4 on 149 | 110 | 110 | 1 | no | yes | 169 | air.pcap | 1796063406.788 | estimate | 2.480 | 1.860 | - | 1.732 | 2.420 | - | - | 1.860 | 2 | 2 | - | - | - | - | 1796063409.268 |
| 20261130-203235-rx-exp3-big | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 435 | air.pcap | 1796063557.012 | estimate | 2.477 | 1.542 | - | 1.727 | 2.559 | - | 11.554 | 1.542 | 6 | 6 | - | - | - | - | 1796063559.489 |
| 20261130-203307-rx-exp7-big | receive | failed | no ping reply or SYN | joined-36 light | 110 | 110 | 1 | no | yes | 386 | air.pcap | 1796063588.750 | estimate | -1.010 | 1.920 | - | 1.733 | - | - | - | - | 0 | 4 | - | - | - | - | 1796063587.740 |
| 20261130-203332-rx-exp7-big | receive | transferred | - | joined-36 light | 110 | 110/440 | 1 | no | yes | 508 | air.pcap | 1796063614.266 | estimate | -1.420 | 1.571 | - | 1.750 | 2.059 | - | 2.556 | 2.556 | 5 | 6 | - | - | - | - | 1796063612.846 |
| 20261130-203423-rx-exp3-big | receive | discovered | no upload | joined-36 light | 110 | 110/440 | 1 | no | yes | 1932 | air.pcap | 1796063665.007 | estimate | -1.321 | 1.626 | - | 1.724 | 1.600 | - | 2.097 | 2.097 | 24 | 25 | - | - | - | - | 1796063663.687 |
| 20261130-203553-rx-exp3-big | receive | transferred | - | joined-36 light | 110 | 110/440 | 1 | no | yes | 506 | air.pcap | 1796063755.030 | estimate | -0.749 | 1.966 | - | 1.668 | 1.929 | - | 2.419 | 2.419 | 7 | 7 | - | - | - | - | 1796063754.282 |
| 20261130-203624-rx-exp7-big | receive | transferred | - | >4 on 149 | 110 | 110 | 1 | no | yes | 508 | air.pcap | 1796063786.206 | estimate | 1.715 | 1.559 | - | 1.727 | 2.177 | - | - | 1.559 | 7 | 7 | - | - | - | - | 1796063787.920 |
| 20261130-203900-rx-offwifi | receive | transferred | - | >4 on 149 | 110 | 110/440 | 1 | no | yes | 1207 | air.pcap | 1796063941.714 | estimate | 1.797 | 1.819 | - | 1.729 | 30.596 | - | 31.196 | 1.819 | 16 | 16 | - | - | - | - | 1796063943.511 |
| 20261130-204009-rx-offwifi | receive | discovered | no upload | idle | 110 | 110/440 | 1 | no | yes | 1328 | air.pcap | 1796064010.588 | estimate | -1.337 | 1.514 | - | 1.724 | 2.527 | - | 3.007 | 3.007 | 17 | 17 | - | - | - | - | 1796064009.252 |
| 20261130-204117-rx-offwifi | receive | transferred | - | >4 on 149 | 440 | 110/440 | 1 | no | yes | 290 | air.pcap | 1796064078.857 | estimate | 2.616 | 1.523 | - | 1.754 | - | - | 1.523 | 1.523 | 4 | 4 | - | - | - | - | 1796064081.473 |
| 20261130-204159-send-1130 | send | transferred | - | >4 on 149 | 110 | 110 | 1 | no | yes | 406 | air.pcap | 1796064120.840 | estimate | 5.559 | 1.833 | 2.417 | - | - | 2.417 | - | 1.833 | 5 | 5 | - | - | - | - | 1796064126.399 |
| 20261130-204238-send-sndbuf-1m | send | transferred | - | idle | 110 | 110/440 | 1 | no | yes | 386 | air.pcap | 1796064159.745 | estimate | - | 1.798 | 4.811 | - | - | 1.786 | 2.250 | 2.250 | 5 | 5 | - | - | - | - | - |
| 20261201-204350-rtw89-install | - | n/a | no client log | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261201-204420-tap-send | - | n/a | no client log | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261201-205538-near | - | n/a | no client log | unseen | - | - | 0 | no | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - | - |
| 20261201-215250-mac-rx | receive | transferred | - | joined-40 full | 110 | 110/440 | 2 | yes | no | 1616 | air.pcap | 1796154774.005 | estimate | 25.212 | 45.310 | - | 1.610 | 49.908 | - | 50.475 | 46.277 | 7 | 7 | - | - | - | - | 1796154799.217 |
| 20261201-215416-mac-send | send | transferred | - | >4 on 149 | 110 | 110 | 1 | no | no | 218 | air.pcap | 1796154857.938 | estimate | 0.520 | 1.613 | - | - | - | 1.710 | - | 1.613 | 3 | 3 | - | - | - | - | 1796154858.458 |
