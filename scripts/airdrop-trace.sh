#!/usr/bin/env bash
# Full trace of one `airdrop receive` session, for diagnosis and reverse engineering.
# Each run gets its own folder, probe/sessions/<time>[-NAME]/ (never overwritten):
#   receive.log   client output (-v)
#   owl.log       OWL log
#   meta.jsonl    wall and monotonic clocks, drivers, flags, versions and iw snapshots
#   awdl0.pcap    IP traffic on awdl0 (mDNS, TLS)  -> scripts/tls-hello.py
#   air.pcap      raw 802.11 on the monitor interface -> scripts/awdl-decode.py
#   tx.pcap       TX on OWL’s injection interface (also keep air- and tx- captures per vif)
#   startup.pcap  filtered Linux SLL2 capture spanning helper and OWL startup
#   ble.btsnoop   BLE (btmon) -> btmon -r ble.btsnoop > ble.txt; scripts/ble-airdrop.py ble.txt
#   dump/         every request as JSON (airdrop receive --dump)
#   iface.txt     awdl0 link / address / multicast state
#   iw-event.log  Wi-Fi events with timestamps (scans take the radio off the AWDL channel)
# Run as your user (not with sudo). Wi-Fi follows the mode: paused in borrow mode (the default
# off channel 149) and reconnected at the end; measure a session with scripts/analyze-trace.py.
# Extra arguments go to airdrop, e.g. a second channel:
#   NAME=link-share DUR=60 scripts/airdrop-trace.sh
#   NAME=go DUR=120 scripts/airdrop-trace.sh --mode borrow
#   NAME=send1 DUR=120 scripts/airdrop-trace.sh send --mode borrow FILE   (iPhone as receiver)
#   NAME=find1 DUR=60  scripts/airdrop-trace.sh find --mode borrow        (dump the iPhone's TXT + /Discover reply)
# Open the iPhone's AirDrop sheet when told. Ctrl-C ends a session early (cleanly).
set -u
# First argument "send" or "find" runs that command instead of receive.
if [[ "${1:-}" == send || "${1:-}" == find ]]; then
  SUB=$1; shift
else
  SUB=receive
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/probe/sessions/$(date +%Y%m%d-%H%M%S)${NAME:+-$NAME}}"
DUR=${DUR:-45}
AIRDROP=${AIRDROP:-$(command -v airdrop || echo "$ROOT/target/release/airdrop")}  # AIRDROP=target/release/airdrop: the build in this tree
if [[ $SUB == receive ]]; then
  ARGS=(receive --accept-all --dump "$OUT/dump" "$@")
else
  ARGS=("$SUB" --dump "$OUT/dump" "$@")
fi

# Start a filtered capture before the client creates the interfaces. A single supervisor
# owns all child PIDs, including the timeout, so no watcher can leak into the next run.
# TRACE_DRY_RUN=1 prints the plan without sudo, radio access or file creation.
exec python3 -I -B "$ROOT/scripts/trace-session.py" "$OUT" "$DUR" "$AIRDROP" -v "${ARGS[@]}"
