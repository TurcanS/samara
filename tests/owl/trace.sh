#!/usr/bin/env bash
# The system calls OWL makes once its allow-list is loaded, recorded rather than guessed
# (daemon/sandbox.c lists them; docs/OWL-SECURITY.md explains each). No root and no radio:
# a user and network namespace of our own gives OWL a real awdl0 (tap) and netlink, and OWL
# runs there as our own uid with the capabilities the helper would give it, replaying a
# capture (mkpcap) instead of a monitor interface. libpcap's live path is traced separately
# on lo (pcap_live). Both run with the allow-list in log mode, under sctrace. Then OWL runs
# once more with -Z kill and the helper's resource limits, and must survive the same traffic.
#
#   tests/owl/trace.sh [SECONDS]      # needs unprivileged user namespaces
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
owl="${OWL:-$root/vendor/owl}"
out="$root/target/owl-trace"
cc="${CC:-cc}"
secs="${1:-8}"
mkdir -p "$out"

cmake -S "$owl" -B "$out/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -Wno-dev >/dev/null
cmake --build "$out/build" --target owl -j"$(nproc)" >/dev/null 2>&1
"$cc" -O1 -g -o "$out/sctrace" "$root/tests/owl/sctrace.c"
"$cc" -O1 -g -I"$owl/src" -I"$root/tests/owl" -o "$out/mkpcap" "$root/tests/owl/mkpcap.c" -lpcap
"$cc" -O1 -g -w -I"$owl/src" -I"$owl/daemon" -o "$out/pcap_live" "$root/tests/owl/pcap_live.c" \
  "$owl/daemon/sandbox.c" "$owl/src/log.c" -lpcap
"$out/mkpcap" "$out/frames.pcap" 200

# Inside the namespace: our uid, every capability as ambient (unshare --keep-caps), as the
# helper's ambient CAP_NET_ADMIN + CAP_NET_RAW would be; OWL's -U drops them to CAP_NET_ADMIN.
# `trace`: -Z log under sctrace. `kill`: -Z kill with the helper's resource limits, no tracer;
# OWL must still be running after the same traffic and end by our SIGTERM, not by SIGSYS.
read -r -d '' netns_script <<'SCRIPT' || true
set -euo pipefail
out="$1"; secs="$2"; mode="$3"
ip link set lo up
owl_args=(-i "$out/frames.pcap" -h awdl0 -c 149 -N -P 500 -A -p 16 -r auto -g lo -v -U)
if [[ $mode == trace ]]; then
  "$out/sctrace" "$out/owl.calls" "$out/build/daemon/owl" "${owl_args[@]}" -Z log >"$out/owl.log" 2>&1 &
else
  prlimit --nofile=64:64 --core=0:0 --fsize=$((256 << 20)) \
    "$out/build/daemon/owl" "${owl_args[@]}" -Z kill >"$out/owl-kill.log" 2>&1 &
fi
bg=$!
for _ in $(seq 50); do ip link show awdl0 &>/dev/null && break; sleep 0.1; done
sleep 0.5
owl_pid=$bg
if [[ $mode == trace ]]; then owl_pid="$(tr -d ' ' < /proc/$bg/task/$bg/children)"; fi
echo "[$mode] awdl0: $(ip -o link show awdl0 | grep -o 'mtu [0-9]*'), accept_dad $(cat /proc/sys/net/ipv6/conf/awdl0/accept_dad)"
grep -E "^(Uid|Cap(Prm|Eff|Inh|Amb|Bnd)|NoNewPrivs|Seccomp):" /proc/"$owl_pid"/status | tr -s '\t' ' ' | paste -sd' '
# traffic from awdl0's side: multicast (mDNS-like) and unicast to the peer's link-local address
python3 -c '
import socket, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
idx = socket.if_nametoindex("awdl0")
for i in range(200):
    for dst in ("ff02::fb", "fe80::4aa:bbff:fecc:dd01"):
        try:
            s.sendto(b"x" * (10 + i * 7), (dst, 5353, 0, idx))
        except OSError:
            pass
    time.sleep(0.01)
'
kill -USR1 "$owl_pid"
sleep "$secs"   # peers time out (-P 500): neighbour entries removed
if ! kill -0 "$owl_pid" 2>/dev/null; then
  rc=0; wait "$bg" || rc=$?
  echo "[$mode] FAIL: OWL is gone before SIGTERM (exit status $rc; 159 = SIGSYS)"; exit 1
fi
kill -TERM "$owl_pid"
rc=0; wait "$bg" || rc=$?
if [[ $mode == kill ]]; then
  if [[ $rc -eq 143 ]]; then echo "[kill] ok: alive after the traffic, ended by SIGTERM"
  else echo "[kill] FAIL: exit status $rc (159 = SIGSYS)"; exit 1; fi
fi
SCRIPT
status=0
unshare --user --net --map-current-user --keep-caps bash -c "$netns_script" netns "$out" "$secs" trace || status=1
unshare --user --net --map-current-user --keep-caps bash -c "$netns_script" netns "$out" "$secs" kill || status=1

# As the helper starts it: uid 65534, no groups, CAP_NET_ADMIN + CAP_NET_RAW ambient and in the
# bounding set, no new privileges (setpriv does what sys::confine does). Needs uid 65534 mapped
# in the namespace (`--map-auto`, /etc/subuid) and files it can reach: a 0755 copy in /tmp.
if unshare --user --map-root-user --map-auto true 2>/dev/null; then
  t="$(mktemp -d /tmp/owl-nobody.XXXXXX)"; chmod 755 "$t"
  cp "$out/build/daemon/owl" "$out/frames.pcap" "$t/"; chmod 644 "$t/frames.pcap"
  unshare --user --map-root-user --map-auto --net bash -c '
    set -u; t="$1"; ip link set lo up
    setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all,+net_admin,+net_raw \
      --ambient-caps=+net_admin,+net_raw --bounding-set=-all,+net_admin,+net_raw --no-new-privs \
      prlimit --nofile=64:64 --core=0:0 "$t/owl" -i "$t/frames.pcap" -h awdl0 -c 149 -N -P 500 -g lo -U -Z kill \
      >"$t/owl.log" 2>&1 &
    p=$!; sleep 2
    echo "[nobody] awdl0: $(ip -o link show awdl0 | grep -o "mtu [0-9]*"), accept_dad $(cat /proc/sys/net/ipv6/conf/awdl0/accept_dad)"
    grep -E "^(Uid|Groups|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):" /proc/$p/status | tr -s "\t" " " | paste -sd" "
    kill -0 $p || { echo "[nobody] FAIL: OWL is gone"; grep -E "ERROR" "$t/owl.log"; exit 1; }
    kill -TERM $p; rc=0; wait $p || rc=$?
    [[ $rc -eq 143 ]] && echo "[nobody] ok: started as nobody, ended by SIGTERM" || { echo "[nobody] FAIL: $rc"; exit 1; }
  ' netns "$t" || status=1
  rm -rf "$t"
else
  echo "[nobody] skipped: no subordinate uids for unshare --map-auto"
fi

# unshare and bash run before pcap_live loads the filter: sctrace starts counting at that point
"$out/sctrace" "$out/live.calls" unshare --user --net --map-current-user --keep-caps \
  bash -c "ip link set lo up && exec '$out/pcap_live' lo 3" >"$out/live.log" 2>&1 || status=1
cat "$out/live.log"

names() { # nr -> name, from the kernel headers of this machine
  local hdr=/usr/include/asm/unistd_64.h
  [[ "$(uname -m)" == aarch64 ]] && hdr=/usr/include/asm-generic/unistd.h
  awk '/#define __NR_/ {sub("__NR_", "", $2); print $3, $2}' "$hdr"
}
echo "--- system calls after the filter (owl, pcap_live) ---"
cat "$out/owl.calls" "$out/live.calls" | grep -v detail \
  | awk 'NR == FNR {name[$1] = $2; next} {c[$1] += $2} END {for (n in c) printf "%-4s %-18s %s\n", n, name[n], c[n]}' \
    <(names) - | sort -n | tee "$out/calls.txt"
echo "--- arguments (ioctl request, mmap/mprotect prot, tgkill target: 0 = itself) ---"
cat "$out/owl.calls" "$out/live.calls" | grep detail | sort -u || true
echo "--- OWL log, kill mode (privileges, seccomp, peers; inject errors into the capture file left out) ---"
grep -E "privileges|seccomp|ERROR|WARN|peer" "$out/owl-kill.log" | grep -v savefiles | cut -d' ' -f2- | sort | uniq -c || true
exit $status
