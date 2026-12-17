# OWL: privileges and the system-call allow-list

OWL (the AWDL daemon, C, `vendor/owl` + `packaging/owl-airdrop.patch`) parses every AWDL frame any device in radio
range sends. Until 2026-12-16 the helper ran it as root with every capability, for the whole session. Now:

1. the helper starts it as `airdrop-owl`, with two capabilities and nothing else (`crates/airdrop-helper/src/sys.rs`
   `confine`, applied by `owl.rs` `Owl::start`);
2. once OWL has opened everything it needs, it keeps `CAP_NET_ADMIN` only (`-U`, `daemon/sandbox.c`);
3. then it loads a system-call allow-list (seccomp BPF, `-Z kill|log|off`, written out in `daemon/sandbox.c`, no
   libseccomp). A call outside the list ends OWL.

Nothing else about AWDL changes: same command line otherwise, same descriptors, same netlink requests.

**The account (2026-12-17).** `airdrop-owl` is a system user with a group of its own, no home (`/`) and no shell,
that owns nothing. The packages create it from `packaging/airdrop-owl.sysusers`, installed as
`/usr/lib/sysusers.d/airdrop-owl.conf` (Arch: pacman's sysusers hook; Debian: `systemd-sysusers` in the postinst;
RPM: `%post`, and RPM 4.19+ itself; NixOS: `users.users.airdrop-owl` in `packaging/nix/module.nix`). Its own uid
means no other daemon's account can signal OWL or, before `-U` makes it non-dumpable, ptrace it; with the shared
`nobody` any process running as `nobody` could. `OwlUser::lookup` (`owl.rs`) reads the user database at each start:
`airdrop-owl`; if it does not exist (an install from before, a build run from the tree), `nobody` as before with a
warning that says how to create the account (`systemd-sysusers`, or reinstall); if neither exists, 65534. An entry
with uid or gid 0 counts as missing: the helper never falls back to root. `airdrop-helper plan` shows the choice
(`owl.sandbox.user`, `uid`, `gid`, and the warning in `owl.warnings`). To create it by hand:
`sudo systemd-sysusers packaging/airdrop-owl.sysusers`.

## 1. Who does what, and with which capability

### Before exec (helper, root, in the forked child)

| Step | Why |
|---|---|
| `setsid` | own session (as before: the terminal's Ctrl-C cannot reach OWL) |
| `close_range(3, ~0, CLOEXEC)` | no descriptor the helper inherited (from pkexec's caller) or opened reaches OWL; kernels before 5.11 skip it (everything the helper opens itself is close-on-exec) |
| `RLIMIT_CORE` 0 | no core dump with frames and peers' names in it |
| `RLIMIT_NOFILE` 64 | OWL holds about ten descriptors; `tests/owl/trace.sh` runs it under this limit |
| `RLIMIT_FSIZE` 256 MiB, `SIGXFSZ` ignored | its log is in `/run` (memory); a flood of frames with `-v` stops the writes, not OWL |
| `unshare(CLONE_NEWIPC)` | no System V IPC with other processes of its user (best effort) |
| `PR_SET_NO_NEW_PRIVS` | nothing it executes can gain privileges (setuid, file capabilities) |
| bounding set = `CAP_NET_ADMIN`, `CAP_NET_RAW` | |
| no supplementary groups (`setgroups(0)`), uid and gid `airdrop-owl` (else `nobody`, else 65534; never 0) | owns no files, is no one's root |
| permitted = effective = inheritable = ambient = `CAP_NET_ADMIN`, `CAP_NET_RAW` | a non-root program without file capabilities keeps exactly its ambient set across exec |
| working directory `/` | |

A step that fails makes the spawn fail: OWL never runs with more than this. The OWL binary must be executable by
others (`install -m755`, as `scripts/build-owl.sh` and the PKGBUILD do).

### OWL's initialisation (`airdrop-owl`, `CAP_NET_ADMIN` + `CAP_NET_RAW`)

| Operation (source) | Needs |
|---|---|
| monitor interface down and up (`netutils.c` `link_down`/`link_up`, rtnetlink `RTM_NEWLINK`) | `CAP_NET_ADMIN` |
| `pcap_create`/`pcap_activate` on the monitor interface (`io.c` `open_nonblocking_device`): `AF_PACKET` raw socket, promiscuous membership, BPF filter, receive ring | `CAP_NET_RAW` (the socket) |
| `pcap_set_rfmon`: libpcap asks nl80211 whether the interface is a monitor already (it is: `-N`) | none |
| `-W`: `SO_SNDBUFFORCE` beyond `wmem_max` on the injection socket | `CAP_NET_ADMIN` |
| nl80211 and rtnetlink sockets (`netutils_init`) | none |
| `/dev/net/tun` (mode 0666) and `TUNSETIFF`: create `awdl0` | `CAP_NET_ADMIN` |
| `awdl0`: `SIOCSIFHWADDR`, `SIOCSIFFLAGS` (up), `SIOCSIFMTU` | `CAP_NET_ADMIN` |
| `/proc/sys/net/ipv6/conf/awdl0/accept_dad` ← 0 | `CAP_NET_ADMIN` (the kernel gives a network administrator the owner's rights on net sysctls) |
| `SIOCGIFMTU`, `if_nametoindex`, the monitor interface's address | none |
| log: stdout/stderr, `/run/airdrop-owl.log` opened by the helper | none (inherited descriptors) |

Checked without root (`tests/owl/trace.sh`, "nobody" run): as uid 65534 with only these two capabilities, ambient,
OWL creates `awdl0` at MTU 1450 and `accept_dad` reads 0.

### Running (`-U`, after `awdl_schedule`, before `ev_run`)

| Operation (source) | Needs |
|---|---|
| read/write `awdl0`, inject and receive on the open packet socket, libev | none |
| neighbour entries for peers (`neighbor_add`/`neighbor_remove`, rtnetlink `RTM_NEWNEIGH`/`RTM_DELNEIGH`) | `CAP_NET_ADMIN` |
| stations of the GO for `-G`/`-g` (`station_add`/`station_del`, `NL80211_CMD_NEW_STATION`/`DEL_STATION`) | `CAP_NET_ADMIN` |
| channel switches following the sync master (`set_channel`, `NL80211_CMD_SET_CHANNEL`) | `CAP_NET_ADMIN` |
| SIGUSR1: statistics to the log | none |

`-U` (`sandbox_drop_privileges`): bounding set emptied but for `CAP_NET_ADMIN` where OWL still may (started as root
by hand; under the helper it may not, and the set already holds only the two), ambient set cleared, permitted =
effective = `CAP_NET_ADMIN`, inheritable empty, no new privileges, not dumpable (no ptrace, no `/proc/<pid>/mem`
for other processes of its user; root still reads `/proc/<pid>/status` and `exe`). Started as root by hand, OWL also
leaves root itself, for `airdrop-owl` (else `nobody`, with a warning in its log; else 65534), the user database read
here, before the allow-list. It then checks the result instead of
trusting it: any capability besides `CAP_NET_ADMIN`, an ambient capability or a uid/gid 0 left ends OWL. The log
says `privileges: dropped after init (uid <airdrop-owl>, gid <airdrop-owl>, 0 supplementary groups; capabilities kept: CAP_NET_ADMIN)`.

**What is not dropped, and why.** `CAP_NET_ADMIN` stays: neighbour entries, stations and channel switches are
per-peer and happen for the whole session. With it, a compromised OWL could send any rtnetlink or nl80211 request on
the two netlink sockets it holds (routes, links, other wireless interfaces). The allow-list keeps it from opening any
other socket (so no nftables, no new netlink families) and from executing anything; moving those requests into the
helper would remove the capability and is the next step if it is wanted.

## 2. The allow-list (`-Z`)

Loaded right after `-U`, before the event loop. A BPF program (`sandbox_seccomp_program`), built at start:

1. architecture: `AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`, as built; anything else (i386 `int 0x80`, ...) and,
   on x86_64, any x32 call (number with bit 30) gets the default action;
2. the call number against the list;
3. four calls with an argument check; everything else: the default action.

| Calls | For | Recorded |
|---|---|---|
| `read`, `write` | awdl0, libev's wake-up descriptor, the log | yes |
| `writev` | glibc's fatal-error message (heap corruption, `abort`) | no |
| `close` | | no |
| `sendto` | `pcap_inject` | yes |
| `recvfrom` | libpcap without a receive ring | no |
| `sendmsg`, `recvmsg` | netlink: neighbours, stations, channel switches | yes |
| `getsockopt` | libpcap reads `SO_ERROR` after a poll error | yes (pcap_live) |
| `epoll_wait`, `epoll_pwait`, `epoll_ctl` | libev (glibc uses `epoll_pwait` on arm64) | yes (`epoll_wait`, `epoll_ctl`) |
| `poll`, `ppoll` | `wlan_send` waits when the send buffer is full; libpcap (`ppoll` on arm64) | yes (`poll`) |
| `restart_syscall` | a wait interrupted by SIGUSR1 | no |
| `clock_gettime`, `gettimeofday`, `time` | the vDSO falls back to the system call on clock sources it cannot read (some virtual machines) | no |
| `brk`, `munmap`, `mremap`, `madvise`, `futex` | glibc malloc growing and trimming its heap | no |
| `rt_sigreturn` | return from libev's SIGUSR1 handler | yes |
| `rt_sigprocmask`, `rt_sigaction`, `getpid`, `gettid` | `abort()` on a failed assertion | no |
| `exit`, `exit_group` | | yes (`exit_group`) |
| `mmap`, `mprotect` | memory, only without `PROT_EXEC` | no |
| `ioctl` | only `SIOCGIFFLAGS`, `SIOCGIFINDEX`, `SIOCGIFNAME`: libpcap's checks when the monitor interface goes away | no |
| `tgkill` | only to OWL itself (`abort`, `raise`) | no |

34 calls on x86_64 (91 instructions), 31 on arm64 (no `epoll_wait`, `poll`, `time` there). Not on the list, among
others: `socket`, `open`/`openat`, `bind`, `connect`, `setsockopt`, `execve`, `fork`/`clone`, `kill`, `ptrace`,
`mount`, `bpf`, `prctl`, `seccomp`, `setuid`.

**How it was derived.** `tests/owl/trace.sh` (no root, no radio) records rather than guesses: `tests/owl/sctrace`
(a ptrace counter; strace is not installed everywhere) counts every call after the filter's own `seccomp()`.

- OWL in a user and network namespace of our own, replaying `tests/owl/mkpcap`'s capture (two peers with version,
  election and channel-sequence TLVs, IPv6 data, ADDBA requests, malformed frames) into a real `awdl0`; IPv6
  multicast and unicast sent into `awdl0`; SIGUSR1; peers timing out (`-P 500`). Calls: `read`, `write`, `poll`,
  `epoll_wait`, `epoll_ctl`, `sendmsg`, `recvmsg`, `rt_sigreturn`.
- `tests/owl/pcap_live`: libpcap's live path as `io.c` uses it (create, promiscuous, non-blocking, filter, inject,
  poll, dispatch) on `lo`, about 150 000 frames each way. Calls: `sendto`, `poll`, `getsockopt`, `exit_group`.

The rest of the list are the same jobs by routes the recording could not reach (marked "no" above); each is named
with its reason in `sandbox.c`. Not reachable without a radio: the nl80211 requests (they go out on the same netlink
socket calls as the neighbour requests that were recorded) and libpcap on a monitor interface (same code after
activation as on `lo`). Then `trace.sh` runs OWL with `-Z kill` and the helper's limits through the same traffic and
requires it alive until SIGTERM, and once more as uid 65534 with only the two ambient capabilities (`setpriv`,
where `/etc/subuid` allows `unshare --map-auto`).

**Modes.**

| `-Z` | Helper | A call outside the list |
|---|---|---|
| `kill` | default | ends OWL (`SECCOMP_RET_KILL_PROCESS`, SIGSYS); the kernel logs it; the helper reports `OWL stopped` and tears down |
| `log` | `--owl-seccomp log` | goes through (`SECCOMP_RET_LOG`); the kernel logs it |
| `off` | `--owl-seccomp off` | no list (`-U` still applies) |

`-d` (dump unparsable frames to `failed.pcap`) opens a file per frame and is refused with `-Z kill`. Sanitizer
builds of OWL need `-Z log`: the AddressSanitizer runtime makes calls of its own. Kernels before 4.14 lack both
actions: OWL refuses to start with `-Z kill|log` there (`EOPNOTSUPP` in its log) rather than load a list the kernel
would misread.

### Debugging a violation

Each refused (or, in log mode, allowed-and-logged) call is one audit record, type 1326:

```
sudo journalctl -k --since -10min | grep 'type=1326'        # or: sudo dmesg | grep 'type=1326'
sudo ausearch -m SECCOMP -ts recent                          # where auditd runs
audit: type=1326 audit(...): auid=1000 uid=961 gid=961 ses=2 pid=4242 comm="owl" exe="/usr/local/lib/airdrop/owl"
       sig=31 arch=c000003e syscall=257 compat=0 ip=0x7f... code=0x80000000
```

`sig=31 code=0x80000000`: killed (kill mode); `sig=0 code=0x7ffc0000`: logged (log mode). `arch=c000003e` is
x86_64, `c00000b7` arm64. The number is the call: `ausyscall 257`, or
`grep -w 257 /usr/include/asm/unistd_64.h` (arm64: `asm-generic/unistd.h`). The kernel rate-limits these lines:
the first ones matter.

Then: run once with `--owl-seccomp log` to collect every call the session needs, add the missing ones to `allowed[]`
(or an argument check) in `vendor/owl/daemon/sandbox.c` with the reason, regenerate the patch
(`git -C vendor/owl diff > packaging/owl-airdrop.patch`), run `tests/owl/run.sh` and `tests/owl/trace.sh`. To rule
the helper's side out, `--owl-root` starts OWL as root with every capability as before (OWL still drops to `airdrop-owl`
with `CAP_NET_ADMIN` after its initialisation); `--owl-seccomp off` leaves the list out.

## 3. The receive-path fixes (commit 007e897)

Found by reading every parse path from `awdl_receive_frame` down and feeding crafted frames through it under
AddressSanitizer and UndefinedBehaviorSanitizer (`tests/owl/run.sh`, `test_rx.c`, `test_hashmap.c`,
`test_netutils.c`, no hardware):

- `set_channel` freed an uninitialised netlink message for a channel without a frequency. The channel comes from the
  sync master's sequence, i.e. from any peer that wins the election (shared mode, where `-I` does not filter it).
  Pointer initialised, and OWL no longer asks the radio for such a channel. Same pattern fixed in
  `neighbor_add`/`neighbor_remove` and `is_channel_available` (allocation-failure paths).
- The peer table's hash map keyed SipHash with zeros: chosen addresses shared a probe chain and every full chain
  doubled the table (9 addresses: 131 072 slots, walked every second). Random key per map, growth capped at 65 536.
- An election distance of 0xffffffff wrapped past the tree-height limit.
- A channel sequence in the 1-byte encoding left stack bytes in the peer's sequence.
- The country code was copied as 3 bytes into a 3-byte array (no terminator).
- Only IPv6 reaches `awdl0` (before: any ethertype from any peer reached the kernel).
- Misaligned reads and writes of frame fields (`wire.c`, radiotap TX flags, `tx.c`): `memcpy` now.
- `-h`/`-i` were `strcpy`'d into fixed buffers; `log_log` has a printf format attribute (it found broken `%` formats).

This change adds one more, outside the receive path: with a capture file as input (`-i file.pcap`, replay only, never
used by the helper) OWL left its own address uninitialised and `awdl0` refused it; it is now a fixed locally
administered address.

## 4. On-air validation

**Result (2026-12-17, RTL8852BE rtw89_8852be with the temporary AirDrop build, Linux 7.3.7-2-cachyos,
airdrop-linux 0.2.0-4, borrow mode on 149, receive from an iPhone):** log mode (`20261217-123545-seccomp-log`)
and kill mode (`20261217-123724-seccomp-kill`) each received a 20.3 MB video in 1.7 s; OWL logged
`dropped after init (uid 957, gid 957, 0 supplementary groups; capabilities kept: CAP_NET_ADMIN)` and
`allow-list loaded (34 calls, 91 instructions)`; zero `type=1326` records in either session window. That an
empty result means something was checked: a test program's `SECCOMP_RET_LOG` call appeared in the same
journal (`type=1326 ... code=0x7ffc0000`; auditd not running, records go to the kernel log). Sending in kill mode
(`20261217-123902-seccomp-send`): 20.3 MB to the iPhone, aggregation on (`awdl_ba ... window 64`), 0 records.
Not yet covered: MT7921. The send ran at 3.9 MB/s (traced, 20 MB, iPhone also on its home network on channel 36,
link at VHT-MCS 5 NSS 1) against 40.5 MB/s for E-RTW89 F1 (417 MB, untraced, MCS 9 NSS 2): not comparable;
Fair test (same position, iPhone Wi-Fi off, 524 MB random file, untraced, one run each): `--owl-seccomp off`
36.1 MB/s, kill 34.2 MB/s; within run-to-run variation and near E-RTW89 F1's 40.5. The sandbox costs nothing measurable.

The procedure, as run: Install both halves first:

```
scripts/build-owl.sh --install            # OWL with the new patch, 0755 root:root
cargo build --release                     # then install the helper as you do (the package puts it in
                                          # /usr/lib/airdrop/airdrop-helper, or AIRDROP_HELPER=target/release/airdrop-helper)
target/release/airdrop-helper plan --iface wlan0 --mode borrow     # argv ends in "-U -Z kill"; sandbox.user "airdrop-owl"
                                          # ("nobody" and a warning: create it, sudo systemd-sysusers packaging/airdrop-owl.sysusers)
```

**Step 1, log mode.** Nothing can be killed; every call outside the list is logged.

```
export AIRDROP_HELPER_ARGS="--owl-seccomp log"
date; airdrop find                          # the iPhone appears
airdrop receive                             # send one photo from the iPhone; it arrives
airdrop send big-417MB.mov                  # to the iPhone (aggregated sending, borrow mode)
```

While a session runs, from another terminal:

```
grep -E '^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs|Seccomp):' /proc/$(pgrep -x owl)/status
#   Uid/Gid airdrop-owl's ids (x4, getent passwd airdrop-owl), Groups empty, CapPrm/CapEff 0000000000001000, CapInh/CapAmb 0, CapBnd 0000000000003000,
#   NoNewPrivs 1, Seccomp 2
grep -E 'privileges|seccomp' /run/airdrop-owl.log
#   privileges: dropped after init (uid <airdrop-owl>, gid <airdrop-owl>, 0 supplementary groups; capabilities kept: CAP_NET_ADMIN)
#   seccomp: allow-list loaded (34 calls, 91 instructions), log only: calls outside it are allowed and logged
```

After the three runs:

```
sudo journalctl -k --since "<the date above>" | grep 'type=1326'     # must print nothing
grep -i -E 'error|could not' /run/airdrop-owl.log | grep -v 'unable to inject' | head    # as before the change
```

Any `type=1326` line: note the `syscall=` numbers, stop here and add them (section 2) before step 2.

**Step 2, kill mode** (the default): `unset AIRDROP_HELPER_ARGS`, the same three runs and the same checks.

**Pass:** in both steps `find` lists the iPhone, the photo arrives, the 417 MB send completes at the usual speed
(about 30 MB/s with the mt7921e build since E-TXAGG, `HELPER.md` §5 API 11), no `type=1326` line, no `OWL stopped` / `OWL exited` from the helper,
and the `/proc` and log lines above. Worth one extra minute: `kill -USR1 $(pgrep -x owl)` during a session prints
`STATISTICS` in the log and OWL keeps running; on an rtw89 machine the same three runs (stations with `-g`/`-G`).

**If OWL dies in kill mode:** the helper says `OWL stopped: ...` and tears down as for any OWL failure; the journal
line names the call. `AIRDROP_HELPER_ARGS="--owl-seccomp log"` gets the session working again until the list is
fixed.
