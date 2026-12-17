"""Linux process and timestamp handling for airdrop-trace.sh (Python 3.11+)."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import struct
import subprocess as sp
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I
from discovery_trace import packets


def tcpdump(vif, *options):
    return ["sudo", "-n", "tcpdump", "-i", vif, "-nn", "-U", "-s", "0", "-w", "-", *options]


def startup():
    # The helper creates the monitors, OWL creates the TAP. Neither exists at
    # exec time. SLL2 carries ifindex, hardware type and direction even for new
    # interfaces. Limit collection to new links and existing AWDL interfaces.
    indices = [int(idx) for p in Path("/sys/class/net").glob("*/ifindex")
               if p.parent.name not in ("awdlmon", "awdlact", "awdl0") and (idx := read(p))]
    exclude = " and ".join(f"link[4:4] != {i}" for i in sorted(indices))
    filt = "(link[8:2] = 803 or (ip6 and (src net fe80::/10 or dst net fe80::/10 or dst net ff02::/16)))"
    return tcpdump("any", "-y", "LINUX_SLL2", f"{exclude} and {filt}" if exclude else filt)


def captures():
    for vif in ("awdlmon", "awdlact"):
        yield vif, "air" if vif == "awdlmon" else "air-awdlact", tcpdump(vif)
        yield vif, f"tx-{vif}", tcpdump(vif, "-Q", "out")
    yield "awdl0", "awdl0", tcpdump("awdl0")


def uncook(packet, tap):
    """Recover a native packet from SLL2, or skip an unsupported layout."""
    data = packet[20:]
    if not tap:
        if (packet[8:10] == b"\x03\x23" and len(data) >= 8 and data[:2] == b"\0\0"
                and 8 <= int.from_bytes(data[2:4], "little") <= len(data)):
            return data
    elif packet[:2] == b"\x86\xdd" and packet[11] == 6 and len(data) >= 40:
        # SLL2 omits Ethernet destination. AWDL uses EUI-64 link-local
        # addresses and standard IPv6 multicast mapping. Never guess others.
        dst = data[24:40]
        if dst[0] == 255:
            mac = b"\x33\x33" + dst[-4:]
        elif dst[11:13] == b"\xff\xfe":
            mac = bytes([dst[8] ^ 2]) + dst[9:11] + dst[13:]
        else:
            return None
        return mac + packet[12:18] + packet[:2] + data
    return None


def prepend(path, index, tx, tap):
    """Only add earlier packets. Keep original timestamps and global header."""
    with path.open("rb") as f:
        head = f.read(40)
    if len(head) < 24 or head[:4] != struct.pack("=I", 0xa1b2c3d4):
        return 0, 0
    cutoff = struct.unpack_from("=II", head, 24) if len(head) == 40 else (2**32, 0)
    added = skipped = 0
    tmp = path.with_suffix(".tmp")
    with tmp.open("wb") as out:
        out.write(head[:24])
        for t, packet in packets(path.parent / "startup.pcap", 276):
            if len(packet) < 20 or int.from_bytes(packet[4:8], "big") != index or (tx and packet[10] != 4):
                continue
            stamp = divmod(round(t * 1e6), 1000000)
            if stamp >= cutoff:
                continue
            data = uncook(packet, tap)
            if data is None:
                skipped += 1
                continue
            out.write(struct.pack("=IIII", *stamp, len(data), len(data)))
            out.write(data)
            added += 1
        if added:
            with path.open("rb") as src:
                src.seek(24)
                shutil.copyfileobj(src, out)
    if added:
        tmp.replace(path)
    else:
        tmp.unlink()
    return added, skipped


def output(*cmd):
    try:
        return sp.run(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors="replace",
                      timeout=5).stdout.strip()
    except (OSError, sp.TimeoutExpired) as exc:
        return str(exc)


def read(path):
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return None


def drivers():
    for phy in Path("/sys/class/ieee80211").glob("phy*"):
        driver = phy / "device/driver"
        module = (driver / "module").resolve()
        ba = module / "parameters/awdl_ba"
        if module.name.startswith("rtw89"):
            ba = Path("/sys/module/rtw89_core/parameters/awdl_ba")
        yield dict(phy=phy.name, driver=driver.resolve().name, module=module.name,
                   srcversion=read(module / "srcversion"), awdl_ba=read(ba),
                   awdl_ba_path=str(ba), ba_srcversion=read(ba.parents[1] / "srcversion"))


def identity(path):
    try:
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    except OSError:
        return None


def helper_args(pid):
    # pkexec replaces itself with the helper. Its cmdline includes client-added flags.
    for children in Path(f"/proc/{pid}/task").glob("*/children"):
        for child in (read(children) or "").split():
            argv = (read(Path(f"/proc/{child}/cmdline")) or "").strip("\0").split("\0")
            if "up" in argv and "--iface" in argv:
                return argv
    return None


def is_up(vif):
    flags = read(Path("/sys/class/net") / vif / "flags")
    return bool(flags and int(flags, 16) & 1)  # IFF_UP, not operstate (often unknown)


class Trace:
    def __init__(self, out, duration, client):
        self.out, self.duration, self.client = out, duration, client
        self.scan = os.getenv("BLESCAN", "1") != "0"
        self.btmon = ["sudo", "-n", "btmon", "-w", str(out / "ble.btsnoop")]
        self.iw = ["iw", "event", "-t"]
        self.children = {}
        self.inject = None
        self.failed = False
        self.indices = {}
        self.dumps = set()
        self.ready = set()
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def plan(self):
        print("Dry run. No files, sudo, radio or client started.")
        print("sudo -v")
        print("meta.jsonl: kernel, driver, srcversion, awdl_ba, helper api + argv, binary SHA256, iw dev, iw phy")
        print(shlex.join(self.btmon))
        print(shlex.join(self.iw), "> iw-event.log")
        if self.scan:
            print("bluetoothctl (duplicate-data on, scan le)")
        print(shlex.join(startup()), "> startup.pcap")
        print("WAIT for tcpdump listening on any and all already-UP captures (abort on error/timeout)")
        print(shlex.join(self.client))
        print("During bring-up, on each interface UP, wait for listening before retiring startup:")
        for vif, name, cmd in captures():
            print(f"  {vif}: {shlex.join(cmd)} > {name}.pcap")
        print("sudo -n -v every 30s while watching")
        print(f"stop client {self.duration}s after awdl0 UP")
        print("helper owl -i VIF selects tx-VIF.pcap -> tx.pcap")

    def mark(self, phase, **data):
        with self.lock:
            record = dict(wall=time.time(), monotonic=time.monotonic(), phase=phase, **data)
            print(json.dumps(record), file=self.meta, flush=True)

    def warn(self, msg):
        print(f"TRACE WARNING: {msg}", file=sys.stderr)
        self.mark("warning", message=msg)

    def snapshot(self, phase):
        self.mark(phase, drivers=list(drivers()), iw_dev=output("iw", "dev"),
                  iw_phy=output("iw", "phy"))

    def start(self, name, cmd, dest=os.devnull, **kwargs):
        self.mark("launch", name=name, argv=cmd)
        with open(dest, "wb") as out, (self.out / f"{name}.log").open("wb") as err:
            # Keep sudo's terminal session but let us stop background jobs after the client.
            p = sp.Popen(cmd, stdout=out, stderr=err, process_group=0,
                         env=dict(os.environ, LC_ALL="C"), **kwargs)
        self.children[name] = p
        return p

    def launch_up(self):
        for vif, name, cmd in captures():
            if name in self.children or not is_up(vif):
                continue
            idx = read(Path("/sys/class/net") / vif / "ifindex")
            if idx:
                self.indices[name] = int(idx)
                self.start(name, cmd, self.out / f"{name}.pcap")

    def check_ready(self):
        for name in ["startup", *self.indices]:
            if name in self.ready:
                continue
            log = read(self.out / f"{name}.log") or ""
            if self.children[name].poll() is not None:
                raise RuntimeError(f"{name} exited before listening: {log}")
            if "listening on " in log:
                self.ready.add(name)
                self.mark("listening", name=name, ifindex=self.indices.get(name))
                print(f">>> tcpdump listening: {name} ({log.splitlines()[-1]})", flush=True)
        return len(self.ready) == len(self.indices) + 1

    def barrier(self):
        self.start("startup", startup(), self.out / "startup.pcap")
        self.launch_up()
        until = time.monotonic() + 10
        while not self.check_ready():
            if time.monotonic() >= until:
                raise RuntimeError("tcpdump readiness timeout, see capture logs")
            time.sleep(0.01)
        self.mark("armed")

    def watch(self):
        try:
            self.watch_links()
        except (OSError, RuntimeError, ValueError) as exc:
            self.failed = True
            self.warn(f"capture failed: {exc}")
            if self.process.poll() is None:
                self.process.terminate()

    def watch_links(self):
        deadline = None
        handoff_deadline = None
        refresh = time.monotonic() + 30
        handoff = False
        while not self.stop.is_set():
            self.launch_up()
            ready = self.check_ready()
            if "awdl0" in self.indices and deadline is None:
                deadline = time.monotonic() + self.duration
                handoff_deadline = time.monotonic() + 10
                self.mark("awdl0_up")
            if not handoff:
                if self.children["startup"].poll() is not None:
                    raise RuntimeError("startup capture stopped before handoff")
                if deadline and ready and "air" in self.ready and self.inject and f"tx-{self.inject}" in self.ready:
                    self.children["startup"].terminate()
                    self.mark("handoff")
                    handoff = True
                elif handoff_deadline and time.monotonic() > handoff_deadline:
                    raise RuntimeError("missing capture or OWL -i line, see capture logs")
            elif any(self.children[name].poll() is not None and is_up(vif)
                     for vif, name, _ in captures() if name in self.ready):
                raise RuntimeError("tcpdump stopped on an active interface, see capture logs")
            if handoff:
                self.note_dumps()
            if deadline and time.monotonic() >= deadline:
                self.mark("timeout")
                self.process.terminate()
                return
            if time.monotonic() >= refresh:
                output("sudo", "-n", "-v")
                refresh = time.monotonic() + 30
            self.stop.wait(0.1 if handoff else 0.004)

    def client_log(self):
        self.mark("client_start", argv=self.client)
        self.process = sp.Popen(self.client, stdout=sp.PIPE, stderr=sp.STDOUT, text=True,
                                errors="replace", env=dict(os.environ, PYTHONUNBUFFERED="1"))
        self.watcher.start()
        with (self.out / f"{self.client[2]}.log").open("w") as log:
            for line in self.process.stdout:
                self.note_line(line)
                print(line, end="", file=log, flush=True)
                print(line, end="", flush=True)
        self.mark("client_exit", status=self.process.wait())
        self.note_dumps()

    def note_dumps(self):
        # send/find don't log each outgoing request. Their dumps are written
        # just after the POST, except for Upload which has only a reply dump.
        if self.client[2] == "receive":
            return
        for path in sorted((self.out / "dump").glob("*/*.json")):
            match = re.fullmatch(r"\d+-(Discover|Ask|Upload)(-reply)?\.json", path.name)
            if match and path not in self.dumps:
                self.dumps.add(path)
                self.mark("reply_dump" if match[2] else "request_dump", method="POST",
                          path="/" + match[1], dump_wall=path.stat().st_mtime)

    def note_line(self, line):
        if m := re.search(r"\[helper\] start: (\S+) -i (awdlmon|awdlact)\b", line):
            self.inject = m[2]
            self.mark("owl_start", vif=m[2], command=line.strip())
            print(f">>> OWL injects on {m[2]} (TX capture tx-{m[2]}.pcap)", flush=True)
            self.mark("binaries", owl=m[1], owl_sha256=identity(m[1]),
                      helper_argv=helper_args(self.process.pid))
        elif line.startswith("[helper] phase ") or line.startswith("[helper] ---- up "):
            self.mark("helper", message=line.strip())
        elif "AWDL up on awdl0" in line:
            self.mark("awdl_ready")
            self.info = threading.Thread(target=self.interface)
            self.info.start()
        elif "Visible as " in line:
            self.mark("visible")
        elif m := re.search(r"\b([A-Z]+) (/\S*) from \S+", line):
            self.mark("request", method=m[1], path=m[2], direction="in")
        elif line.startswith(("Sent ", "Received ")):
            self.mark("transfer")

    def interface(self):
        cmds = ["-d link show awdl0", "-6 addr show dev awdl0", "-6 maddr show dev awdl0",
                "-6 route show table all dev awdl0", "-d link show awdlmon", "-d link show awdlgo"]
        (self.out / "iface.txt").write_text("\n\n".join(output("ip", *c.split()) for c in cmds))
        self.snapshot("running")

    def record_drops(self, name, status):
        log = read(self.out / f"{name}.log") or ""
        match = re.search(r"(\d+) packets? dropped by kernel", log)
        drops = int(match[1]) if match else None
        self.mark("capture_stop", name=name, status=status, dropped_by_kernel=drops)
        if drops != 0 or status != 0:
            self.warn(f"{name}: status {status}, kernel drops {drops}, see {name}.log")

    def finish(self):
        self.stop.set()
        if self.watcher.ident is not None:
            self.watcher.join()
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait()
        if self.info:
            self.info.join()
        for p in self.children.values():
            if p.poll() is None:
                p.terminate()  # sudo forwards TERM to the child
        for name, p in self.children.items():
            try:
                status = p.wait(timeout=5)
                if name == "startup" or name in self.indices:
                    self.record_drops(name, status)
                else:
                    self.mark("stopped", name=name, status=status)
            except sp.TimeoutExpired:
                self.failed = True
                self.warn(f"{name} still running (pid {p.pid})")
                self.indices.pop(name, None)  # never rewrite an active file
        # btmon -w writes its file as root; give the whole session back to the user, as before.
        if output("sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(self.out)):
            self.warn(f"could not chown {self.out}; some files may be root-owned")
        for name, index in self.indices.items():
            added, skipped = prepend(self.out / f"{name}.pcap", index, name.startswith("tx-"), name == "awdl0")
            self.mark("prefix", name=name, added=added, skipped=skipped)
            if skipped:
                self.warn(f"{name}: {skipped} unsupported early packets, see startup.pcap")
        if self.inject:
            owl = Path("/run/airdrop-owl.log")
            if owl.is_file():
                shutil.copyfile(owl, self.out / "owl.log")
            tx = self.out / f"tx-{self.inject}.pcap"
            if tx.exists():
                try:
                    os.link(tx, self.out / "tx.pcap")
                except OSError:
                    shutil.copyfile(tx, self.out / "tx.pcap")
            print(f">>> TX source: {self.inject}")
        else:
            self.warn("no OWL -i line, leaving per-interface TX captures unselected")
        for name in ("air", "awdl0", "tx"):
            path = self.out / f"{name}.pcap"
            if not path.exists() or path.stat().st_size <= 24:
                self.warn(f"{name}.pcap missing or empty, check capture logs")
        self.snapshot("finished")

    def run(self):
        sp.run(["sudo", "-v"], check=True)
        self.out.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(self.out.iterdir()):
            raise RuntimeError(f"{self.out} is not empty")
        self.process = self.info = None
        self.watcher = threading.Thread(target=self.watch)
        helper = next((p for p in (os.getenv("AIRDROP_HELPER"), "/usr/lib/airdrop/airdrop-helper",
                                   Path(self.client[0]).resolve().with_name("airdrop-helper"))
                       if p and Path(p).is_file()), None)
        with (self.out / "meta.jsonl").open("x") as self.meta:
            self.mark("start", kernel=os.uname().release, helper=str(helper),
                      helper_sha256=identity(helper) if helper else None,
                      extra=os.getenv("AIRDROP_HELPER_ARGS"), scan=self.scan)
            self.snapshot("before")
            try:
                self.start("btmon", self.btmon)
                self.start("iw", self.iw, self.out / "iw-event.log")
                if self.scan:
                    bt = self.start("bluetoothctl", ["bluetoothctl"], stdin=sp.PIPE)
                    bt.stdin.write(b"menu scan\nduplicate-data on\nback\nscan le\n")
                    bt.stdin.flush()
                self.barrier()
                if helper:
                    self.mark("helper_api", version=output(helper, "api"))
                print(f">>> Trace stops {self.duration}s after AWDL is up. Ctrl-C stops early.")
                if self.client[2] == "receive":
                    print('>>> At "Visible as ..." open Share -> AirDrop on the iPhone.')
                else:
                    print(">>> Keep the receiving iPhone unlocked with AirDrop set to Everyone.")
                self.client_log()
            finally:
                self.finish()
        print(f"Trace saved in {self.out}")
        return self.process.returncode or int(self.failed)


if __name__ == "__main__":
    trace = Trace(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3:])
    if os.getenv("TRACE_DRY_RUN") == "1":
        trace.plan()
    else:
        def interrupt(signum, _frame):
            if getattr(trace, "process", None) is None:
                raise SystemExit(128 + signum)
            if signum == signal.SIGTERM:
                trace.process.terminate()  # Ctrl-C already reaches the foreground client

        signal.signal(signal.SIGINT, interrupt)
        signal.signal(signal.SIGTERM, interrupt)
        try:
            sys.exit(trace.run())
        except (RuntimeError, OSError, sp.CalledProcessError) as exc:
            sys.exit(f"Trace failed: {exc}")
