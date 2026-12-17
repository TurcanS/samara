"""Small streaming readers shared by the offline discovery tools (classic pcap)."""
import ipaddress
import re
import struct
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field


def read_text(path):
    return path.read_text(errors="replace") if path.is_file() else ""


def packets(path, link):
    """Read complete packets only. A stopped tcpdump can leave a short tail."""
    if not path.is_file():
        return
    with path.open("rb") as f:
        header = f.read(24)
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
                   b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if len(header) < 24 or header[:4] not in formats:
            print(f"{path}: empty or unsupported pcap", file=sys.stderr)
            return
        endian, scale = formats[header[:4]]
        if struct.unpack_from(endian + "I", header, 20)[0] & 0xffff != link:
            print(f"{path}: expected pcap link type {link}", file=sys.stderr)
            return
        record = struct.Struct(endian + "IIII")
        while h := f.read(16):
            if len(h) < 16:
                break
            sec, frac, size, _ = record.unpack(h)
            if size > 16 << 20 or len(data := f.read(size)) < size:
                break
            yield sec + frac / scale, data
        if h:
            print(f"{path}: truncated or invalid record", file=sys.stderr)


def ble_time(path):
    """First inbound AirDrop LE advertising report, not a local HCI command."""
    if not path.is_file():
        return None
    with path.open("rb") as f:
        head = f.read(16)
        if len(head) != 16 or head[:8] != b"btsnoop\0":
            return None
        link = int.from_bytes(head[12:], "big")
        while len(h := f.read(24)) == 24:
            _, n, flags, _, stamp = struct.unpack(">IIIIQ", h)
            if n > 1 << 20 or len(data := f.read(n)) < n:
                break
            if link == 2001 and flags & 0xffff == 3:  # BlueZ monitor, HCI event
                event = data
            elif link == 1002 and flags & 1 and data[:1] == b"\x04":  # H4
                event = data[1:]
            else:
                continue
            if (len(event) >= 4 and event[0] == 0x3e and event[2] in (2, 13)
                    and b"\x4c\x00\x05\x12" in event[4:]):
                return (stamp - 0x00dcddb30f2f8000) / 1e6
    return None


def our_mac(session):
    m = re.search(r"link/ether ((?:[\da-fA-F]{2}:){5}[\da-fA-F]{2})\b", read_text(session / "iface.txt"))
    if m:
        return bytes.fromhex(m[1].replace(":", ""))
    m = re.search(r"WLAN device: \S+ \(addr ([\da-fA-F:]+)\)", read_text(session / "owl.log"))
    if m and re.fullmatch(r"(?:[\da-fA-F]{1,2}:){5}[\da-fA-F]{1,2}", m[1]):
        return bytes(int(b, 16) for b in m[1].split(":"))
    return None


def le16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def wireless(path):
    for t, data in packets(path, 127):
        if len(data) >= 8 and 8 <= (offset := le16(data, 2)) <= len(data) - 24:
            yield t, data[offset:]


def action(w):
    return len(w) >= 40 and w[0] == 0xd0 and w[24:29] == b"\x7f\0\x17\xf2\x08"


def tlvs(w):
    i = 40
    while i + 3 <= len(w):
        kind, size = w[i], le16(w, i + 1)
        i += 3
        if i + size > len(w) or (kind == 0 and size == 0):
            break  # truncated TLV, FCS or padding
        yield kind, w[i:i + size]
        i += size


def sequence(v):
    if len(v) < 6:
        return ()
    count, encoding = v[0] + 1, v[1]
    stride = {0: 1, 1: 2, 3: 2}.get(encoding)
    if not stride or len(v) < 6 + stride * count:
        return ()
    return tuple(v[6 + (encoding == 1):6 + stride * count:stride])


@dataclass
class Air:
    start: float | None = None
    peer: bytes | None = None
    actions: list = field(default_factory=list)
    nodes: int = 0


def request_mac(log):
    """Reverse the EUI-64 used by the sender of an incoming request."""
    m = re.search(r"POST /(?:Discover|Ask) from (fe80:[0-9a-f:]+)", log, re.I)
    if m:
        try:
            iid = ipaddress.IPv6Address(m[1]).packed[8:]
        except ValueError:
            return None
        if iid[3:5] == b"\xff\xfe":
            return bytes([iid[0] ^ 2]) + iid[1:3] + iid[5:]
    return None


def inspect_air(session, me, target=None):
    """Prefer a known request source, then a busy iOS peer."""
    result = Air()
    if not target:
        target = request_mac(read_text(session / "receive.log"))
    nodes = defaultdict(list)
    ios = set()
    unicast = Counter()
    for t, w in wireless(session / "air.pcap"):
        if result.start is None:
            result.start = t
        src = w[10:16]
        if src == me:
            continue
        if action(w):
            fields = dict(tlvs(w))
            if fields.get(21, b"")[1:2] == b"\x02":
                ios.add(src)
            nodes[src].append((t, fields.get(4, b""), sequence(fields.get(18, b""))))
        elif w[0] & 12 == 8 and w[4:10] == me:
            unicast[src] += 1
    result.nodes = len(nodes)
    if nodes:
        result.peer = target or max(nodes, key=lambda a: (a in ios, unicast[a], len(nodes[a])))
        result.actions = nodes.get(result.peer, [])
    else:
        result.peer = target
    return result


def ip_packets(path):
    """IPv6 from the Ethernet tap, limited to OWL's ordinary (no extension) traffic."""
    for t, w in packets(path, 1):
        if len(w) >= 54 and w[12:14] == b"\x86\xdd" and w[14] >> 4 == 6:
            size = int.from_bytes(w[18:20], "big")
            yield t, w[6:12], w[:6], w[20], w[54:54 + size]


def mdns(payload):
    """UDP response (QR bit). Return the DNS message, including its header."""
    if (len(payload) >= 20 and payload[:2] == b"\x14\xe9" and payload[10] & 128
            and payload[14:16] != b"\0\0"):
        return payload[8:int.from_bytes(payload[4:6], "big")]
    return None


def local_frames(session, me):
    """Prefer a TX capture. Never add mixed-capture frames to a TX count.

    RTL monitor loopback and TX status can have different radiotap, duration
    and 802.11 sequence control. Match the addresses + frame body (including
    AWDL timestamps or data sequence), keeping a bounded time window.
    """
    for name in ("tx.pcap", "air.pcap"):
        if not me and name == "air.pcap":
            return
        seen = set()
        recent = deque()
        found = False
        for t, w in wireless(session / name):
            if me and w[10:16] != me:
                continue
            if not (action(w) or (w[0] & 12 == 8 and w[16:22] == bytes.fromhex("002500ff9473"))):
                continue
            if name == "air.pcap":
                while recent and (t - recent[0][0] > 0.050 or len(recent) >= 8192):
                    seen.remove(recent.popleft()[1])
                key = w[:2] + w[4:22] + w[24:]
                if key in seen:
                    continue
                recent.append((t, key))
                seen.add(key)
            found = True
            yield name, t, w
        if found:
            break
