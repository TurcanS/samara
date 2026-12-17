#!/usr/bin/env python3
"""Compare locally sourced AWDL frames in two trace sessions, including mDNS."""
import argparse
import bisect
import ipaddress
import itertools
import statistics
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I
from discovery_trace import action, inspect_air, ip_packets, le16, local_frames, mdns, our_mac, sequence, tlvs


def dns_name(msg, pos):
    """Read a possibly compressed name, bounding pointers even on malformed input."""
    parts = []
    end = None
    for _ in range(128):
        n = msg[pos]
        pos += 1
        if n == 0:
            return ".".join(parts), end or pos, end is not None
        if n & 0xc0 == 0xc0:
            end = end or pos + 1
            pos = ((n & 63) << 8) | msg[pos]
        elif n <= 63:
            parts.append(msg[pos:pos+n].decode("ascii", "backslashreplace"))
            pos += n
        else:
            raise ValueError("invalid DNS label")
    raise ValueError("DNS compression loop")


def records(msg):
    """DNS shape, including pointers actually followed (not 0xc0 in opaque RDATA)."""
    questions, answers, authority, extra = struct.unpack_from(">4H", msg, 4)
    compressed = announcement = False
    types = {12: "PTR", 16: "TXT", 28: "AAAA", 33: "SRV", 47: "NSEC"}
    i = 12
    for _ in range(questions):
        _, i, pointer = dns_name(msg, i)
        compressed |= pointer
        i += 4
    shape, values = [], []
    for section, count in (("answer", answers), ("authority", authority), ("additional", extra)):
        names = []
        for _ in range(count):
            owner, i, pointer = dns_name(msg, i)
            compressed |= pointer
            kind, cls, ttl, n = struct.unpack_from(">HHIH", msg, i)
            i += 10
            data = msg[i:i+n]
            if len(data) != n:
                raise ValueError("short record")
            name = types.get(kind, str(kind))
            names.append(name)
            if kind == 12 and owner.lower().startswith("_airdrop._tcp."):
                announcement = True
            if kind in (12, 33, 47):
                target, end, pointer = dns_name(msg, i + (6 if kind == 33 else 0))
                if end > i + n:
                    raise ValueError("name overruns record")
                compressed |= pointer
                value = target
                if kind == 33:
                    value = "%d %d %d " % struct.unpack_from(">HHH", data) + target
                elif kind == 47:
                    value += " " + msg[end:i+n].hex()
            elif kind == 28:
                value = str(ipaddress.IPv6Address(data))
            elif kind == 16:
                txt = []
                while data:
                    size = data[0]
                    if size >= len(data):
                        raise ValueError("short TXT item")
                    txt.append(data[1:1+size].decode("ascii", "backslashreplace"))
                    data = data[1+size:]
                value = repr(txt)
            else:
                value = data.hex()
            values.append(f"{section} {owner!r} {cls:#06x} ttl={ttl} {name} {value!r}")
            i += n
        shape.append(f"{section}={count}({','.join(names)})")
    return " ".join(shape) + (" compressed" if compressed else " uncompressed"), values, announcement


def dns_report(report, label, messages):
    counts = Counter()
    values = set()
    times = []
    announcements = []
    errors = 0
    for t, msg in messages:
        try:
            shape, rr, announcement = records(msg)
        except (IndexError, ValueError, struct.error):
            errors += 1
            continue
        counts[shape] += 1
        values.update(rr)
        times.append(t)
        if announcement:
            announcements.append(t)
    if errors:
        report[label + " incomplete"] = str(errors)
    if not times:
        report[label] = "unavailable"
        return
    report[label + " shapes"] = [f"{n} x {s}" for s, n in counts.most_common()]
    report[label + " records"] = sorted(values)
    report[label + " cadence"] = stats(times, 0)
    # Exclude incidental address-only answers from the service cadence.
    early = [t for t in announcements if t - announcements[0] < 5]
    if early and early[-1] > early[0]:
        rate = (len(early) - 1) / (early[-1] - early[0])
        report[label + " PTR first 5s"] = f"{len(early)} responses, {rate:.2f}/s"


def awdl_mdns(w):
    i = 26 if w[0] & 128 else 24  # QoS
    if w[i:i+8] != b"\xaa\xaa\x03\x00\x17\xf2\x08\x00":
        return None
    i += 16  # SNAP + AWDL data header
    if w[i-2:i] == b"\x86\xdd" and len(w) >= i + 40 and w[i+6] == 17:
        return mdns(w[i+40:])
    return None


def phase(t, timeline, times):
    """Project the last peer sync sample forward, for at most one sequence."""
    i = bisect.bisect_right(times, t) - 1
    if i < 0:
        return "?"
    origin, sync, seq = timeline[i]
    if len(sync) < 31 or not seq or not sync[27]:
        return "?"
    period = le16(sync, 5) * sync[27]
    elapsed = (t - origin) / 0.001024
    if elapsed >= len(seq) * period:
        return "?"
    # OWL sync.c: AW counter is the current AW. Countdown is to the next extended AW.
    slot = le16(sync, 29) // sync[27] + int((period - le16(sync, 1) + elapsed) // period)
    return str(slot % len(seq))


def describe(tag, v):
    if tag == 18:
        return "channels " + ",".join(map(str, sequence(v))) + " hex=" + v.hex()
    if tag == 4 and len(v) >= 33:
        return (f"next_ch={v[0]} master_ch={v[3]} guard={v[4]} AW={le16(v,5)} AFP={le16(v,7)} "
                f"flags={le16(v,9):#06x} ext/common={le16(v,11)}/{le16(v,13)} ext={v[17:21].hex()} "
                f"master={v[21:27].hex(':')} presence={v[27]} reserved={v[28]} seq={v[33:].hex()}")
    return v.hex()


def stats(times, span):
    gaps = [(b - a) * 1000 for a, b in zip(times, times[1:])]
    result = f"{len(times)}"
    if span:
        result += f" ({len(times) / span:.2f}/s)"
    if gaps:
        result += f" median/max gap {statistics.median(gaps):.2f}/{max(gaps):.2f} ms"
    return result


def summarize(session):
    me = our_mac(session)
    air = inspect_air(session, me)
    timeline = sorted(air.actions)
    heard = [p[0] for p in timeline]
    frames = defaultdict(list)
    slots = defaultdict(Counter)
    fields = defaultdict(set)
    shapes = defaultdict(set)
    runs = []
    wireless_dns = []
    source = "unavailable"
    for source, t, w in local_frames(session, me):
        if action(w):
            kind = {0: "PSF", 3: "MIF"}.get(w[30], f"action-{w[30]}")
            values = list(tlvs(w))
            shapes[kind].add(" ".join(f"{tag:02x}/{len(v)}" for tag, v in values))
            for tag, value in values:
                fields[kind, tag].add(value)
            frames["actions"].append(t)
            by_tag = dict(values)
            sync = by_tag.get(4, b"")
            master = "?" if len(sync) < 27 else "self" if sync[21:27] == w[10:16] else "peer"
            runs.append((t, (sequence(by_tag.get(18, b"")), master)))
        else:
            kind = "multicast" if w[4] & 1 else "unicast"
            if msg := awdl_mdns(w):
                wireless_dns.append((t, msg))
        frames[kind].append(t)
        slots[kind][phase(t, timeline, heard)] += 1

    report = {"wireless source": source if frames else "unavailable"}
    if runs:
        changes = []
        totals = Counter()
        for (seq, master), group in itertools.groupby(runs, key=lambda row: row[1]):
            group = list(group)
            label = f"{seq.count(149)} on 149" if seq else "unknown"
            totals[label] += len(group)
            changes.append(f"+{group[0][0]-runs[0][0]:.3f}s x{len(group)} master={master} "
                           f"{label}: {','.join(map(str, seq))}")
        report["sequence timeline"] = changes
        report["sequence totals"] = [f"{k}: {v}" for k, v in sorted(totals.items())]
        report["PSF/MIF"] = " / ".join(f"{len(frames.get(k, [])) / len(runs):.1%}" for k in ("PSF", "MIF"))
    if not shapes:
        report["action evidence"] = "unavailable (no local AWDL actions)"
    if frames:
        span = max(max(v) for v in frames.values()) - min(min(v) for v in frames.values())
        report["span"] = f"{span:.3f} s"
        for kind, times in sorted(frames.items()):
            report[kind] = stats(times, span)
            if kind in slots:
                ordered = sorted(slots[kind], key=lambda k: int(k) if k != "?" else 999)
                report[f"{kind} slots"] = " ".join(f"{k}={slots[kind][k]}" for k in ordered)
    for kind in sorted(shapes):
        report[f"{kind} order (hex/bytes)"] = sorted(shapes[kind])
    for (kind, tag), values in sorted(fields.items()):
        label = f"{kind} TLV {tag:#04x}"
        report[label] = sorted({describe(tag, v) for v in values})
        if tag == 4:
            report[label + " timing"] = sorted({v.hex() for v in values})
    dns_report(report, "mDNS wireless", wireless_dns)
    tap = ((t, msg) for t, src, _, proto, p in ip_packets(session / "awdl0.pcap")
           if src == me and proto == 17 and (msg := mdns(p)))
    dns_report(report, "mDNS tap", tap)
    return report


def compare(left, right, raw):
    for label in dict.fromkeys([*left, *right]):
        a, b = left.get(label), right.get(label)
        same = a == b
        print(f"{'=' if same else '!'} {label}")
        for side, value in ([("both", a)] if same else [("A", a), ("B", b)]):
            if isinstance(value, list):
                if label.endswith(" timing") and not raw:
                    print(f"  {side} {len(value)} distinct raw sync values (use --raw)")
                else:
                    for item in value:
                        print(f"  {side} {item}")
            else:
                print(f"  {side} {value or '-'}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("sessions", type=Path, nargs=2, metavar="SESSION")
    ap.add_argument("--raw", action="store_true", help="expand every sync TLV including changing counters")
    args = ap.parse_args()
    for letter, d in zip("AB", args.sessions):
        if not d.is_dir():
            ap.error(f"{d}: not a session directory")
        print(f"{letter} {d.name}")
    compare(*(summarize(d) for d in args.sessions), raw=args.raw)


if __name__ == "__main__":
    main()
