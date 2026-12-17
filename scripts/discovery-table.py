#!/usr/bin/env python3
"""Classify trace sessions. Event offsets in seconds from OWL launch (see TRACE-TOOLS.md)."""
import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I
from discovery_trace import action, ble_time, inspect_air, ip_packets, le16, local_frames, mdns, our_mac, packets, read_text


def ip_events(session, me, peer):
    events = {}
    pending = Counter()
    requests = answered = 0
    observed = False
    for t, src, dst, proto, p in ip_packets(session / "awdl0.pcap"):
        observed = True
        if src == peer and dst[0] & 1:
            events["multicast"] = "yes"
        if src == peer and proto == 17 and mdns(p):
            events.setdefault("mdns", t)
        if src == me and proto == 17 and mdns(p):
            events.setdefault("our_mdns", t)
        if proto == 6 and len(p) >= 14 and p[13] & 0x12 == 2:
            if src == peer and dst == me:
                events.setdefault("syn", t)
            if src == me and dst == peer:
                events.setdefault("our_syn", t)
        if proto == 58 and len(p) >= 8:
            key = p[4:8]  # identifier and sequence
            if src == me and dst == peer and p[0] == 128:
                pending[key] += 1
                requests += 1
            if src == peer and dst == me and p[0] == 129 and pending[key]:
                pending[key] -= 1
                answered += 1
    if observed and me and peer:
        events.update(pings=requests, answered=answered)
        events.setdefault("multicast", "no")
    return events


def outcome(direction, log, dumps, air, ip):
    if re.search(r"^(?:Received|Sent) [\d.]+ (?:[KMG]?B) (?:from|to) |^SAVED |^LINK ", log, re.M):
        return "transferred", ""
    if direction == "receive":
        discovered = re.search(r"POST /(?:Discover|Ask)\b", log) or any(
            re.search(r"-(Discover|Ask)\.json$", name) for name in dumps)
    elif direction in ("send", "find"):
        discovered = any(name.endswith(("-Discover-reply.json", "-Ask-reply.json")) for name in dumps)
    else:
        return "n/a", "no client log"
    if discovered:
        for token, reason in [("reset by peer", "transfer reset"), ("no /Upload", "no upload"),
                              ("declined", "declined"), ("upload interrupted", "upload interrupted")]:
            if token in log:
                return "discovered", reason
        return "discovered", "no transfer recorded" if direction != "find" else ""
    # An injection warning alone is a known false positive (6de25e9).
    for token, reason in [("authorization was cancelled", "authorization denied"),
                          ("AWDL: the radio is on", "wrong channel"), ("AWDL: ", "bring-up failed"),
                          ("Connection refused", "connection refused"), ("No matching device", "no matching device"),
                          ("No devices found", "no devices"), ("did not answer /Discover", "no Discover reply"),
                          ("Send failed", "send failed"), ("Traceback", "client exception")]:
        if token in log:
            return "failed", reason
    if air.start is None:
        return "failed", "no air capture or request"
    if not air.actions:
        return "failed", "no peer action seen"
    if direction != "receive":
        return "failed", "no discovery reply recorded"
    if "syn" in ip:
        return "failed", "SYN but no request"
    if "pings" not in ip:
        return "failed", "no request or usable tap"
    if ip["pings"] and not ip["answered"]:
        return "failed", "no ping reply or SYN"
    if ip["answered"]:
        return "failed", "application: echo OK, no SYN"
    return "failed", "no SYN"


def first_state(air):
    if not air.actions:
        return "unseen", None, None, None, None
    t, sync, seq = air.actions[0]
    afp = le16(sync, 7) if len(sync) >= 9 else None
    first440 = next((time for time, s, _ in air.actions if len(s) >= 9 and le16(s, 7) == 440), None)
    adapt = next((time for time, _, channels in air.actions if channels.count(149) > 4), None)
    # Classify the first *observed* sequence, even if the peer arrived late.
    infra = Counter(c for c in seq if c not in (0, 6, 149))
    if not seq:
        state = "no sequence"
    elif seq.count(149) > 4:
        state = ">4 on 149"
    elif infra:
        channel, count = infra.most_common(1)[0]
        form = "4-slot" if seq.count(149) == 4 else "full" if count > 1 else "light"
        state = f"joined-{channel} {form}"
    elif 6 in seq and 149 in seq:
        state = "idle"
    else:
        state = "other"
    return state, afp, t, first440, adapt


def seconds(t, origin=0):
    return f"{t - origin:.3f}" if t is not None and origin is not None else ""


def classify(session):
    direction = next((n for n in ("receive", "send", "find") if (session / f"{n}.log").is_file()), "-")
    log = read_text(session / f"{direction}.log")
    dumps = [p.name for p in (session / "dump").rglob("*.json")]
    if direction == "-" and any(re.search(r"-(Discover|Ask)\.json$", n) for n in dumps):
        direction = "send" if any("-reply.json" in n for n in dumps) else "receive"
    me = our_mac(session)
    air = inspect_air(session, me)
    ip = ip_events(session, me, air.peer)
    result, reason = outcome(direction, log, dumps, air, ip)
    state, afp, first, first440, adapt = first_state(air)
    periods = sorted({le16(s, 7) for _, s, _ in air.actions if len(s) >= 9})
    tx_source = ""
    tx_actions = 0
    for tx_source, _, w in local_frames(session, me):
        tx_actions += action(w)
    events = {}
    meta = session / "meta.jsonl"
    for line in read_text(meta).splitlines():
        try:
            event = json.loads(line)
            if event["phase"] != "request" or event.get("path", "/Discover") in ("/Discover", "/Ask"):
                events.setdefault(event["phase"], float(event["wall"]))
        except (ValueError, TypeError, KeyError):
            continue
    origin = events.get("owl_start")
    source = "helper" if origin is not None else ""
    if not meta.exists() and direction != "-":
        # An idle monitor can be silent for many seconds after tcpdump starts.
        starts = [packet[0] for name, link in (("air", 127), ("awdl0", 1), ("tx", 127))
                  if (packet := next(packets(session / f"{name}.pcap", link), None))]
        if starts:
            origin, source = min(starts) - 1.5, "estimate"
    ble = ble_time(session / "ble.btsnoop")
    request = events.get("request")
    return dict(session=session.name, mode=direction, outcome=result, reason=reason, initial=state,
                afp_tu=afp or "", periods_tu="/".join(map(str, periods)), peers=air.nodes,
                multi="yes" if air.nodes > 1 else "no", multicast=ip.get("multicast", ""),
                tx_actions=tx_actions if tx_source else "", tx_source=tx_source, owl_unix=seconds(origin), clock=source,
                ble_s=seconds(ble, origin), awdl_s=seconds(first, origin), mdns_s=seconds(ip.get("mdns"), origin),
                our_mdns_s=seconds(ip.get("our_mdns"), origin), syn_s=seconds(ip.get("syn"), origin),
                our_syn_s=seconds(ip.get("our_syn"), origin), tu440_s=seconds(first440, origin),
                adapt_s=seconds(adapt, origin), answered=ip.get("answered", ""), pings=ip.get("pings", ""),
                visible_s=seconds(events.get("visible"), origin), request_s=seconds(request, origin),
                from_visible_s=seconds(request, events.get("visible")), from_ble_s=seconds(request, ble),
                ble_unix=seconds(ble))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("sessions", nargs="*", type=Path, help="individual session directories")
    ap.add_argument("--root", type=Path, help="include all subdirectories (default probe/sessions)")
    ap.add_argument("--csv", metavar="FILE", help="also save CSV, or '-' for CSV only on stdout")
    args = ap.parse_args()
    if args.root or not args.sessions:
        root = args.root or Path("probe/sessions")
        if not root.is_dir():
            ap.error(f"{root}: expected a sessions directory")
        args.sessions.extend(sorted(p for p in root.iterdir() if p.is_dir()))
    if not args.sessions or not all(p.is_dir() for p in args.sessions):
        ap.error("expected session directories")
    rows = [classify(d) for d in args.sessions]
    if args.csv:
        f = sys.stdout if args.csv == "-" else open(args.csv, "w", newline="")
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)
        if args.csv == "-":
            return
        f.close()
    print("| " + " | ".join(rows[0]) + " |")
    print("|" + "---|" * len(rows[0]))
    for row in rows:
        print("| " + " | ".join(str(v).replace("|", r"\|") or "-" for v in row.values()) + " |")


if __name__ == "__main__":
    main()
