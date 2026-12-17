"""Write fuzz/owl/seeds/: frame sequences for fuzz_rx.c (each frame: u16 LE length, bytes).

Frames follow what OWL parses (radiotap, 802.11, the AWDL action header and TLVs, LLC/SNAP
data, A-MSDU) with the values an iPhone sends. Run: python3 fuzz/owl/make_seeds.py
"""

from __future__ import annotations

import struct
from pathlib import Path

BSSID = bytes([0x00, 0x25, 0x00, 0xFF, 0x94, 0x73])
SELF = bytes([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
PEER = bytes([0x06, 0xAA, 0xBB, 0xCC, 0xDD, 0x01])
PEER2 = bytes([0x06, 0xAA, 0xBB, 0xCC, 0xDD, 0x02])
BCAST = b"\xff" * 6
PSF, MIF = 0, 3


def radiotap(rssi: int = -30, tsft: int | None = None, flags: int | None = None) -> bytes:
    present, fields = 0, b""
    if tsft is not None:  # bit 0, 8-byte aligned
        present |= 1
        fields += struct.pack("<Q", tsft)
    if flags is not None:  # bit 1 (0x10: frame has FCS)
        present |= 2
        fields += bytes([flags])
    present |= 1 << 5  # dBm antenna signal
    fields += struct.pack("<b", rssi)
    return struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields


def hdr(fc: int, to: bytes, frm: bytes) -> bytes:
    return struct.pack("<HH", fc, 0) + to + frm + BSSID + b"\0\0"


def action(subtype: int, tlvs: bytes, frm: bytes = PEER, **rt) -> bytes:
    body = bytes([127, 0x00, 0x17, 0xF2, 8, 0x10, subtype, 0]) + struct.pack("<II", 1000, 2000)
    return radiotap(**rt) + hdr(0x00D0, BCAST, frm) + body + tlvs


def tlv(t: int, v: bytes) -> bytes:
    return struct.pack("<BH", t, len(v)) + v


def chanseq(channels: list[tuple[int, int]]) -> bytes:
    # count-1, encoding 3 (op class), duplicate, step, fill channel, then 2 bytes per channel
    return struct.pack("<BBBBH", len(channels) - 1, 3, 0, 3, 0xFFFF) + b"".join(bytes(c) for c in channels)


SEQ = [(149, 0x80)] * 4 + [(6, 0x51)] * 4 + [(149, 0x80)] * 8


def sync_params() -> bytes:
    v = struct.pack("<BHBBHHHHHHBBBBBH6sBBH", 149, 10, 149, 0, 16, 110, 0x1800, 3, 16, 0, 3, 3, 3, 3, 3, 0,
                    PEER, 0, 0, 0)
    return tlv(4, v + chanseq(SEQ) + b"\0\0")


def election() -> bytes:
    return tlv(5, struct.pack("<BHBB6sII2s", 0, 0, 0, 0, PEER, 600, 600, b"\0\0"))


def election_v2() -> bytes:
    return tlv(24, PEER + PEER + struct.pack("<IIIIIII", 1, 0, 600, 600, 0, 0, 1))


def version() -> bytes:
    return tlv(21, bytes([0x34, 0x02]))


def arpa(name: bytes = b"iPhone") -> bytes:
    return tlv(16, bytes([3, len(name)]) + name + b"\x05local\0")


def ht_caps() -> bytes:
    return tlv(7, struct.pack("<HHBBH", 0, 0x11EF, 0x1B, 0xFF, 0) + b"\0" * 4)


def data_path() -> bytes:
    return tlv(12, struct.pack("<H3sH6sH", 0x0301, b"US\0", 0x0003, PEER, 0x0004) + b"\0\0\0\0")


def ieee_container() -> bytes:
    ht = bytes([45, 26]) + struct.pack("<HB", 0x11EF, 0x1B) + b"\xff\xff" + b"\0" * 21
    vht = bytes([191, 12]) + struct.pack("<I", 0x0F8259B2) + b"\xfa\xff\0\0\xfa\xff\0\0"
    return tlv(17, ht + vht)


def llc_data(ethertype: int, payload: bytes) -> bytes:
    return b"\xaa\xaa\x03\x00\x17\xf2\x08\x00" + struct.pack("<HHH", 0x0403, 0, 0) + struct.pack(">H", ethertype) + payload


def data(frm: bytes = PEER, ethertype: int = 0x86DD, payload: bytes = b"\x60" + b"\0" * 39) -> bytes:
    return radiotap() + hdr(0x0008, SELF, frm) + llc_data(ethertype, payload)


def amsdu(n: int) -> bytes:
    sub = b""
    for _ in range(n):
        inner = llc_data(0x86DD, b"\x60" + b"\0" * 7)
        sub += SELF + PEER + struct.pack(">H", len(inner)) + inner
        sub += b"\0" * (-(14 + len(inner)) % 4)
    return radiotap() + hdr(0x0088, SELF, PEER) + struct.pack("<H", 0x0080) + sub


def addba() -> bytes:
    # Block Ack action: category 3, ADDBA request, token, params (tid 0, window 64), timeout, ssn
    body = bytes([3, 0, 1]) + struct.pack("<HHH", (64 << 6) | 2, 0, 0)
    return radiotap() + hdr(0x00D0, SELF, PEER) + body


def seq(*frames: bytes) -> bytes:
    return b"".join(struct.pack("<H", len(f)) + f for f in frames)


def main() -> None:
    mif = action(MIF, version() + arpa() + ht_caps() + ieee_container() + data_path() + sync_params() + election())
    seeds = {
        "mif": seq(mif),
        "psf": seq(action(PSF, sync_params() + election() + election_v2() + version())),
        "mif-then-data": seq(mif, data()),
        "mif-then-amsdu": seq(mif, amsdu(3)),
        "mif-then-addba": seq(mif, addba()),
        "two-peers": seq(mif, action(MIF, version() + election_v2() + sync_params(), frm=PEER2), data(PEER2)),
        "tsft-fcs": seq(action(MIF, version() + sync_params(), tsft=123456789, flags=0x00)),
        "data-ipv4": seq(mif, data(ethertype=0x0800)),
        "long-name": seq(mif, action(MIF, version() + arpa(b"x" * 200))),
    }
    out = Path(__file__).resolve().parent / "seeds"
    out.mkdir(exist_ok=True)
    for old in out.iterdir():
        old.unlink()
    for name, b in seeds.items():
        (out / name).write_bytes(b)
    print(len(seeds), sum(len(b) for b in seeds.values()))


if __name__ == "__main__":
    main()
