"""Write the committed seed corpora (fuzz/seeds/<target>/) from the QA suite's payload builders.

The archives are the ones tests/test_e2e_transfer.py streams (odc members, iPhone staging
trees, dvzip with stored and deflated blocks, chunked requests), with small deterministic
contents in place of os.urandom. Run with the QA venv (the module imports pytest):
.venv/bin/python fuzz/make_seeds.py
"""

from __future__ import annotations

import gzip
import hashlib
import os
import plistlib
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("AIRDROP_CLI", "true")  # the QA module wants a CLI; nothing is run here
sys.path.insert(0, str(ROOT / "tests"))
from test_e2e_transfer import _dvzip, _odc  # noqa: E402

TRAILER = _odc("TRAILER!!!", b"", 0)
DIR = 0o040755


def newc(name: str, data: bytes, mode: int = 0o100644) -> bytes:
    n = name.encode() + b"\0"
    h = b"070701" + b"".join(b"%08x" % v for v in (1, mode, 0, 0, 1, 1_700_000_000, len(data), 0, 0, 0, 0, len(n), 0)) + n
    h += b"\0" * (-len(h) % 4) + data
    return h + b"\0" * (-len(h) % 4)


def blob(n: int, seed: int) -> bytes:
    out = b""
    while len(out) < n:
        out += hashlib.sha256(b"%d-%d" % (seed, len(out))).digest()
    return out[:n]


def archives() -> dict[str, bytes]:
    plugin = "Containers/Data/PluginKitPlugin/62106086-43ED-42CB-81B4-BAB72CF52DB7/tmp"
    video = "Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-453048FD-117C-4F62-BF48-E2157C8A266A"
    staged = _odc(".", b"", 0o040711)
    made: set[str] = set()
    for path in (f"{plugin}/NSIRD_AirDrop_8QSEsJ/IMG_1616.HEIC", f"{video}/IMG_1606.MOV"):
        parts = path.split("/")
        for n in range(1, len(parts)):
            folder = "/".join(parts[:n])
            if folder not in made:
                made.add(folder)
                staged += _odc(f"./{folder}", b"", DIR)
        staged += _odc(f"./{path}", blob(300, 1))
        if path.endswith(".HEIC"):
            staged += _odc(f"./{'/'.join(parts[:-1])}/._{parts[-1]}", blob(40, 2))
    ph = "PHMediaFormatConversionRequest-00000000-6FBC-4751-8B1D-1D151D8861E6"
    return {
        "flat": _odc("./ok.txt", b"hello\n") + TRAILER,
        "folder": _odc(".", b"", DIR) + _odc("./d", b"", DIR) + _odc("./d/sub", b"", DIR)
        + _odc("./d/sub/f.bin", blob(200, 3)) + _odc("./d/x", b"", 0o100755) + TRAILER,
        "photo": _odc("NSIRD_x", b"", DIR) + _odc("NSIRD_x/IMG_0042.HEIC", blob(500, 4)) + TRAILER,
        "staged": staged + TRAILER,
        "photos": _odc(".", b"", DIR) + _odc(f"./{ph}", b"", DIR) + _odc(f"./{ph}/IMG_1615.jpg", blob(256, 5)) + TRAILER,
        "newc": newc(".", b"", DIR) + newc("a", b"abc") + newc("d", b"", DIR) + newc("d/e", b"12345")
        + newc("TRAILER!!!", b"", 0),
        "clash": _odc("./a", b"1") + _odc("./a", b"2") + _odc("./d/.f.airdrop-part", b"p") + _odc("./d/f", b"f") + TRAILER,
        "odd": _odc("./d/l", b"a", 0o120777) + _odc("./._a", b"x") + _odc("./__MACOSX/a", b"y")
        + _odc("./d/dev", b"", 0o020644) + _odc("./link/f", b"z") + _odc("./x.txt", b"w") + TRAILER,
        "bad-traversal": _odc("./d/../../evil", b"x") + TRAILER,
        "bad-unasked": _odc("./other", b"x") + TRAILER,
        "truncated": _odc("./a", b"abc")[:-1],
    }


def gzip0(data: bytes) -> bytes:
    return gzip.compress(data, mtime=0)


def http_requests(cpio: bytes) -> dict[str, bytes]:
    def chunked(path: str, body: bytes, headers: list[tuple[str, str]], finish: bool = True) -> bytes:
        # tests/test_e2e_transfer.py: _chunked_post, with smaller chunks
        head = f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
        data = head.encode()
        for i in range(0, len(body), 64):
            part = body[i:i + 64]
            data += b"%X\r\n" % len(part) + part + b"\r\n"
        return data + (b"0\r\n\r\n" if finish else b"")

    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    ask = b"bplist00" + blob(60, 6)
    return {
        "post": b"POST /Discover HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
        "chunked-ask": chunked("/Ask", ask, apple),
        "chunked-upload": chunked("/Upload", _dvzip(cpio), [("Content-Type", "application/x-dvzip"), *apple]),
        "withheld-last": chunked("/Upload", cpio[:100], apple, finish=False),
        "trailers": b"POST /Ask HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
        "no-body": b"GET / HTTP/1.1\r\n\r\n",
    }


# The /Ask items the extract seeds hold (fuzz/src/lib.rs ROOTS, plus link and x.txt, which
# the containment check plants as symlinks: announcing them is what a hostile sender would do).
ASK_ROOTS = [
    "./a", "./d", "./ok.txt", "./link", "./x.txt",
    "./PHMediaFormatConversionRequest-00000000-6FBC-4751-8B1D-1D151D8861E6/IMG_1615.jpg",
    "./Containers/Data/PluginKitPlugin/62106086-43ED-42CB-81B4-BAB72CF52DB7/tmp/NSIRD_AirDrop_8QSEsJ/IMG_1616.HEIC",
    "./Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-453048FD-117C-4F62-BF48-E2157C8A266A/IMG_1606.MOV",
]


def ask_plist(d: dict) -> bytes:
    return plistlib.dumps(d, fmt=plistlib.FMT_BINARY, sort_keys=True)


def main() -> None:
    out = Path(__file__).resolve().parent / "seeds"
    a = archives()
    corpora: dict[str, dict[str, bytes]] = {"cpio": {}, "container": {}, "extract": {}, "http": {}, "ask": {}}
    for name, cpio in a.items():
        corpora["cpio"][name] = b"\x02" + cpio  # raw, 2 bytes per feed in the split run
        corpora["extract"][f"raw-{name}"] = b"\x06" + cpio
    for name in ("flat", "folder", "staged", "newc", "odd", "truncated"):
        corpora["container"][f"gzip-{name}"] = b"\x0e" + gzip0(a[name])
        corpora["container"][f"dvzip-{name}"] = b"\x0f" + _dvzip(a[name])
        corpora["extract"][f"dvzip-{name}"] = b"\x21" + _dvzip(a[name])
    # Two gzip members back to back, and one dvzip of two blocks (deflated then stored).
    corpora["container"]["gzip-two-members"] = b"\x40" + gzip0(a["flat"][:50]) + gzip0(a["flat"][50:])
    big = _odc("./a", b"U" * (140 * 1024)) + TRAILER
    corpora["container"]["dvzip-two-blocks"] = b"\x81" + _dvzip(big)
    # A small body that inflates far: 4 KiB of gzip, ~4 MiB of zeros inside one file entry.
    corpora["container"]["gzip-ratio"] = b"\xfe" + gzip0(_odc("./a", b"\0" * (4 << 20)) + TRAILER)
    for name, req in http_requests(a["flat"]).items():
        corpora["http"][name] = b"\x03" + req
    # ask: each extract seed behind an /Ask that announces what it holds (binary plist, as iOS
    # sends), plus a link transfer and an /Ask that is not a dictionary.
    files = [{"FileName": r.rsplit("/", 1)[-1], "FileBomPath": r, "FileType": "public.data",
              "FileIsDirectory": r == "./d"} for r in ASK_ROOTS]
    ask = ask_plist({"SenderComputerName": "iPhone", "SenderModelName": "iPhone16,1", "SenderID": "0a1b2c3d4e5f",
                     "TransferType": {"files": True}, "Files": files, "TransferID": {"id": "1"}})
    for name, seed in corpora["extract"].items():
        corpora["ask"][name] = seed[:1] + len(ask).to_bytes(2, "big") + ask + seed[1:]
    links = ask_plist({"SenderComputerName": "iPhone", "TransferType": {"links": True},
                       "Items": ["https://example.org/"]})
    corpora["ask"]["links"] = b"\x06" + len(links).to_bytes(2, "big") + links
    not_dict = plistlib.dumps(["Files"], fmt=plistlib.FMT_BINARY)
    corpora["ask"]["not-a-dict"] = b"\x06" + len(not_dict).to_bytes(2, "big") + not_dict
    for target, seeds in corpora.items():
        d = out / target
        d.mkdir(parents=True, exist_ok=True)
        for old in d.iterdir():
            old.unlink()
        for name, data in seeds.items():
            (d / name).write_bytes(data)
    print({t: (len(s), sum(map(len, s.values()))) for t, s in corpora.items()})


if __name__ == "__main__":
    main()
