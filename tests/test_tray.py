"""Exercise the desktop controller over real pipes, without GTK, a bus or a radio."""

import json
import os
from pathlib import Path
from queue import Queue
import time

import pytest

from desktop.airdrop_client import Client


# Script both ends of a conversation. Record commands instead of trusting
# timing, including EOF and the order in which the helper lock is released.
FAKE = '''#!/usr/bin/env python3
import json, sys
from pathlib import Path

root = Path(__file__).parent
with (root / "trace").open("a", buffering=1) as trace:
    print(json.dumps(sys.argv[1:]), file=trace)
    for step in json.loads((root / sys.argv[2]).read_text()):
        if step == "command":
            line = sys.stdin.readline()
            if not line:
                break
            print(line.strip(), file=trace)
        elif step == "fail":
            sys.exit(1)
        else:
            print(json.dumps(step), flush=True)
    for line in sys.stdin:
        print(line.strip(), file=trace)
    print('"EOF"', file=trace)
'''


class Desktop:
    def __init__(self, root):
        self.root = root
        self.pending = Queue()
        self.events = []
        self.client = Client(lambda *call: self.pending.put(call), self.events.append)

    def script(self, mode, *steps):
        (self.root / mode).write_text(json.dumps(steps))

    def wait(self, event, **fields):
        end = time.monotonic() + 5
        while True:
            for i, ev in enumerate(self.events):
                if ev["event"] == event and fields.items() <= ev.items():
                    return self.events.pop(i)
            callback, *args = self.pending.get(timeout=max(0, end - time.monotonic()))
            callback(*args)

    def trace(self):
        return [json.loads(line) for line in (self.root / "trace").read_text().splitlines()]


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    script = tmp_path / "airdrop"
    script.write_text(FAKE)
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ui = Desktop(tmp_path)
    yield ui
    if ui.client.process:
        ui.client.quit()
        ui.client.process.wait(timeout=5)


ASK = dict(event="ask", id=7, sender="Phone", asking=True, files=[{"name": "a", "dir": False}], urls=[])


@pytest.mark.parametrize("decision", ["accept", "always", "decline"])
def test_tray_answers_only_current_question(desktop, decision):
    ui = desktop
    ui.script("listen", ASK, dict(event="answered", id=7, by="timeout", decision="decline"))
    ui.client.visibility("listen")
    stale = ui.wait("ask")["token"]
    ui.wait("answered")
    assert not ui.client.questions
    ui.script("receive", dict(ASK, asking=False, id=6), ASK, "command",
              dict(event="answered", id=7, by="user", decision=decision))
    ui.client.visibility("receive")
    assert "token" not in ui.wait("ask", id=6)
    request = ui.wait("ask", id=7)
    ui.client.answer(stale, "always")
    ui.client.answer(request["token"], decision)
    ui.client.answer(request["token"], "accept")
    ui.wait("answered")
    ui.client.quit()
    ui.wait("off")
    assert ui.trace() == [["--json", "listen", "--ask"], "EOF", ["--json", "receive", "--ask"],
                          {"id": 7, "answer": decision}, "EOF"]


def test_tray_picker_resumes_listener_after_teardown(desktop, tmp_path):
    ui = desktop
    ui.script("listen", dict(event="listen", state="idle"))
    ui.client.visibility("listen")
    ui.wait("listen")
    ui.script("send", dict(event="peer", id="gone", available=True), dict(event="peer_lost", id="gone"),
              dict(event="peer", id="busy", available=False), dict(event="peer", id="here", available=True),
              "command", dict(event="transfer", id=2, dir="out", phase="sending"),
              dict(event="progress", id=2, done=99, total=100, rate=123),
              dict(event="transfer", id=2, dir="out", phase="done"))
    paths = [str(tmp_path / "a 'file' ☀"), str(tmp_path / "folder")]
    ui.client.send(paths)
    ui.wait("peer", id="here")
    assert set(ui.client.peers) == {"busy", "here"}
    for peer in ["gone", "busy", "here", "here"]:
        ui.client.pick(peer)
    assert ui.wait("progress")["done"] == 99
    ui.wait("transfer", phase="done")
    ui.wait("listen")
    assert not ui.client.peers
    ui.client.quit()
    ui.wait("off")
    listen = ["--json", "listen", "--ask"]
    assert ui.trace() == [listen, "EOF", ["--json", "send"], {"pick": "here", "paths": paths},
                          "EOF", listen, "EOF"]


def test_tray_receive_folder_and_cli_errors(desktop):
    ui = desktop
    ui.script("receive", dict(event="visible", name="Box", dir="/my downloads"),
              dict(event="transfer", dir="in", id=3, phase="done", saved=["/my downloads/photo"]),
              dict(event="error", code="auth", message="Authorization denied"), "fail")
    ui.client.visibility("receive")
    assert ui.wait("transfer")["saved"] == ["/my downloads/photo"]
    assert ui.client.folder == "/my downloads"
    assert ui.wait("error")["message"] == "Authorization denied"
    ui.wait("off")
    assert ui.client.mode == "off" and not ui.client.process


@pytest.mark.parametrize("before_id", [True, False])
def test_tray_cancel_before_closing_stdin(desktop, before_id):
    ui = desktop
    ui.script("send", dict(event="peer", id="phone", available=True), "command",
              dict(event="transfer", dir="out", id=5, phase="asking"), "command")
    ui.client.send(["file"])
    ui.wait("peer")
    ui.client.pick("phone")
    if not before_id:
        ui.wait("transfer")
    ui.client.stop_send()
    ui.wait("off")
    assert ui.trace()[-2:] == [{"cancel": 5}, "EOF"]


def test_tray_retries_a_rejected_pick(desktop):
    ui = desktop
    ui.script("send", dict(event="peer", id="phone", available=True), "command",
              dict(event="error", code="input", message="that device is no longer nearby"),
              dict(event="peer_lost", id="phone"), dict(event="peer", id="mac", available=True),
              "command", dict(event="transfer", dir="out", id=1, phase="declined"))
    ui.client.send(["file"])
    ui.wait("peer", id="phone")
    ui.client.pick("phone")
    assert ui.wait("error")["message"] == "that device is no longer nearby"
    ui.wait("peer", id="mac")
    ui.client.pick("mac")
    ui.wait("off")
    assert [step["pick"] for step in ui.trace() if isinstance(step, dict)] == ["phone", "mac"]


def test_tray_idle_discards_interrupted_session(desktop):
    ui = desktop
    ui.script("listen", ASK, dict(event="transfer", id=6, dir="in", phase="receiving"),
              dict(event="error", code="link", message="link lost"), dict(event="listen", state="idle"))
    ui.client.visibility("listen")
    request = ui.wait("ask")
    ui.wait("transfer")
    assert ui.client.questions and ui.client.receiving
    ui.wait("listen")
    assert not ui.client.questions and not ui.client.receiving
    ui.client.answer(request["token"], "always")
    ui.client.quit()
    ui.wait("off")
    assert ui.trace() == [["--json", "listen", "--ask"], "EOF"]
