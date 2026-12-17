"""One CLI at a time. All state and UI callbacks run on the caller's event loop."""

import json
import os
import queue
import secrets
import subprocess
import threading


class Client:
    def __init__(self, dispatch, changed):
        self.dispatch = dispatch
        self.changed = changed
        self.mode = "off"       # visibility to return to after sending
        self.paths = []
        self.process = None
        self.stopping = False
        self.awaiting_id = False
        self.peers = {}
        self.questions = {}
        self.picked = False
        self.outgoing = None
        self.receiving = set()
        self.folder = None

    def visibility(self, mode):
        if self.mode != mode:
            self.mode = mode
            if not self.paths:
                self._switch()

    def send(self, paths):
        if self.paths or self.receiving or self.questions:
            self.changed({"event": "error", "message": "Finish the current transfer first."})
            return
        self.paths = [os.path.abspath(path) for path in paths]
        self._switch()

    def stop_send(self):
        if self.paths:
            self.paths = []
            self._switch()

    def quit(self):
        self.mode = "off"
        self.paths = []
        self._switch()

    def _switch(self):
        # The helper holds a lock until teardown finishes. Never race it by
        # starting the next command before the previous process has exited.
        if self.process:
            if not self.stopping:
                # EOF alone lets a send finish. If the CLI is still preparing
                # the files, wait for the first transfer event to get its ID.
                self.awaiting_id = self.picked and self.outgoing is None
                if not self.awaiting_id:
                    if self.outgoing is not None:
                        self.commands.put({"cancel": self.outgoing})
                    self.commands.put(None)
                self.stopping = True
                self._clear()
                self.changed({"event": "stopping"})
            return

        command = "send" if self.paths else self.mode
        if command == "off":
            self.changed({"event": "off"})
            return
        args = ["airdrop", "--json", command]
        if command != "send":
            args.append("--ask")
        try:
            proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
        except OSError as exc:
            self.paths = []
            self.mode = "off"
            self.changed({"event": "error", "message": str(exc)})
            self.changed({"event": "off"})
            return
        self.process = proc
        self.commands = queue.SimpleQueue()
        self.reported = False
        self.folder = None
        self.changed({"event": "started", "command": command})
        threading.Thread(target=self._write, args=(proc, self.commands), daemon=True).start()
        threading.Thread(target=self._read, args=(proc,), daemon=True).start()

    @staticmethod
    def _write(proc, commands):
        # A large selection can exceed the pipe buffer. Keep GTK responsive.
        try:
            with proc.stdin as pipe:
                while (cmd := commands.get()) is not None:
                    pipe.write((json.dumps(cmd) + "\n").encode("utf-8"))
                    pipe.flush()
        except BrokenPipeError:
            pass

    def _read(self, proc):
        with proc.stdout:
            for line in proc.stdout:
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict) or not isinstance(event.get("event"), str):
                        raise ValueError
                except ValueError:
                    event = {"event": "error", "message": "Invalid response from airdrop."}
                self.dispatch(self._event, event)
        self.dispatch(self._exited, proc.wait())

    def _clear(self):
        self.peers.clear()
        self.questions.clear()
        self.receiving.clear()
        self.picked = False
        self.outgoing = None

    def _exited(self, code):
        self.commands.put(None)
        self.process = None
        self._clear()
        if not self.stopping:
            if code and not self.reported:
                self.changed({"event": "error", "message": f"airdrop exited with status {code}."})
            if self.paths:
                self.paths = []
            else:
                self.mode = "off"  # don't retry a failed authorization in a loop
        self.stopping = False
        self.awaiting_id = False
        self._switch()

    def pick(self, peer):
        if self.picked or not self.peers.get(peer, {}).get("available"):
            return
        self.picked = True
        self.commands.put({"pick": peer, "paths": self.paths})
        self.changed({"event": "picked"})

    def answer(self, token, decision):
        # IDs restart at 1 for each CLI. An old notification must never
        # authorize a different request, including after a tray restart.
        if token in self.questions and decision in ("accept", "always", "decline"):
            question = self.questions.pop(token)
            self.commands.put({"answer": decision, "id": question["id"]})
            self.changed({"event": "dismiss", "token": token})

    def _event(self, event):
        name = event["event"]
        if self.awaiting_id and name in ("transfer", "error", "search_end"):
            if name == "transfer" and event["phase"] in ("asking", "sending"):
                self.commands.put({"cancel": event["id"]})
            self.commands.put(None)
            self.awaiting_id = False
        if self.stopping and name not in ("error", "warning"):
            return
        ident = event.get("id")
        if name == "peer":
            self.peers[ident] = event
        elif name == "peer_lost":
            self.peers.pop(ident, None)
        elif name == "ask" and event["asking"]:
            token = secrets.token_hex(16)
            self.questions[token] = event
            event["token"] = token
        elif name in ("answered", "transfer"):
            for token, question in list(self.questions.items()):
                if question["id"] == ident:
                    del self.questions[token]
            if name == "transfer":
                finished = event["phase"] in ("done", "declined", "failed", "cancelled")
                if event["dir"] == "out":
                    self.outgoing = None if finished else ident
                    if finished:
                        self.picked = False
                        self.changed(event)
                        self.stop_send()
                        return
                elif finished:
                    self.receiving.discard(ident)
                else:
                    self.receiving.add(ident)
        elif name == "listen" and event["state"] == "idle":
            # An interrupted session can end without final transfer events.
            self.questions.clear()
            self.receiving.clear()
        elif name == "visible":
            self.folder = event["dir"]
        elif name in ("error", "search_end"):
            self.reported = True
            if event.get("code") == "input":
                self.picked = False
        self.changed(event)
