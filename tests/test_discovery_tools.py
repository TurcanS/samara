"""Synthetic traces only. No radio, privileged command or real client is used."""
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
FIXTURES = Path(__file__).parent / "fixtures" / "discovery"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


table = load("discovery-table")
trace = load("trace-session")
tx = load("tx-compare")


@pytest.fixture
def session(tmp_path):
    for name in ("air.pcap", "awdl0.pcap"):
        shutil.copyfile(FIXTURES / name, tmp_path / name)
    (tmp_path / "iface.txt").write_text("link/ether 02:00:00:00:00:01\n")
    (tmp_path / "receive.log").write_text("DEBUG receiver: POST /Ask from fe80::ff:fe00:2\nreset by peer\n")
    return tmp_path


def test_request_source_and_timing(session):
    # The first peer is unrelated. The requester arrives four seconds late.
    meta = [{"phase": "owl_start", "wall": 100}, {"phase": "visible", "wall": 101},
            {"phase": "request", "path": "/other", "wall": 102},
            {"phase": "request", "path": "/Ask", "wall": 104.1}]
    (session / "meta.jsonl").write_text("".join(json.dumps(x) + "\n" for x in meta) + "{")
    data = b"\x3e\x08\x02\x01\x4c\x00\x05\x12"
    with (session / "ble.btsnoop").open("wb") as f:
        f.write(struct.pack(">8sII", b"btsnoop", 1, 2001))
        for flag, sec in [(2, 97), (3, 99)]:
            f.write(struct.pack(">IIIIQ", len(data), len(data), flag, 0, 0xdcddb30f2f8000 + sec * 1000000) + data)
    row = table.classify(session)
    assert (row["outcome"], row["reason"]) == ("discovered", "transfer reset")
    assert (row["initial"], row["afp_tu"], row["periods_tu"]) == ("joined-36 full", 110, "110/440")
    assert (row["multi"], row["peers"], row["multicast"]) == ("yes", 2, "yes")
    assert (row["answered"], row["pings"]) == (1, 1)  # duplicate reply
    assert (row["awdl_s"], row["adapt_s"], row["tu440_s"]) == ("4.000", "4.200", "4.200")
    assert (row["ble_s"], row["mdns_s"], row["our_mdns_s"], row["syn_s"]) == ("-1.000", "4.040", "4.050", "4.060")
    assert (row["from_visible_s"], row["from_ble_s"]) == ("3.100", "5.100")


@pytest.mark.parametrize("seq, expected", [
    ([6, 0, 149, 0] * 4, "idle"),
    ([11, 0, 149] + [0] * 13, "joined-11 light"),
    ([36, 0, 149, 0] * 4, "joined-36 4-slot"),
    ([149] * 5 + [0] * 11, ">4 on 149"),
])
def test_first_observed_schedule(seq, expected):
    sync = bytes(7) + struct.pack("<H", 220)
    assert table.first_state(SimpleNamespace(actions=[(12, sync, seq)]))[:2] == (expected, 220)


def test_outcome_evidence(session):
    air = SimpleNamespace(start=0, actions=[1])
    warning = "frames are not leaving the driver"
    def result(**events):
        return table.outcome("receive", warning, [], air, events)
    assert result(pings=9, answered=0) == ("failed", "no ping reply or SYN")
    assert result(pings=6, answered=6) == ("failed", "application: echo OK, no SYN")
    assert result(syn=1) == ("failed", "SYN but no request")
    assert table.outcome("receive", "", ["001-Discover.json"], air, {})[0] == "discovered"
    assert table.outcome("receive", "SAVED demo", [], air, {})[0] == "transferred"


def test_legacy_and_duplicate_tx(session):
    row = table.classify(session)
    assert (row["clock"], row["owl_unix"], row["awdl_s"]) == ("estimate", "98.500", "5.500")
    assert (row["tx_source"], row["tx_actions"]) == ("air.pcap", 2)
    report = tx.summarize(session)
    assert report["PSF/MIF"] == "50.0% / 50.0%"
    assert "x1 master=self 16 on 149" in report["sequence timeline"][0]
    assert "x1 master=peer 4 on 149" in report["sequence timeline"][1]
    assert "AFP=110" in report["MIF TLV 0x04"][0]
    assert report["MIF order (hex/bytes)"] == ["04/33 12/22 15/2"]


def test_mdns_sections_and_pointers(session):
    report = tx.summarize(session)
    assert report["mDNS tap shapes"] == ["2 x answer=1(PTR) authority=0() additional=1(TXT) uncompressed"]
    assert "3.33/s" in report["mDNS tap PTR first 5s"]
    assert "flags=139" in str(report["mDNS tap records"])
    shutil.copyfile(FIXTURES / "compressed.pcap", session / "awdl0.pcap")
    report = tx.summarize(session)
    assert report["mDNS tap shapes"] == ["2 x answer=2(PTR,TXT) authority=0() additional=0() compressed"]
    assert "10.00/s" in report["mDNS tap PTR first 5s"]
    with pytest.raises(ValueError, match="loop"):
        tx.dns_name(b"\xc0\x00", 0)


def test_cli_and_short_tail(session):
    with (session / "air.pcap").open("ab") as f:
        f.write(b"partial")
    result = subprocess.run([sys.executable, "-I", SCRIPTS / "discovery-table.py", session,
                             "--csv", session / "rows.csv"], text=True, capture_output=True, check=True)
    assert "truncated" in result.stderr and "| joined-36 full |" in result.stdout
    assert list(csv.DictReader((session / "rows.csv").read_text().splitlines()))[0]["multi"] == "yes"


def test_dry_run(tmp_path):
    out = tmp_path / "no output"
    plan = subprocess.check_output([SCRIPTS / "airdrop-trace.sh", "--mode", "borrow"], text=True,
                                   env=dict(os.environ, TRACE_DRY_RUN="1", BLESCAN="0", OUT=str(out),
                                            DUR="11", AIRDROP="demo-client"))
    assert not out.exists() and "bluetoothctl" not in plan
    assert plan.index("tcpdump -i any") < plan.index("WAIT") < plan.index("demo-client -v receive")
    assert "11s after awdl0" in plan
    for line in plan.splitlines():
        if "sudo -n tcpdump" in line:
            assert "-s 0" in line
    for iface in ("awdlmon", "awdlact"):
        assert any(f"-i {iface} " in line and "-Q out" in line for line in plan.splitlines())


def test_barrier(tmp_path, monkeypatch):
    job = trace.Trace(tmp_path, 1, [])
    job.meta = io.StringIO()
    child = SimpleNamespace(poll=lambda: None)
    monkeypatch.setattr(job, "start", lambda name, *_: job.children.update({name: child}))
    monkeypatch.setattr(job, "launch_up", lambda: None)
    monkeypatch.setattr(trace, "startup", lambda: [])
    log = tmp_path / "startup.log"
    monkeypatch.setattr(trace.time, "sleep", lambda _: log.write_text("tcpdump: listening on any"))
    job.barrier()
    assert [json.loads(line)["phase"] for line in job.meta.getvalue().splitlines()] == ["listening", "armed"]
    job.ready.clear()
    child.poll = lambda: 1
    with pytest.raises(RuntimeError, match="exited before listening"):
        job.barrier()


def test_startup_handoff(session):
    shutil.copyfile(FIXTURES / "startup.pcap", session / "startup.pcap")
    # Start the native monitor at the last local PSF. Omit the other interface,
    # incoming frame and overlap in the startup file.
    path = session / "tx-awdlmon.pcap"
    air = (session / "air.pcap").read_bytes()
    path.write_bytes(air[:24] + air[-260:])
    assert trace.prepend(path, 5, True, False) == (1, 0)
    assert [t for t, _ in trace.packets(path, 127)] == [100, 104.09, 104.2]
    tap = session / "awdl0.pcap"
    assert trace.prepend(tap, 6, False, True) == (1, 0)
    early, first, *_ = trace.packets(tap, 1)
    assert early[0] == 100.003 and early[1] == first[1]


@pytest.mark.parametrize("vif", ["awdlmon", "awdlact"])
def test_metadata_and_drops(tmp_path, monkeypatch, vif):
    job = trace.Trace(tmp_path, 2, ["demo", "-v", "receive"])
    job.meta = io.StringIO()
    job.process = SimpleNamespace(pid=42)
    monkeypatch.setattr(trace, "helper_args", lambda _: ["demo-helper", "up", "--iface", "demo0"])
    monkeypatch.setattr(trace, "identity", lambda _: None)
    job.note_line(f"[helper] start: demo-owl -i {vif} -I -S")
    job.note_line("Visible as 'demo'.")
    for path in ("/Discover", "/Ask", "/Upload", "/Ask"):
        job.note_line(f"DEBUG receiver: POST {path} from fe80::ff:fe00:2")
    (tmp_path / "air.log").write_text("3 packets dropped by kernel\n")
    job.record_drops("air", 0)
    job.record_drops("awdl0", 1)
    records = [json.loads(line) for line in job.meta.getvalue().splitlines()]
    assert all(r["wall"] and r["monotonic"] for r in records)
    assert job.inject == records[0]["vif"] == vif
    assert records[1]["helper_argv"][0] == "demo-helper"
    assert records[2]["phase"] == "visible"
    assert [r["path"] for r in records if r["phase"] == "request"] == ["/Discover", "/Ask", "/Upload", "/Ask"]
    assert [r["dropped_by_kernel"] for r in records if r["phase"] == "capture_stop"] == [3, None]


def test_sender_dump_observations(tmp_path):
    job = trace.Trace(tmp_path, 2, ["demo", "-v", "send"])
    job.meta = io.StringIO()
    directory = tmp_path / "dump" / "session"
    directory.mkdir(parents=True)
    for name in ("001-Discover.json", "002-Ask.json", "003-Upload-reply.json", "tls-001.json"):
        (directory / name).touch()
    job.note_dumps()
    job.note_dumps()
    records = [json.loads(line) for line in job.meta.getvalue().splitlines()]
    assert [(r["phase"], r["path"]) for r in records] == [
        ("request_dump", "/Discover"), ("request_dump", "/Ask"), ("reply_dump", "/Upload")]
