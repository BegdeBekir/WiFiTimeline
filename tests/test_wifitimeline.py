import json
import os

import pytest

from wifitimeline import _dot11 as d11
from wifitimeline import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
AP, STA = "02:aa:00:00:00:01", "02:bb:00:00:00:01"


def macb(m):
    return bytes(int(x, 16) for x in m.split(":"))


def beacon(ts, ssid=b"CORP", ch=6, rsn=True):
    ies = bytes([0, len(ssid)]) + ssid + bytes([3, 1, ch])
    if rsn:
        ies += bytes([48, 20, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 2, 0, 0])
    body = bytes(8) + b"\x64\x00" + (b"\x11\x00" if rsn else b"\x01\x00") + ies
    return d11.Frame(d11.MGMT, d11.BEACON, 0, "ff:ff:ff:ff:ff:ff", AP, AP, body, ts=ts)


def mgmt(ts, sub, src, dst, body=b"", flags=0):
    return d11.Frame(d11.MGMT, sub, flags, dst, src, AP, body, ts=ts)


def eapol(ts, ptype):
    body = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + bytes([2, ptype, 0, 0])
    return d11.Frame(d11.DATA, 0, 0x02, STA, AP, AP, body, ts=ts)


def frames():
    fs = [beacon(1000 + i * 0.1) for i in range(50)]                    # 5 s of beacons
    fs += [beacon(1020 + i * 0.1) for i in range(50)]                   # 15 s silence, then back
    fs.append(beacon(1030, ssid=b"CORP-NEW"))
    fs.append(beacon(1031, rsn=False))
    for i in range(6):
        t = 1001 + i
        fs += [mgmt(t, d11.AUTH, STA, AP, b"\x00\x00\x01\x00\x00\x00"), mgmt(t + 0.01, d11.ASSOC_REQ, STA, AP),
               eapol(t + 0.02, 3), mgmt(t + 0.5, d11.DEAUTH, AP, STA, b"\x07\x00")]
    fs.append(mgmt(1010, d11.DISASSOC, STA, AP, b"\x08\x00"))
    fs.append(mgmt(1011, d11.DEAUTH, AP, STA, b"\xde\xad", flags=0x40))
    return fs


def test_events():
    events, stats = cli.timeline(frames(), gap=10)
    kinds = [e["event"] for e in events]
    assert kinds[0] == "ap-up" and kinds.count("auth") == 6 and kinds.count("handshake") == 6
    assert "ap-silent" in kinds and "ap-back" in kinds
    ch = [e for e in events if e["event"] == "ssid-change"]
    assert ch and ch[0]["detail"] == "'CORP' -> 'CORP-NEW'"
    sec = [e for e in events if e["event"] == "security-change"]
    assert sec[0]["detail"] == "WPA2-PSK -> Open"
    deauth = [e for e in events if e["event"] == "deauth"]
    assert deauth[0]["detail"] == "by AP, reason 7 (class 3 frame from non-associated station)" and deauth[0]["client"] == STA
    assert deauth[-1]["detail"] == "by AP, protected (PMF)"
    dis = [e for e in events if e["event"] == "disassoc"][0]
    assert dis["detail"].startswith("by client") and dis["client"] == STA
    assert [round(b - a) for a, b in stats[AP]["gaps"]] == [15]
    assert events == sorted(events, key=lambda e: e["ts"])


def test_findings():
    events, stats = cli.timeline(frames(), gap=10)
    f = {x.check: x for x in cli.findings(events, stats, reconnects=5)}
    assert f["timeline-config-change"].severity == "medium"
    assert round(f["timeline-ap-outage"].evidence["gaps"][0][1]) == 15
    assert f["timeline-client-churn"].evidence["associations"] == 6
    f = {x.check for x in cli.findings(events, stats, reconnects=10)}
    assert "timeline-client-churn" not in f


def test_attack_pcap(tmp_path):
    out = tmp_path / "t.json"
    assert cli.main(["--pcap", os.path.join(DATA, "attacks.pcap"), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    flap = [f for f in r["findings"] if f["check"] == "timeline-config-change" and f["evidence"]["bssid"] == "00:11:22:33:44:03"]
    assert flap and flap[0]["evidence"]["channel_changes"] >= 3
    assert any(e["event"] == "security-change" for e in r["results"])


def test_filters(tmp_path):
    out = tmp_path / "t.json"
    assert cli.main(["--pcap", os.path.join(DATA, "attacks.pcap"), "--events", "ssid-change", "-o", str(out), "-q"]) == 0
    assert {e["event"] for e in json.loads(out.read_text())["results"]} == {"ssid-change"}
    assert cli.main(["--pcap", os.path.join(DATA, "attacks.pcap"), "--ssid", "CORP-5G", "-o", str(out), "-q"]) == 0
    assert {e["bssid"] for e in json.loads(out.read_text())["results"]} == {"00:11:22:33:44:03"}
    assert cli.main(["--pcap", os.path.join(DATA, "attacks.pcap"), "--client", "02:00:3F:00:00:01", "-o", str(out), "-q"]) == 0
    assert {e["client"] for e in json.loads(out.read_text())["results"]} == {"02:00:3f:00:00:01"}


def test_missing_pcap():
    with pytest.raises(SystemExit):
        cli.main(["--pcap", "nope.pcap", "-q"])
