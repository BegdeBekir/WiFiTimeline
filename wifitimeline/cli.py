"""WiFiTimeline — turns a wireless capture into a time-ordered event log.

During an incident or a long survey the question is often *when*: when did that access point appear, when did a
client leave and where did it go, when did the beacons of the corporate AP stop, did the SSID or security change
mid-capture? WiFiTimeline reads a capture (or listens) and lists, in order: access points appearing and going silent
(beacon gaps), configuration changes during the capture (SSID, security, channel), client authentication /
association / re-association, deauthentication and disassociation with their reason codes, and the start of 802.1X /
4-way handshakes (as events only — no key material is read). Findings mark outages, mid-capture configuration
changes and clients that keep reconnecting. Listening only."""
from __future__ import annotations

import asyncio
import statistics
from collections import defaultdict
from datetime import datetime, timezone

from . import __version__
from . import _core as core
from . import _dot11 as d11
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("time", "TIME"), ("event", "EVENT"), ("ssid", "SSID"), ("bssid", "BSSID"), ("client", "CLIENT"), ("detail", "DETAIL")]
REASONS = {1: "unspecified", 2: "previous auth no longer valid", 3: "station leaving", 4: "inactivity", 5: "AP overloaded",
           6: "class 2 frame from non-authenticated station", 7: "class 3 frame from non-associated station", 8: "station leaving BSS",
           9: "not authenticated", 14: "MIC failure", 15: "4-way handshake timeout", 16: "group key handshake timeout",
           23: "802.1X authentication failed", 34: "poor channel conditions"}
EVENTS = ("ap-up", "ap-silent", "ap-back", "ssid-change", "security-change", "channel-change", "auth", "assoc", "reassoc", "deauth",
          "disassoc", "eap-start", "handshake")


def stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def timeline(frames, gap: float) -> tuple[list, dict]:
    """-> (events sorted by time, per-AP stats). Event = dict(ts, event, ssid, bssid, client, detail)."""
    events = []
    beacons = defaultdict(list)
    state = {}
    names = {}

    def ev(ts, kind, bssid="", client="", detail="", ssid=None):
        events.append({"ts": ts, "event": kind, "ssid": ssid if ssid is not None else names.get(bssid, ""), "bssid": bssid,
                       "client": client, "detail": detail})

    handshake_seen = set()
    for f in sorted(frames, key=lambda f: f.ts):
        if f.type == d11.MGMT and f.subtype in (d11.BEACON, d11.PROBE_RESP) and len(f.body) >= 12:
            ie = d11.parse_ies(f.body[12:])
            name, hidden = wifi.ssid_text(ie.get("ssid"))
            cap_bits = int.from_bytes(f.body[10:12], "little")
            sec = d11.security(ie, bool(cap_bits & 0x10))["label"]
            ch = ie.get("channel") or d11.freq_to_channel(f.radio.freq)
            bssid = f.addr3
            if f.subtype == d11.BEACON:
                beacons[bssid].append(f.ts)
            prev = state.get(bssid)
            if not hidden:
                names[bssid] = name
            if prev is None:
                state[bssid] = {"ssid": name if not hidden else "", "sec": sec, "ch": ch}
                ev(f.ts, "ap-up", bssid, detail="%s, channel %s%s" % (sec, ch, ", hidden" if hidden else ""))
                continue
            if not hidden and prev["ssid"] and name != prev["ssid"]:
                ev(f.ts, "ssid-change", bssid, detail="'%s' -> '%s'" % (prev["ssid"], name), ssid=name)
            if not hidden:
                prev["ssid"] = name
            if sec != prev["sec"]:
                ev(f.ts, "security-change", bssid, detail="%s -> %s" % (prev["sec"], sec))
                prev["sec"] = sec
            if ch and prev["ch"] and ch != prev["ch"]:
                ev(f.ts, "channel-change", bssid, detail="%s -> %s" % (prev["ch"], ch))
                prev["ch"] = ch
            elif ch:
                prev["ch"] = ch
        elif f.type == d11.MGMT and f.subtype in (d11.AUTH, d11.ASSOC_REQ, d11.REASSOC_REQ) and f.addr2 != f.addr3:
            kind = {d11.AUTH: "auth", d11.ASSOC_REQ: "assoc", d11.REASSOC_REQ: "reassoc"}[f.subtype]
            detail = ""
            if f.subtype == d11.AUTH and len(f.body) >= 2:
                alg = int.from_bytes(f.body[:2], "little")
                detail = {0: "open system", 1: "shared key", 2: "fast transition", 3: "SAE", 4: "FILS"}.get(alg, "algorithm %d" % alg)
            elif f.subtype == d11.REASSOC_REQ and len(f.body) >= 10:
                detail = "from %s" % d11.mac(f.body[4:10])
            ev(f.ts, kind, f.addr3, f.addr2, detail)
            handshake_seen.discard((f.addr3, f.addr2))
        elif f.type == d11.MGMT and f.subtype in (d11.DEAUTH, d11.DISASSOC):
            if f.protected:
                why = "protected (PMF)"
            elif len(f.body) >= 2:
                r = int.from_bytes(f.body[:2], "little")
                why = "reason %d (%s)" % (r, REASONS.get(r, "?"))
            else:
                why = ""
            sender = "by AP" if f.addr2 == f.addr3 else "by client"
            client = f.addr1 if f.addr2 == f.addr3 else f.addr2
            ev(f.ts, "deauth" if f.subtype == d11.DEAUTH else "disassoc", f.addr3, client, "%s, %s" % (sender, why))
        elif f.type == d11.DATA and not f.protected and f.body[:8] == b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" and len(f.body) >= 10:
            ptype = f.body[9]
            client = f.addr2 if f.to_ds else f.addr1
            key = (f.bssid, client)
            if ptype == 3:
                if key not in handshake_seen:
                    handshake_seen.add(key)
                    ev(f.ts, "handshake", f.bssid, client, "4-way key handshake")
            elif ptype in (0, 1):
                e = d11.eapol(f)
                if ptype == 1 or (e and e.get("code") == 1 and e.get("type") == 1):
                    if key not in handshake_seen or ptype == 1:
                        ev(f.ts, "eap-start", f.bssid, client, "EAPOL-Start" if ptype == 1 else "EAP identity request")
                    handshake_seen.discard(key)
    stats = {}
    for bssid, ts in beacons.items():
        ts.sort()
        diffs = [b - a for a, b in zip(ts, ts[1:])]
        interval = statistics.median(diffs) if diffs else 0
        limit = max(gap, interval * 20)
        gaps = []
        for a, b in zip(ts, ts[1:]):
            if b - a > limit:
                gaps.append((a, b))
                ev(a, "ap-silent", bssid, detail="no beacon for %.0f s" % (b - a))
                ev(b, "ap-back", bssid, detail="after %.0f s" % (b - a))
        stats[bssid] = {"beacons": len(ts), "interval": interval, "gaps": gaps, "first": ts[0], "last": ts[-1]}
    events.sort(key=lambda e: (e["ts"], EVENTS.index(e["event"]) if e["event"] in EVENTS else 99))
    return events, stats


def findings(events: list, stats: dict, reconnects: int) -> list:
    out = []
    by_ap = defaultdict(list)
    for e in events:
        by_ap[e["bssid"]].append(e)
    for bssid, evs in by_ap.items():
        ssid = next((e["ssid"] for e in evs if e["ssid"]), "")
        lbl = "%s (%s)" % (ssid or "<hidden>", bssid)
        changes = [e for e in evs if e["event"] in ("ssid-change", "security-change")]
        hops = [e for e in evs if e["event"] == "channel-change"]
        if len(hops) >= 3:
            changes += hops
        if changes:
            out.append(core.Finding(lbl, None, "timeline-config-change", "%s changed its configuration during the capture" % lbl, "medium",
                                    "; ".join("%s %s %s" % (stamp(e["ts"]), e["event"], e["detail"]) for e in changes[:5]) +
                                    (". The channel changed %d times (channel-switch announcements, or two devices with one "
                                     "BSSID on different channels)." % len(hops) if len(hops) >= 3 else "") +
                                    ". A planned change — or another device reusing the BSSID.",
                                    {"bssid": bssid, "channel_changes": len(hops),
                                     "changes": [dict(e, ts=stamp(e["ts"])) for e in sorted(changes, key=lambda e: e["ts"])[:20]]},
                                    "Match the time against the change log."))
        st = stats.get(bssid)
        if st and st["gaps"] and st["beacons"] >= 10:
            total = sum(b - a for a, b in st["gaps"])
            out.append(core.Finding(lbl, None, "timeline-ap-outage", "%s went silent %d time(s), %.0f s in total" % (lbl, len(st["gaps"]), total),
                                    "low", "Beacons stopped: %s. A reboot, a radar (DFS) channel move, a jammer — or capture "
                                    "gaps if the adapter was hopping channels." % "; ".join("%s for %.0f s" % (stamp(a), b - a) for a, b in st["gaps"][:5]),
                                    {"bssid": bssid, "gaps": [[stamp(a), round(b - a, 1)] for a, b in st["gaps"]]},
                                    "Check the AP's uptime / controller events at those times."))
    clients = defaultdict(list)
    for e in events:
        if e["event"] in ("assoc", "reassoc", "deauth", "disassoc"):
            clients[(e["client"], e["bssid"])].append(e)
    for (client, bssid), evs in clients.items():
        n = sum(1 for e in evs if e["event"] in ("assoc", "reassoc"))
        drops = [e for e in evs if e["event"] in ("deauth", "disassoc")]
        if n >= reconnects and drops:
            reasons = sorted({e["detail"] for e in drops})
            out.append(core.Finding(client, None, "timeline-client-churn", "Client %s reconnected %d times to %s" % (client, n, bssid), "low",
                                    "Disconnections: %s. Repeated drops are a radio / roaming problem — or forced disconnections "
                                    "(see WiFiAttackDetect)." % "; ".join(reasons[:4]),
                                    {"client": client, "bssid": bssid, "associations": n, "disconnections": len(drops)},
                                    "Check signal and roaming settings; enable PMF."))
    return out


async def run(args) -> int:
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wifitimeline", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    events, stats = timeline(frames, args.gap)
    if args.ssid:
        keep = {b for b in {e["bssid"] for e in events} if any(e["ssid"] in args.ssid for e in events if e["bssid"] == b)}
        events = [e for e in events if e["bssid"] in keep]
        stats = {b: s for b, s in stats.items() if b in keep}
    if args.client:
        cl = {c.lower() for c in args.client}
        events = [e for e in events if e["client"].lower() in cl]
    report = core.Report("wifitimeline", __version__, targets=len(stats))
    report.findings = findings(events, stats, args.reconnects)
    if args.events:
        wanted = {x.strip() for x in args.events.split(",")}
        events = [e for e in events if e["event"] in wanted]
    report.results = [dict(e, time=stamp(e["ts"]), ssid=e["ssid"] or ("<hidden>" if e["bssid"] else "")) for e in events]
    if not events:
        core.info("wifitimeline: no events in %s" % where, args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifitimeline", "Time-ordered events from a wireless capture: access points appearing / going silent, SSID / "
                         "security / channel changes, client authentication, association, roaming, deauthentication with reason "
                         "codes, start of 802.1X and key handshakes (no key material). Listening only.", __version__,
                         epilog="examples:\n  wifitimeline --pcap incident.pcap --ssid CORP -o timeline.csv\n"
                                "  wifitimeline --pcap incident.pcap --client aa:bb:cc:dd:ee:ff\n"
                                "  sudo wifitimeline --monitor wlan0 --channels 36 --no-hop --duration 900 --events deauth,disassoc,ap-silent")
    g = p.add_argument_group("timeline")
    g.add_argument("--events", metavar="LIST", help="only these event types: " + ",".join(EVENTS))
    g.add_argument("--client", action="append", metavar="MAC", help="only events of this client (repeatable)")
    g.add_argument("--gap", type=float, default=10.0, metavar="S", help="beacon silence reported as an outage (default %(default)s s)")
    g.add_argument("--reconnects", type=int, default=5, metavar="N", help="associations of one client that count as churn (default %(default)s)")
    cap.add_capture_args(p, duration=300)
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
