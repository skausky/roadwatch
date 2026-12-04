#!/usr/bin/env python3
"""Find police / fleet devices the survey heard that never became an alert.

Usage: python3 tools/check_misses.py scan_results.txt [more logs...]

Reads phone exports ({"ts":..,"d":{...}} per line) or raw SD/serial logs (one
JSON object per line). For every survey record ("sv":"new"/"sum") whose MAC
has a police or fleet vendor prefix (src/raw/surveil_ouis.h, including a
router's locally-administered extra BSSIDs), checks that a detection record
("m": same MAC) exists within WINDOW seconds. Also reports heartbeat loss
counters (qd / od) when the firmware sends them. Exit status 1 if anything
was missed.
"""
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WINDOW = 10.0  # seconds; covers the 1.5 s fleet hold and phone clock jitter

def load_prefixes():
    src = (ROOT / "src/raw/surveil_ouis.h").read_text()
    keys = re.findall(r"0x([0-9A-F]{6}),", src.split("surv_oui_meta")[0])
    cats = re.findall(r"\{SC_(\w+), \"([^\"]*)\"\}", src)
    return {k: (c.lower(), v) for k, (c, v) in zip(keys, cats)}

PREFIX = load_prefixes()

def vendor(mac):
    b = [int(x, 16) for x in mac.split(":")[:3]]
    cands = [b]
    if b[0] & 0x02:
        cands += [[b[0] & ~0x02] + b[1:], [b[0] & ~0x0E] + b[1:]]
    for c in cands:
        hit = PREFIX.get("%02X%02X%02X" % tuple(c))
        if hit:
            return hit
    return None

def when(rec, d):
    if "ts" in rec:
        return datetime.fromisoformat(rec["ts"].replace("Z", "+00:00")).timestamp()
    return float(d.get("t", 0))  # board uptime seconds (SD/serial logs)

def main(paths):
    sightings, alerts, lost = {}, {}, []
    for path in paths:
        for line in open(path, errors="replace"):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            d = rec.get("d", rec)
            t = when(rec, d)
            if d.get("sv") in ("new", "sum") and "a" in d:
                v = vendor(d["a"])
                if v and v[0] in ("police", "fleet"):
                    sightings.setdefault(d["a"], []).append((t, d, rec, v))
            elif "m" in d:
                alerts.setdefault(d["m"], []).append(t)
            elif d.get("hb") and (d.get("qd") or d.get("od")):
                lost.append((t, d))

    missed = 0
    for mac, seen in sorted(sightings.items()):
        t, d, rec, (cat, label) = seen[0]
        ok = any(abs(a - t) <= WINDOW or (a >= t and a - t <= WINDOW)
                 for a in alerts.get(mac, []))
        if not ok:
            missed += 1
            where = f" at {rec['lat']},{rec['lon']}" if "lat" in rec else ""
            print(f"MISSED {cat:6} {label:20} {mac}  rssi {d.get('br', d.get('r'))}"
                  f"  ssid {d.get('ss', '')!r}  {rec.get('ts', d.get('t'))}{where}")
    print(f"{len(sightings)} police/fleet devices heard, {missed} without an alert")
    for t, d in lost[-5:]:
        print(f"firmware reported lost hits: qd={d.get('qd')} od={d.get('od')} (board {d.get('b')})")
    return 1 if missed else 0

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
