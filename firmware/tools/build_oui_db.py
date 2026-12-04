#!/usr/bin/env python3
"""Build master_oui.db (the input of gen_surveil_ouis.py) from public registries.

Usage:
  python3 tools/build_oui_db.py DIR [OUT.db]

DIR must hold the three downloaded source files:
  oui.csv            https://standards-oui.ieee.org/oui/oui.csv            (IEEE MA-L)
  manuf              https://www.wireshark.org/download/automated/data/manuf
  nmap-mac-prefixes  https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes

Every source's spelling of a vendor is kept as its own row (oui, manufacturer,
source), because gen_surveil_ouis.py matches exact manufacturer strings and
the sources disagree on case ("SZ DJI TECHNOLOGY CO.,LTD" / "Sz Dji
Technology Co.,Ltd"). Only 24-bit prefixes are stored; MA-M / MA-S blocks
need longer matches than the firmware's table can express.
"""
import csv
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEX6 = re.compile(r"^[0-9A-Fa-f]{6}$")


def fmt(h):
    h = h.upper()
    return f"{h[0:2]}:{h[2:4]}:{h[4:6]}"


def ieee(path):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for row in csv.DictReader(f):
            a = (row.get("Assignment") or "").strip()
            name = (row.get("Organization Name") or "").strip()
            if row.get("Registry") == "MA-L" and HEX6.match(a) and name:
                yield fmt(a), name


def wireshark(path):
    for line in open(path, encoding="utf-8", errors="replace"):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        prefix = parts[0].strip()
        if "/" in prefix:              # MA-M / MA-S / IAB block
            continue
        h = prefix.replace(":", "").replace("-", "")
        if not HEX6.match(h):
            continue
        name = (parts[2] if len(parts) > 2 else parts[1] if len(parts) > 1 else "").strip()
        if name:
            yield fmt(h), name


def nmap(path):
    for line in open(path, encoding="utf-8", errors="replace"):
        if not line.strip() or line.startswith("#"):
            continue
        h, _, name = line.strip().partition(" ")
        if HEX6.match(h) and name.strip():
            yield fmt(h), name.strip()


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    src = Path(sys.argv[1])
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "master_oui.db"
    tmp = out.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    con = sqlite3.connect(tmp)
    con.execute("create table oui_registry (oui text, manufacturer text, source text,"
                " unique (oui, manufacturer))")
    for name, fn, file in (("ieee", ieee, "oui.csv"), ("wireshark", wireshark, "manuf"),
                           ("nmap", nmap, "nmap-mac-prefixes")):
        rows = list(fn(src / file))
        if len(rows) < 10000:
            sys.exit(f"{file}: only {len(rows)} prefixes parsed — wrong or truncated file?")
        con.executemany("insert or ignore into oui_registry values (?, ?, ?)",
                        [(o, m, name) for o, m in rows])
        print(f"{name}: {len(rows)} prefixes")
    con.execute("create index oui_idx on oui_registry (oui)")
    con.execute("create index manuf_idx on oui_registry (manufacturer)")
    con.commit()
    n = con.execute("select count(*), count(distinct oui) from oui_registry").fetchone()
    con.close()
    tmp.replace(out)
    print(f"wrote {out}: {n[0]} rows, {n[1]} distinct prefixes")


if __name__ == "__main__":
    main()
