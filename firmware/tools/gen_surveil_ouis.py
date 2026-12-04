#!/usr/bin/env python3
"""Generate src/raw/surveil_ouis.h from master_oui.db (IEEE/Wireshark/Nmap merge).

Usage: python3 tools/gen_surveil_ouis.py [path/to/master_oui.db]
"""
import re
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "master_oui.db"
FLOCK_SRC = ROOT / "src/raw/flockyou_promiscious.cpp"
OUT = ROOT / "src/raw/surveil_ouis.h"

# Append new categories at the end so existing SC_* enum values stay stable.
CATS = ["flock", "flock_probable", "police", "alpr", "drone", "ring", "cctv", "fleet"]

# (exact manufacturer string in the DB, category, short label)
VENDORS = [
    ("Flock Safety",                                   "flock",  "Flock Safety"),
    ("Axon Enterprise, Inc.",                          "police", "Axon"),
    ("Motorola Solutions Inc.",                        "police", "Motorola Solutions"),
    ("Motorola Solutions Malaysia Sdn. Bhd.",          "police", "Motorola Solutions"),
    ("Digital Ally, Inc.",                             "police", "Digital Ally"),
    ("WatchGuard Video",                               "police", "WatchGuard Video"),
    ("ShotSpotter, Inc.",                              "police", "ShotSpotter"),
    ("CelleBrite Mobile Synchronization",              "police", "Cellebrite"),
    ("GENETEC Corporation",                            "police", "Genetec"),
    ("Genetec Inc.",                                   "police", "Genetec"),
    ("i-PRO Co., Ltd.",                                "police", "i-PRO"),
    ("Utility, Inc",                                   "police", "Utility BodyWorn"),
    ("Decatur Electronics",                            "police", "Decatur radar"),
    ("Harris Corporation",                             "police", "L3Harris radio"),
    ("Neology",                                        "alpr",   "Neology"),
    ("Kapsch Ag",                                      "alpr",   "Kapsch"),
    ("Verkada Inc",                                    "alpr",   "Verkada"),
    ("Avigilon Alta",                                  "alpr",   "Avigilon"),
    ("Sz Dji Technology Co.,Ltd",                      "drone",  "DJI"),
    ("DJI Osmo Technology Co., Ltd.",                  "drone",  "DJI"),
    ("SZ DJI Ronin Technology Co., Ltd.",              "drone",  "DJI"),
    ("Dji Baiwang Technology Co Ltd",                  "drone",  "DJI"),
    ("Parrot Sa",                                      "drone",  "Parrot"),
    ("Skydio Inc.",                                    "drone",  "Skydio"),
    ("Teal Drones, Inc.",                              "drone",  "Teal"),
    ("Ring LLC",                                       "ring",   "Ring"),
    ("Hangzhou Hikvision Digital Technology Co.,Ltd.", "cctv",   "Hikvision"),
    ("Prama Hikvision India Private Limited",          "cctv",   "Hikvision"),
    ("Hangzhou Ezviz Software Co.,Ltd.",               "cctv",   "Ezviz"),
    ("Zhejiang Dahua Technology Co., Ltd.",            "cctv",   "Dahua"),
    ("Zhejiang Dahua Technologyco.,Ltd",               "cctv",   "Dahua"),
    ("Zhejiang Dahua Zhilian Co.,Ltd",                 "cctv",   "Dahua"),
    ("Axis Communications AB",                         "cctv",   "Axis"),
    ("Hanwha Vision VietNam",                          "cctv",   "Hanwha"),
    ("Hanwha Vision Vietnam Company Limited",          "cctv",   "Hanwha"),
    ("Samsung Techwin Co.,Ltd",                        "cctv",   "Hanwha"),
    ("Zhejiang Uniview Technologies Co., Ltd.",        "cctv",   "Uniview"),
    ("Zhejiang Uniview Technologies Co.,Ltd.",         "cctv",   "Uniview"),
]

# Vehicle routers / rugged gear common in police cars — but also ambulances,
# utility trucks and buses, hence a separate category from "police".
# (SQL LIKE pattern on manufacturer, category, short label). Matches are
# printed so a too-broad pattern is easy to spot; a pattern with no MA-L
# hits is reported and skipped rather than aborting.
FLEET_PATTERNS = [
    ("Cradlepoint%",       "fleet", "Cradlepoint"),
    ("Sierra Wireless%",   "fleet", "Sierra Wireless"),
    ("Digi International%", "fleet", "Digi"),
    ("Getac%",             "fleet", "Getac"),
    ("Havis%",             "fleet", "Havis"),       # in-car laptop docks / consoles
    ("Inseego%",           "fleet", "Inseego"),     # MiFi / Skyus (FirstNet hotspots)
    ("Peplink%",           "fleet", "Peplink"),     # MAX Transit / BR1 vehicle routers
    ("Pepwave%",           "fleet", "Peplink"),
    ("Panasonic Connect%", "fleet", "Panasonic Toughbk"),
]
# Not listed, on purpose:
#   Getac, Whelen, Digi International: no MA-L prefix under their own name
#     (their radios carry the Wi-Fi module maker's OUI).
#   Cisco (IR829/IR1101 vehicle routers): Cisco owns hundreds of prefixes used
#     by every office AP and switch; matching them would alert constantly.
#   Kustom Signals, Applied Concepts (Stalker): MA-M/MA-S blocks only, which
#     this 24-bit table can't express.

CHIP_SHORT = {
    "Liteon Technology Corporation": "Liteon",
    "Universal Global Scientific Industrial., Ltd": "USI",
    "Silicon Laboratories": "SiLabs",
    "Espressif Inc.": "Espressif",
    "Samsung Electronics Co.,Ltd": "Samsung",
    "Atheros Communications, Inc.": "Atheros",
}

# Only full 24-bit MA-L style prefixes; MA-M/MA-S/IAB need longer matches.
OUI_RE = re.compile(r"^[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$")


def flock_list_ouis():
    src = FLOCK_SRC.read_text()
    block = re.search(r"target_ouis\[\]\s*=\s*\{(.*?)\};", src, re.S).group(1)
    block = re.sub(r"//[^\n]*", "", block)
    return [o.upper() for o in re.findall(r'"([0-9a-fA-F:]{8})"', block)]


def main():
    con = sqlite3.connect(DB)
    entries = {}  # oui -> (cat, label)

    for manuf, cat, label in VENDORS:
        rows = con.execute(
            "select oui from oui_registry where manufacturer = ?", (manuf,)
        ).fetchall()
        hits = [r[0] for r in rows if OUI_RE.match(r[0])]
        if not hits:
            sys.exit(f"no MA-L prefixes for {manuf!r} — DB changed?")
        for oui in hits:
            entries[oui] = (cat, label)

    for pattern, cat, label in FLEET_PATTERNS:
        rows = con.execute(
            "select oui, manufacturer from oui_registry where manufacturer like ?",
            (pattern,),
        ).fetchall()
        hits = [(o, m) for o, m in rows if OUI_RE.match(o)]
        if not hits:
            print(f"warning: no MA-L prefixes for {pattern!r} — skipped")
            continue
        for manuf in sorted({m for _, m in hits}):
            n = sum(1 for _, m in hits if m == manuf)
            print(f"  {label}: {n} x {manuf!r}")
        for oui, _ in hits:
            entries.setdefault(oui, (cat, label))

    # Community Flock list: label each prefix with its registered chip vendor.
    for oui in flock_list_ouis():
        if oui in entries:
            continue
        # Several sources may spell the vendor differently: prefer a spelling
        # with a short name, so labels don't depend on row order.
        names = sorted(r[0] for r in con.execute(
            "select manufacturer from oui_registry where oui = ?", (oui,)
        ))
        known = [n for n in names if n in CHIP_SHORT]
        chip = (CHIP_SHORT[known[0]] if known else names[0].split()[0]) if names else "Unregistered"
        entries[oui] = ("flock_probable", f"{chip} (Flock?)")

    lines = [
        "// GENERATED by tools/gen_surveil_ouis.py from master_oui.db — do not edit.",
        "// Surveillance-vendor OUIs (24-bit MA-L only), sorted for binary search.",
        "#pragma once",
        "#include <stdint.h>",
        "",
        "enum SurvCat : uint8_t {",
    ]
    lines += [f"  SC_{c.upper()} = {i}," for i, c in enumerate(CATS)]
    lines += [
        "};",
        "static const char* const SURV_CAT_NAMES[] = {"
        + ", ".join(f'"{c}"' for c in CATS) + "};",
        "",
        "struct SurvOuiMeta { uint8_t cat; const char* vendor; };",
        "",
        f"#define SURV_OUI_COUNT {len(entries)}",
        "// Keys in DRAM (non-const) so the IRAM sniffer callback can search them.",
        "static uint32_t surv_oui_keys[SURV_OUI_COUNT] = {",
    ]
    ordered = sorted(entries.items())
    for oui, (cat, label) in ordered:
        lines.append(f"  0x{oui.replace(':', '')},  // {label}")
    lines += ["};", "static const SurvOuiMeta surv_oui_meta[SURV_OUI_COUNT] = {"]
    for oui, (cat, label) in ordered:
        lines.append(f'  {{SC_{cat.upper()}, "{label}"}},')
    lines.append("};")
    OUT.write_text("\n".join(lines) + "\n")

    counts = {}
    for cat, _ in entries.values():
        counts[cat] = counts.get(cat, 0) + 1
    print(f"wrote {OUT.relative_to(ROOT)}: {len(entries)} prefixes", counts)


if __name__ == "__main__":
    main()
