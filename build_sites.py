#!/usr/bin/env python3
"""Parse 'EvE online sites.xlsx' into static/sites.json for the web app."""
import json
import os
import re
import openpyxl

HERE = os.path.dirname(os.path.abspath(__file__))
XLSX = os.path.join(HERE, "EvE online sites.xlsx")
OUT_DIR = os.path.join(HERE, "static")
OUT = os.path.join(OUT_DIR, "sites.json")

# Section headers found in the spreadsheet -> classification metadata
SECTION_META = {
    "**HIGH-SECURITY SPACE DATA SITES**":        {"sec": "highsec", "kind": "data"},
    "**HIGH-SECURITY SPACE RELIC SITES**":       {"sec": "highsec", "kind": "relic"},
    "**LOW-SECURITY SPACE DATA SITES**":         {"sec": "lowsec",  "kind": "data"},
    "**LOW-SECURITY SPACE RELIC SITES**":        {"sec": "lowsec",  "kind": "relic"},
    "**NULL-SEC & WORMHOLE DATA SITES**":        {"sec": "nullsec", "kind": "data"},
    "**NULL-SEC & WORMHOLE RELIC SITES**":       {"sec": "nullsec", "kind": "relic"},
    "**LESSER (High-Sec) GHOST SITES**":         {"sec": "highsec", "kind": "ghost"},
    "**STANDARD (Low-Sec) GHOST SITES**":        {"sec": "lowsec",  "kind": "ghost"},
    "**IMPROVED (Null-Sec) GHOST SITES**":       {"sec": "nullsec", "kind": "ghost"},
    "**SUPERIOR (Wormhole) GHOST SITES**":       {"sec": "wormhole","kind": "ghost"},
    "**DRONE DATA SITES**":                      {"sec": "any",     "kind": "data"},
    "**DRONE RELIC SITES**":                     {"sec": "any",     "kind": "relic"},
    "**HIGH-SECURITY STYLE DATA SITES**":        {"sec": "any",     "kind": "data"},
    "**HIGH-SECURITY STYLE RELIC SITES**":       {"sec": "any",     "kind": "relic"},
}

FACTIONS = [
    "Angel Cartel", "Blood Raider", "Guristas", "Sansha", "Serpentis",
    "Legion", "Rogue Drone", "Martian", "Jove", "AEGIS",
]


def detect_faction(name: str) -> str:
    for f in FACTIONS:
        if f.lower() in name.lower():
            return f
    if "drone" in name.lower():
        return "Rogue Drone"
    return "Other"


def tier_of(name: str) -> str:
    n = name.lower()
    for t in ("superior", "improved", "standard", "lesser", "central",
              "regional", "local"):
        if n.startswith(t):
            return t.capitalize()
    return ""


def parse_cans(cans: str):
    """'2x Angel Cartel Info Shard, 1x Com Tower' -> [{'name':..,'count':..}]"""
    out = []
    if not cans:
        return out
    for part in re.split(r",\s*(?=\d+x)", cans):
        m = re.match(r"\s*(\d+)\s*x\s+(.*)", part)
        if m:
            out.append({"count": int(m.group(1)), "name": m.group(2).strip()})
        elif part.strip():
            out.append({"count": 1, "name": part.strip()})
    return out


def main():
    wb = openpyxl.load_workbook(XLSX)
    ws = wb.worksheets[0]
    sites = []
    section = None
    for row in ws.iter_rows(min_row=2, values_only=True):
        name = (row[0] or "").strip() if isinstance(row[0], str) else row[0]
        if not name:
            continue
        if name.startswith("**"):
            section = SECTION_META.get(name.upper(), {"sec": "any", "kind": "other"})
            continue
        regions_raw = (row[1] or "").strip() if isinstance(row[1], str) else ""
        cans_raw = (row[2] or "").strip() if isinstance(row[2], str) else ""
        regions = [r.strip() for r in regions_raw.split(",") if r.strip()]
        sites.append({
            "name": name,
            "section": name and (section or {}).get("kind", "other"),
            "secClass": (section or {}).get("sec", "any"),
            "siteType": (section or {}).get("kind", "other"),
            "faction": detect_faction(name),
            "tier": tier_of(name),
            "regions": regions,
            "cans": parse_cans(cans_raw),
        })

    unique_regions = sorted({r for s in sites for r in s["regions"]})
    data = {"generated_from": "EvE online sites.xlsx",
            "siteCount": len(sites),
            "regions": unique_regions,
            "sites": sites}
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    print(f"Wrote {len(sites)} sites to {OUT}")
    print(f"{len(unique_regions)} distinct region entries")


if __name__ == "__main__":
    main()
