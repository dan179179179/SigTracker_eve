#!/usr/bin/env python3
"""Parse 'EvE online sites.xlsx' into static/sites.json for the web app.

Spreadsheet layout (as of the manual rework of the sheet):

  Sheet "MAIN"
    row 1 header:  Site Name | <regions / wormholes> | security | Can Names & Exact Number of Cans
    section rows   a single cell starting with "**", e.g. "**LOW-SECURITY SPACE DATA SITES**".
                   They carry no data, they only label the block below them.
    site rows      col A = site name, col B = comma separated list of regions *and*
                   individual wormhole systems ("A-R00001" … "F-R00030"),
                   col C = security class ("high-sec" / "low-sec" / "null-sec" / "any"),
                   col D = comma separated cans, each "Nx <container name>".
    plain sub-headers (no "**") group the last block: "SPECIAL", "SLEEPER CACHES".
    "*" in the region column means "every known system" (Silent Battleground).
    "N/A for now" in the can column means the cans are not documented yet.

  Sheet "Silent Battleground"
    Two columns, no header: wormhole system name (J-space) -> solar system ID.
    These are the 33 systems that host the "Silent Battleground" site.
"""
import json
import os
import re
import openpyxl

HERE = os.path.dirname(os.path.abspath(__file__))
XLSX = os.path.join(HERE, "EvE online sites.xlsx")
OUT_DIR = os.path.join(HERE, "static")
OUT = os.path.join(OUT_DIR, "sites.json")

MAIN_SHEET = "MAIN"
BATTLEGROUND_SHEET = "Silent Battleground"

# Display classification rules requested for the tracker / stats pages:
#   * Sleeper Caches (Limited / Standard / Superior)  -> Relic sites
#   * Silent Battleground                             -> Relic site
#   * Ghost sites, i.e. the Covert Research Facilities -> Data sites
#     ("ghost": True below keeps a "Ghost site" tag visible next to the type)
#   * AEGIS Capital Ship Security Facility             -> Data site
#     (handled by OVERRIDES below)
#
# Section headers found in the spreadsheet -> classification metadata.
# The per-row "security" column is authoritative; this mapping is only used
# when that column is empty (sub-headers such as SPECIAL / Silent Battleground).
# The in-game Covert Research Facilities are ghost-site *components*, but
# they are data-type sites (they contain data cans), so they are displayed
# under "Data site" together with the faction mainframes/data fortresses.
#
# NOTE: the sheet lists both the Covert Research Facilities and the Sleeper
# Caches inside sections whose own kind does not match how they must be
# displayed (the caches sit under "**HIGH-SECURITY STYLE RELIC SITES**", but
# the facilities live under "*GHOST SITES*" sections which carry no data/relic
# kind at all).  Therefore GHOST_SECTION_KINDS / CACHE_NAMES below pin the
# display kind explicitly instead of relying on the section header alone.
GHOST_SECTION_KINDS = {"sec": "any", "kind": "data", "ghost": True}

# Site names that must always be displayed as relic sites (Sleeper Caches).
CACHE_NAMES = {"limited sleeper cache", "standard sleeper cache",
               "superior sleeper cache"}

SECTION_META = {
    "**HIGH-SECURITY SPACE DATA SITES**":        {"sec": "highsec", "kind": "data"},
    "**HIGH-SECURITY SPACE RELIC SITES**":       {"sec": "highsec", "kind": "relic"},
    "**LOW-SECURITY SPACE DATA SITES**":         {"sec": "lowsec",  "kind": "data"},
    "**LOW-SECURITY SPACE RELIC SITES**":        {"sec": "lowsec",  "kind": "relic"},
    "**NULL-SEC & WORMHOLE DATA SITES**":        {"sec": "nullsec", "kind": "data"},
    "**NULL-SEC & WORMHOLE RELIC SITES**":       {"sec": "nullsec", "kind": "relic"},
    "**LESSER (High-Sec) GHOST SITES**":         {"sec": "highsec", "kind": "data", "ghost": True},
    "**STANDARD (Low-Sec) GHOST SITES**":        {"sec": "lowsec",  "kind": "data", "ghost": True},
    "**IMPROVED (Null-Sec) GHOST SITES**":       {"sec": "nullsec", "kind": "data", "ghost": True},
    "**SUPERIOR (Wormhole) GHOST SITES**":       {"sec": "wormhole","kind": "data", "ghost": True},
    "**DRONE DATA SITES**":                      {"sec": "nullsec", "kind": "data"},
    "**DRONE RELIC SITES**":                     {"sec": "nullsec", "kind": "relic"},
    "**HIGH-SECURITY STYLE DATA SITES**":        {"sec": "highsec", "kind": "data"},
    "**HIGH-SECURITY STYLE RELIC SITES**":       {"sec": "highsec", "kind": "relic"},
}

# Plain (non "**") sub-headers inside the last block.  Rows underneath inherit
# their kind unless the row itself says otherwise.
#
# Display grouping requested for the tracker/stats pages:
#   * Sleeper Caches (Limited / Standard / Superior) -> Relic sites
#   * Silent Battleground                            -> Relic site
#   * Covert Research Facilities (ghost sites)       -> Data sites
#     (handled through SECTION_META above, "ghost": True marks them so the
#      UI can still show a "Ghost site" tag next to the type name)
#   * AEGIS Capital Ship Security Facility           -> Data site
#     (handled by OVERRIDES below)
SUBSECTION_META = {
    "SPECIAL":         {"kind": "relic"},
    "SLEEPER CACHES":  {"kind": "relic"},
}

# Per-row display-classification overrides (site name -> metadata).
OVERRIDES = {
    "AEGIS Capital Ship Security Facility": {"kind": "data", "ghost": True},
}

GHOST_SECTION_RE = re.compile(r"GHOST\s+SITES", re.I)


def is_ghost_section(header: str) -> bool:
    """True for the spreadsheet's ghost-site section headers.

    Matched loosely so a renamed/re-tiered header (e.g. "LESSER GHOST SITES")
    keeps classifying its rows as data-type ghost sites.
    """
    return bool(header) and bool(GHOST_SECTION_RE.search(header))


def is_cache_site(name: str) -> bool:
    """True for the Sleeper Caches, which are always displayed as relic sites."""
    low = name.strip().lower()
    return low in CACHE_NAMES or low.endswith("sleeper cache")

# Values accepted in the "security" column -> internal bucket used by app.py
SECURITY_ALIASES = {
    "high-sec": "highsec", "highsec": "highsec", "hs": "highsec",
    "low-sec": "lowsec", "lowsec": "lowsec", "ls": "lowsec",
    "null-sec": "nullsec", "nullsec": "nullsec", "0.0": "nullsec",
    "null": "nullsec",
    "wormhole": "wormhole", "j-space": "wormhole", "wh": "wormhole",
    "any": "any", "": "any",
}

FACTIONS = [
    "Angel Cartel", "Blood Raider", "Guristas", "Sansha", "Serpentis",
    "Legion", "Rogue Drone", "Martian", "Jove", "AEGIS", "Sleeper",
]

TIERS = ["Local", "Regional", "Central", "Lesser", "Standard", "Improved",
         "Superior", "Crumbling", "Decayed", "Ruined", "Abandoned",
         "Limited"]

# Wormhole systems listed directly in the region column, e.g. "C-R000013".
# The sheet is not consistent about how many digits it pads with (both
# "C-R00009" and "C-R000013" appear), so anything after "-R" is accepted.
WORMHOLE_RE = re.compile(r"^[A-Z]-R\d+$", re.I)
# "Class 1 WH Space"-style entries from the previous formatting of the sheet.
CLASS_WH_RE = re.compile(r"^class\s+\d", re.I)
ALL_SPACE_TOKENS = {"*", "all", "all space", "new eden", "everywhere"}
NO_DATA_TOKENS = {"n/a", "n/a for now", "na", "none", "-", ""}


def text(value) -> str:
    """Cell value -> stripped string (numbers kept as text)."""
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def detect_faction(name: str) -> str:
    low = name.lower()
    for f in FACTIONS:
        if f.lower() in low:
            return f
    if "drone" in low:
        return "Rogue Drone"
    if "sleeper" in low or "battleground" in low:
        return "Sleeper"
    return "Other"


def tier_of(name: str) -> str:
    low = name.lower()
    for t in TIERS:
        if low.startswith(t.lower()):
            return t
    return ""


def parse_cans(cans: str):
    """'2x Angel Cartel Info Shard, 1x Com Tower' -> [{'name':..,'count':..}]

    Parenthesised notes are kept out of the container name and returned
    separately as 'note' so the UI can show them without breaking the
    "Nx <name>" display.
    """
    out = []
    if not cans:
        return out
    if cans.strip().lower() in NO_DATA_TOKENS:
        return out
    # Split on commas, but never inside parentheses (the AEGIS row has a
    # note containing a comma).
    parts, buf, depth = [], "", 0
    for ch in cans:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)

    for part in parts:
        part = part.strip(" .")
        if not part or part.lower() in NO_DATA_TOKENS:
            continue
        m = re.match(r"^(\d+)\s*x\s+(.*)$", part, flags=re.I)
        count, rest = (int(m.group(1)), m.group(2)) if m else (1, part)
        note = ""
        nm = re.search(r"\((.*?)\)", rest)
        if nm:
            note = nm.group(1).strip()
            rest = (rest[:nm.start()] + " " + rest[nm.end():])
        entry = {"count": count, "name": re.sub(r"\s+", " ", rest).strip()}
        if note:
            entry["note"] = note
        out.append(entry)
    return out


def split_regions(raw: str):
    """Region column -> (regions, wormholes, everywhere_flag)."""
    regions, wormholes = [], []
    everywhere = False
    for token in raw.split(","):
        token = re.sub(r"\s+", " ", token).strip()
        if not token:
            continue  # the sheet contains stray empty entries ("..., , ...")
        if token.lower() in ALL_SPACE_TOKENS:
            everywhere = True
            continue
        if CLASS_WH_RE.match(token):
            continue  # superseded by the explicit wormhole systems
        if WORMHOLE_RE.match(token):
            if token not in wormholes:
                wormholes.append(token)
            continue
        if token not in regions:
            regions.append(token)
    return regions, wormholes, everywhere


def sec_bucket(raw: str, section: dict) -> str:
    value = (raw or "").strip().lower()
    if value in SECURITY_ALIASES:
        return SECURITY_ALIASES[value]
    if value:
        return value.replace("-", "").replace(" ", "")
    return (section or {}).get("sec", "any")


def read_battleground(wb):
    """Sheet 'Silent Battleground' -> [{'name', 'system_id'}]."""
    if BATTLEGROUND_SHEET not in wb.sheetnames:
        return []
    systems = []
    for row in wb[BATTLEGROUND_SHEET].iter_rows(values_only=True):
        name = text(row[0]) if row else ""
        sid = text(row[1]) if len(row) > 1 else ""
        if not name:
            continue
        if not re.match(r"^J\d+$", name, re.I):
            continue  # skip header/label rows
        systems.append({"name": name,
                        "system_id": int(sid) if sid.isdigit() else None})
    return systems


def main():
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    ws = wb[MAIN_SHEET] if MAIN_SHEET in wb.sheetnames else wb.worksheets[0]

    battleground = read_battleground(wb)
    battleground_names = [s["name"] for s in battleground]

    sites = []
    section = None
    subsection = None
    for row in ws.iter_rows(min_row=2, values_only=True):
        cells = list(row) + [None] * 4
        name = text(cells[0])
        if not name:
            continue
        upper = name.upper()
        if upper.startswith("**"):
            meta = SECTION_META.get(upper)
            if meta is None and is_ghost_section(upper):
                # Any "* GHOST SITES" block -> data-type ghost sites.
                meta = dict(GHOST_SECTION_KINDS)
            meta = meta or {"sec": "any", "kind": "other"}
            section = dict(meta, title=upper.strip("* ").title())
            subsection = None
            continue
        if not text(cells[1]) and not text(cells[3]):
            candidate = SUBSECTION_META.get(upper)
            if candidate is None and section is None:
                continue
            # plain grouping header line ("SPECIAL", "SLEEPER CACHES") — the
            # sheet also uses bare site names as group labels here.
            subsection = candidate or {"kind": (section or {}).get("kind")}
            subsection["title"] = upper.title()
            continue

        regions_raw = text(cells[1])
        security_raw = text(cells[2])
        cans_raw = text(cells[3])
        regions, wormholes, everywhere = split_regions(regions_raw)
        # "*" in the region column used to mean "every known system"; for
        # sites listed on the "Silent Battleground" sheet it actually means
        # "only the systems from that sheet", so restrict them accordingly.
        restricted_to_systems = False
        if everywhere and battleground_names:
            wormholes = list(battleground_names)
            restricted_to_systems = True
        kind = ((subsection or {}).get("kind")
                or (section or {}).get("kind", "other"))
        # Per-row overrides (e.g. AEGIS -> data site) win over the section.
        override = OVERRIDES.get(name)
        if override:
            kind = override.get("kind", kind)
        ghost = bool((override or {}).get("ghost")
                     or (section or {}).get("ghost")
                     or is_ghost_section((section or {}).get("title", "")))
        # Sleeper Caches are always displayed as relic sites, whatever block of
        # the sheet they happen to be listed under.
        if is_cache_site(name):
            kind = "relic"
        # Ghost sites (the Covert Research Facilities) contain data cans, so
        # they are displayed as data sites even when the surrounding sheet
        # block is a relic one.
        if ghost and not override:
            kind = "data"
        if not security_raw and not regions_raw and not cans_raw:
            continue  # nothing known about this line
        group = ((subsection or {}).get("title")
                 or (section or {}).get("title", ""))
        sites.append({
            "name": name,
            "section": (section or {}).get("kind", "other"),
            "group": group,
            "secClass": sec_bucket(security_raw, section),
            "siteType": kind,
            "isGhostComponent": ghost,
            "faction": detect_faction(name),
            "tier": tier_of(name),
            "regions": regions,
            "wormholes": wormholes,
            "everywhere": everywhere,
            "restricted_to_systems": restricted_to_systems,
            "cans": parse_cans(cans_raw),
        })

    unique_regions = sorted({r for s in sites for r in s["regions"]})
    # The wormhole list only contains the real systems from the MAIN sheet's
    # region column (A-R00001 … F-R00030).  The Silent Battleground J-systems
    # are *not* merged in here: they belong to a single system-restricted
    # site and live on their own ("silentBattlegroundSystems"), so the UI can
    # keep both lists separate instead of drowning the datalist in 33 names.
    unique_wormholes = sorted({w for s in sites if not s.get("restricted_to_systems")
                               for w in s["wormholes"]})
    data = {"generated_from": os.path.basename(XLSX),
            "siteCount": len(sites),
            "regions": unique_regions,
            "wormholes": unique_wormholes,
            "silentBattlegroundSystems": battleground,
            "sites": sites}
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1)
    print(f"Wrote {len(sites)} sites to {OUT}")
    print(f"{len(unique_regions)} distinct regions, "
          f"{len(unique_wormholes)} wormhole systems referenced")
    if battleground:
        print(f"{len(battleground)} Silent Battleground systems "
              f"from sheet '{BATTLEGROUND_SHEET}'")


if __name__ == "__main__":
    main()
