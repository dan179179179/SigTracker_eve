#!/usr/bin/env python3
"""
Exploration Site Statistics Collector for EVE Online.

- Simple authentication: the user enters their character name and, optionally,
  the Authorization bearer token they want the app to use ("Bearer <token>" or
  just "<token>"). The name is resolved to a character ID via ESI POST
  /universe/ids/, the character's current solar-system ID is fetched with
  GET /characters/{id}/location/ using that user-supplied token and converted
  back to a system name with POST /universe/names/ for display.
  (EVE SSO / OAuth remains available as an alternative token source.)
- Session tracking: pasted signatures from the in-game overview/scan window
  are parsed, classified (cosmic anomaly / data / relic / ghost ...) and the
  capsuleer's position on the site is tracked over time.
- Voice advice via Web Speech API (browser TTS): when a new system is entered
  the app speaks "Please paste the current number of signatures".
- Aggregated statistics: unscanned signatures (which will appear as cosmic
  anomalies), counts of each relic and data site type.
- Site availability lookup: given the pilot's region and the current system
  security status, shows which exploration sites may appear (from the table
  provided in the repository: 'EvE online sites.xlsx' -> static/sites.json).
"""

import json
import os
import re
import secrets
import sqlite3
import time
from urllib.parse import urlencode

import requests
from flask import (Flask, jsonify, redirect, render_template, request,
                   session, url_for)
from markupsafe import Markup

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EXPLORDB_PATH", os.path.join(BASE_DIR, "explor.db"))

# ---------------------------------------------------------------------------
# ESI endpoints (public API — no authentication required)
# ---------------------------------------------------------------------------
ESI_BASE = "https://esi.evetech.net/latest"
ESI_IDS_URL = "https://esi.evetech.net/universe/ids"        # names -> ids
ESI_NAMES_URL = "https://esi.evetech.net/universe/names"    # ids -> names

# Routes that capsuleers whose alliance is not REQUIRED_ALLIANCE may still use
PUBLIC_PATHS = {"/auth/login", "/auth/logout", "/auth/token", "/health"}

# Only members of this alliance (resolved through the ESI history endpoints
# below) are allowed past the landing page into the site itself.
REQUIRED_ALLIANCE = os.environ.get("REQUIRED_ALLIANCE", "EvE-Scout Enclave")
# Character that gets the extra admin panel (all statistics visible).
ADMIN_CHARACTER = os.environ.get("ADMIN_CHARACTER", "Rebellion Amak")


def is_admin_character(character):
    """True when the identified capsuleer is the designated admin character.
    Comparison ignores surrounding whitespace and letter case."""
    if not character:
        return False
    name = (character.get("name") or "").strip()
    return bool(name) and name.lower() == ADMIN_CHARACTER.strip().lower()

# ESI compatibility date used on authenticated calls (per the sample
# integration: header X-Compatibility-Date: 2026-11-19).
ESI_COMPAT_DATE = os.environ.get("ESI_COMPAT_DATE", "2026-11-19")

# ---------------------------------------------------------------------------
# EVE SSO (OAuth2 authorization-code flow with PKCE) — used to obtain an
# access token so private endpoints like GET /characters/{id}/location/
# can be called with:  Authorization: Bearer <token>
# Register your app at https://developers.eveonline.com and set the env vars
# (with callback URL http://localhost:5000/auth/callback):
#   EVE_CLIENT_ID / EVE_CALLBACK_URL
# ---------------------------------------------------------------------------
SSO_AUTHORIZE_URL = "https://login.eveonline.com/v2/oauth/authorize/"
SSO_TOKEN_URL = "https://login.eveonline.com/v2/oauth/token/"
SSO_CLIENT_ID = os.environ.get("EVE_CLIENT_ID", "")
SSO_CALLBACK_URL = os.environ.get(
    "EVE_CALLBACK_URL", "http://localhost:5000/auth/callback")
SSO_SCOPES = ["esi-characters.read_contacts.v1",
              "esi-location.read_location.v1",
              "esi-location.read_ship_type.v1",
              "esi-search.search_structures.v1",
              "esi-skills.read_skills.v1"]


def _pkce_pair():
    """Return (verifier, challenge) for the SSO PKCE extension."""
    verifier = secrets.token_urlsafe(64)[:128]
    import base64
    import hashlib
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge

# Point template/static folders at this file's directory so the app works
# no matter which working directory it is launched from (fixes
# TemplateNotFound: index.html when started from another folder on Windows).
app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# ---------------------------------------------------------------------------
# Site database (generated from the spreadsheet in this repository)
# ---------------------------------------------------------------------------
SITES_FILE = os.path.join(BASE_DIR, "static", "sites.json")
if not os.path.exists(SITES_FILE):
    from build_sites import main as _build_sites
    _build_sites()
with open(SITES_FILE, encoding="utf-8") as fh:
    SITE_DB = json.load(fh)

# Sites that are not tied to a region but to one individual wormhole system
# (the spreadsheet lists them on the "Silent Battleground" sheet).
BATTLEGROUND_SYSTEMS = {s["name"].upper(): s
                        for s in SITE_DB.get("silentBattlegroundSystems", [])}


def sec_bucket(sec_status):
    """Map a numeric security status to a bucket used by the sheet sections."""
    if sec_status is None:
        return "any"
    if sec_status >= 0.5:
        return "highsec"
    if sec_status > 0.0:
        return "lowsec"
    return "nullsec"


SEC_LABELS = {"highsec": "High-Sec (≥0.5)", "lowsec": "Low-Sec (0.1–0.4)",
              "nullsec": "Null-Sec (≤0.0)", "wormhole": "Wormhole space",
              "j-space": "Wormhole space", "any": "Any"}

KIND_LABELS = {"data": "Data site", "relic": "Relic site",
               "ghost": "Ghost-site component", "cache": "Relic site",
               "special": "Relic site", "other": "Other site"}
# Display order of the groups in /api/possible_sites.
KIND_ORDER = ["data", "relic", "ghost", "other"]

# --------------------------------------------------------------------------
# Display classification rules (tracker & stats pages):
#   * Sleeper Caches (Limited / Standard / Superior)   -> Relic sites
#   * Silent Battleground                              -> Relic site
#   * Ghost sites, i.e. the Covert Research Facilities -> Data sites
#   * AEGIS Capital Ship Security Facility             -> Data site
# `normalise_site` re-applies them at load time so a stale static/sites.json
# (generated by an older build_sites.py) cannot leak a wrong grouping.
# --------------------------------------------------------------------------
CACHE_NAMES = {"limited sleeper cache", "standard sleeper cache",
               "superior sleeper cache"}
GHOST_NAME_RE = re.compile(r"covert research|ghost site", re.I)
GHOST_SECTION_RE = re.compile(r"GHOST\s+SITES", re.I)


def is_cache_site(site) -> bool:
    """Sleeper Caches are always shown as relic sites."""
    low = (site.get("name") or "").strip().lower()
    return low in CACHE_NAMES or low.endswith("sleeper cache")


def is_ghost_site(site) -> bool:
    """Ghost-site components: Covert Research Facilities & the AEGIS facility."""
    if site.get("isGhostComponent"):
        return True
    text = " ".join([(site.get("name") or ""), (site.get("group") or "")])
    return bool(GHOST_NAME_RE.search(text)) or bool(GHOST_SECTION_RE.search(text))


def normalise_site(site):
    """Pin the display kind of the special site families (in place)."""
    if is_cache_site(site):
        site["siteType"] = "relic"
        site["isGhostComponent"] = False
    elif is_ghost_site(site):
        # Ghost sites hold data containers -> grouped under "Data site".
        site["siteType"] = "data"
        site["isGhostComponent"] = True
    return site


for _site in SITE_DB.get("sites", []):
    normalise_site(_site)


def _site_in_region(site, region):
    """Does this spreadsheet row list the given region / wormhole system?"""
    if site.get("everywhere"):
        return True
    needle = region.strip().lower()
    if any(needle == r.strip().lower() for r in site.get("regions", [])):
        return True
    if any(needle == w.strip().lower() for w in site.get("wormholes", [])):
        return True
    # tolerate the legacy "All Low-Security"-style catch-all entries
    return any("all low-security" in r.lower() for r in site.get("regions", []))


def possible_sites(region=None, sec_status=None, is_wormhole=False, system=None):
    """Return sites that may appear for the given region + security status.

    The reworked spreadsheet stores the security class per row ("security"
    column) and lists wormhole systems explicitly instead of the old
    "Class N WH Space" placeholders, so both are matched here.

    ``system`` is the name (or id) of the current star system; it is used to
    gate systems-restricted sites such as the Silent Battleground, which the
    spreadsheet's "Silent Battleground" sheet only lists for 33 wormhole
    systems.
    """
    bucket = "wormhole" if is_wormhole else sec_bucket(sec_status)
    sys_key = (system or "").strip().upper()
    # Is the pilot currently sitting in one of the systems listed on the
    # "Silent Battleground" sheet of the spreadsheet?
    in_battleground = sys_key in BATTLEGROUND_SYSTEMS
    out = []
    for s in SITE_DB["sites"]:
        # Sites tied to specific individual systems (e.g. the Silent
        # Battleground) are only possible while in one of those systems —
        # never merely because the region/security bucket matches.
        if s.get("restricted_to_systems"):
            allowed = {w.strip().upper() for w in s.get("wormholes", [])}
            if not sys_key or sys_key not in allowed:
                continue
        sc = s["secClass"]
        if region:
            if not _site_in_region(s, region):
                continue
        if is_wormhole:
            sec_match = (sc in ("wormhole", "nullsec", "any")
                         or bool(s.get("wormholes")) or s.get("everywhere"))
        elif bucket == "nullsec":
            sec_match = sc in ("nullsec", "any")
        elif bucket == "lowsec":
            sec_match = sc in ("lowsec", "nullsec", "any")
        elif bucket == "highsec":
            sec_match = sc in ("highsec", "any")
        else:
            sec_match = True
        if sec_match:
            out.append(s)
    return out

# ---------------------------------------------------------------------------
# Signature classification
# ---------------------------------------------------------------------------
SIGNATURE_RULES = [
    ("Cosmic Anomaly", ("anomaly",)),
    ("Data Site", ("data site", "mainframe", "virus test", "data processing",
                   "shattered life-support", "data terminal",
                   "production installation", "backup server", "minor shipyard",
                   "spark transmitter", "communication node", "data fortress",
                   "research and development", "server farm", "databank",
                   "surveillance site", "covert research")),
    ("Relic Site", ("relic site", "excavation", "particle accelerator",
                    "burial site", "campsite", "mining installation",
                    "monitoring outpost", "abandoned mine", "laboratory",
                    "engineering facility", "instrument camp", "cache",
                    "antiquated outpost", "monument site", "refinery",
                    "watchtower", "test site", "shipyard", "bunker",
                    "installation", "outpost", "facility")),
    ("Ghost Site", ("mass wreck", "derelic entrance", "debris",
                    "wormhole cluster", "sleepers")),
    ("Wormhole", ("wormhole", "j-space", "k-space")),
    ("Rogue Structures", ("beacon", "buoy", "anchor node", "structure",
                          "uplink", "gate")),
    ("Gas Cloud", ("gas cloud", "enriched", "common", "simple", "complex",
                   "basic")),
    ("Radiation/Rift", ("radiation", "thermal", "electric", "plasma",
                        "gravimetric", "exotic", "dark", "fissure", "rift")),
    ("Derelict", ("derelict",)),
    ("Mission", ("mission", "storyline")),
]


def classify_signature(name):
    n = name.lower()
    if n.startswith("data site"):
        return "Data Site"
    if n.startswith("relic site"):
        return "Relic Site"
    # Overview-window kind columns copied on their own ("Combat Site",
    # "Gas Site", plain "Cosmic Signature" rows without a site name).
    if n == "combat site":
        return "Combat Site"
    if n == "gas site":
        return "Gas Cloud"
    if n in ("cosmic signature", "cosmic anomaly"):
        return "Cosmic Anomaly"
    for label, keys in SIGNATURE_RULES:
        for k in keys:
            if k in n:
                return label
    return "Other"


# Columns that can appear in an EVE overview/scan-window copy besides the
# site name itself (e.g. "HIO-921\tCosmic Signature\tCombat Site\t\t35.8%\t11.03 AU")
SIG_KIND_COLUMNS = {
    "cosmic signature", "cosmic anomaly", "data site", "relic site",
    "ghost site", "combat site", "gas site", "mission site", "wormhole",
    "anomaly", "signature", "derelict site", "debris site",
}


def _parse_sig_line(raw):
    """Turn one copied overview/scan-window row into a signature record.

    Understands both the plain scan-window style
        Data Site - Local Angel Cartel Mainframe
    and the tab/space separated overview export style
        FKR-623   Cosmic Signature            0.0%    9.74 AU
        HIO-921   Cosmic Signature  Combat Site       35.8%   11.03 AU
    returning {"code","name","kind","percent","distance","raw","type"} or
    None when the line carries no recognisable signature.
    """
    code = percent = distance = ""
    # The clipboard copy of the overview window is tab-separated, but some
    # clients collapse the tabs to runs of spaces — treat wide gaps as
    # column separators too so both styles parse identically.
    cells = [c.strip() for c in re.split(r"\t|\s{2,}", raw.strip()) if c.strip()]
    if len(cells) > 1:
        rest = []
        for c in cells:
            if re.fullmatch(r"[A-Z]{3}-\d{3}", c):
                code = code or c
            elif re.fullmatch(r"[\d.,]+\s?%", c):
                percent = percent or c
            elif re.fullmatch(r"[\d.,]+\s?(m|km|au)", c, re.I):
                distance = distance or c
            elif c.lower() in SIG_KIND_COLUMNS:
                rest.append(c)          # keep kind columns, drop later
            else:
                rest.append(c)
        # Prefer the last column that looks like a real site name; skip
        # generic kind labels such as "Cosmic Signature".
        name = ""
        for c in reversed(rest):
            low = c.lower()
            if low == "cosmic signature" or low == "cosmic anomaly":
                continue
            if low in SIG_KIND_COLUMNS:
                name = name or c       # e.g. "Gas Site" standing alone
                continue
            name = c
            break
        if not name:
            name = next((c for c in rest if c), "")
        kind = next((c for c in rest if c.lower() in SIG_KIND_COLUMNS), "")
    else:
        name = raw.strip()
        m = re.search(r"([\d.,]+\s?%)", name)
        if m:
            percent = m.group(1)
        m = re.search(r"([\d.,]+\s?(?:m|km|au))\b", name, re.I)
        if m:
            distance = m.group(1)
        m = re.match(r"^([A-Z]{3}-\d{3})\s+", name)
        if m:
            code = m.group(1)
            name = name[m.end():].strip()
        kind = ""
        for kw in sorted(SIG_KIND_COLUMNS, key=len, reverse=True):
            if kw in name.lower() and kw not in ("signature", "anomaly"):
                kind = name[name.lower().index(kw):]
                break

    # Clean up leftover noise for classification/display
    clean = name
    if percent:
        clean = clean.replace(percent, " ")
    if distance:
        clean = clean.replace(distance, " ")
    clean = re.sub(r"\s+", " ", clean).strip(" -\t")
    if not clean:
        return None
    sig_type = classify_signature(clean)
    return {"code": code, "name": clean, "kind": kind, "percent": percent,
            "distance": distance, "raw": clean, "type": sig_type}


def parse_pasted_signatures(text):
    """Parse text pasted straight from the in-game scan window / overview.

    Handles lines like:
        Data Site - Local Angel Cartel Mainframe
        R 16m  L  Cosmic Signature  ...   (overview style)
        D 22km  Relic Site - Ruined Blood Raider Excavation
        FKR-623\tCosmic Signature\t\t\t0.0%\t9.74 AU   (tabbed overview)
    """
    sigs = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        sig = _parse_sig_line(raw)
        if sig and len(sig["name"]) >= 4:
            sigs.append(sig)
    return sigs


# ---------------------------------------------------------------------------
# SQLite storage
# ---------------------------------------------------------------------------

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS characters (
        character_id INTEGER PRIMARY KEY,
        name TEXT, corporation_id INTEGER, corporation_name TEXT,
        alliance_id INTEGER, alliance_name TEXT,
        last_login REAL
    );
    CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        character_id INTEGER, character_name TEXT,
        started_at REAL, ended_at REAL
    );
    CREATE TABLE IF NOT EXISTS observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER, character_id INTEGER,
        ts REAL,
        system_id INTEGER, system_name TEXT, security REAL,
        region_name TEXT, is_wormhole INTEGER,
        ship_type_id INTEGER, ship_type_name TEXT,
        total_signatures INTEGER,
        unscanned INTEGER,
        scanned_data INTEGER, scanned_relic INTEGER, scanned_ghost INTEGER,
        other_types TEXT,
        detail TEXT
    );
    CREATE TABLE IF NOT EXISTS site_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id INTEGER, sig_name TEXT, sig_type TEXT,
        first_seen REAL, last_seen REAL, cleared INTEGER DEFAULT 0,
        sig_code TEXT
    );
    CREATE TABLE IF NOT EXISTS system_scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id INTEGER, character_id INTEGER,
        system_id INTEGER, system_name TEXT, security REAL,
        region_name TEXT, is_wormhole INTEGER,
        ship_type_name TEXT,
        initial_count INTEGER,
        first_ts REAL, updated_ts REAL,
        total_pastes INTEGER DEFAULT 1,
        remaining_unscanned INTEGER,
        completed INTEGER DEFAULT 0,
        completed_ts REAL,
        detail TEXT
    );
    CREATE TABLE IF NOT EXISTS site_loot (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER, character_id INTEGER,
        system_name TEXT, sig_code TEXT, sig_key TEXT, sig_name TEXT,
        site_name TEXT,
        cans TEXT,
        complete INTEGER DEFAULT 0,
        first_ts REAL, updated_ts REAL
    );
    """)
    try:
        c.execute("ALTER TABLE site_entries ADD COLUMN sig_code TEXT")
    except sqlite3.OperationalError:
        pass  # column already present
    c.commit()
    c.close()


init_db()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def esi_get(path, params=None):
    headers = {"Accept": "application/json",
               "User-Agent": "EveExplorationStats/1.0 (contact: local dev)"}
    # ESI occasionally answers 5xx for perfectly valid public endpoints;
    # a couple of quick retries keeps transient errors from blanking out
    # the capsuleer status panel.
    for attempt in range(3):
        try:
            r = requests.get(ESI_BASE + path, headers=headers, params=params,
                             timeout=15)
        except requests.RequestException:
            if attempt == 2:
                return None
            time.sleep(0.4)
            continue
        if r.status_code == 200:
            return r.json()
        if r.status_code < 500 or attempt == 2:
            return None
        time.sleep(0.4)
    return None


def esi_post(url, payload):
    """POST a JSON body to an ESI endpoint (e.g. /universe/ids/,
    /universe/names/). Returns parsed JSON or None on failure."""
    headers = {"Accept": "application/json",
               "Content-Type": "application/json",
               "User-Agent": "EveExplorationStats/1.0 (contact: local dev)"}
    try:
        r = requests.post(url, headers=headers, json=payload, timeout=15)
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    return r.json()


def normalize_bearer_token(raw):
    """Accept a token pasted by the user and return the bare access token.

    Users usually copy the whole header value, so both forms are handled:
        "Bearer 123"            -> "123"
        "bearer eyJhbGci..."    -> "eyJhbGci..."
        "eyJhbGciOiJIUzI1NiIs.."-> "eyJhbGciOiJIUzI1NiIs.."
    """
    if not raw:
        return ""
    token = str(raw).strip()
    m = re.match(r"^bearer\s+(.+)$", token, flags=re.IGNORECASE)
    if m:
        token = m.group(1).strip()
    return token.strip('"').strip("'").strip()


def _sso_headers():
    """Headers for an authenticated ESI call using the stored access token —
    mirrors the sample integration:

        Authorization: Bearer <access_token>
        X-Compatibility-Date: 2026-11-19
        Accept: application/json

    The token is supplied by the user (login form / API body) or obtained
    through the EVE SSO redirect. Returns None when no token is available."""
    tok = session.get("sso") or {}
    token = tok.get("access_token")
    if not token:
        return None
    # Refresh the token if it is about to expire and we have a refresh token.
    # Tokens pasted by the user are used verbatim (no refresh material).
    if not tok.get("manual") and tok.get("refresh_token") \
            and tok.get("expires_at", 0) - 30 < time.time():
        refreshed = _sso_refresh(tok["refresh_token"])
        if refreshed:
            token = refreshed["access_token"]
    return {
        "Accept": "application/json",
        "Accept-Language": "",
        "Authorization": f"Bearer {token}",
        "X-Compatibility-Date": ESI_COMPAT_DATE,
        "User-Agent": "EveExplorationStats/1.0 (contact: local dev)",
    }


def _sso_refresh(refresh_token):
    """Exchange a refresh token for a new access token at the SSO token
    endpoint. Updates the session; returns the token dict or None."""
    try:
        r = requests.post(
            SSO_TOKEN_URL,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "User-Agent": "EveExplorationStats/1.0"},
            data={"grant_type": "refresh_token",
                  "refresh_token": refresh_token},
            auth=(SSO_CLIENT_ID, "") if SSO_CLIENT_ID else None,
            timeout=15)
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    d = r.json()
    tok = session.get("sso") or {}
    tok.update({"access_token": d.get("access_token"),
                "refresh_token": d.get("refresh_token", refresh_token),
                "expires_at": time.time() + int(d.get("expires_in", 1199))})
    session["sso"] = tok
    return tok


def esi_get_auth(path, params=None):
    """Authenticated GET against ESI using the user-supplied bearer token
    (Authorization header) or the one obtained through EVE SSO.
    Returns (status_code, payload_or_None)."""
    headers = _sso_headers()
    if headers is None:
        return (None, None)  # no Authorization token supplied yet
    url = f"https://esi.evetech.net{path}"
    try:
        r = requests.get(url, headers=headers, params=params, timeout=15)
    except requests.RequestException:
        return (None, None)
    try:
        payload = r.json() if r.status_code == 200 else None
    except ValueError:
        payload = None
    return (r.status_code, payload)


# ---------------------------------------------------------------------------
# Authentication: character-name lookup via public ESI endpoints
#   1. POST https://esi.evetech.net/universe/ids      name -> character_id
#   2. GET  .../characters/{id}/location              character_id -> system_id
#   3. POST https://esi.evetech.net/universe/names    system_id -> system name
# ---------------------------------------------------------------------------

def resolve_character_id(name):
    """Convert a character name to a character ID using ESI /universe/ids/."""
    data = esi_post(ESI_IDS_URL, [name]) or {}
    for hit in data.get("characters", []):
        if hit["name"].lower() == name.lower():
            return hit["id"]
    return None


def fetch_character_location(character_id):
    """Return the raw location payload for a character via ESI
    GET /characters/{id}/location/  (compat date 2026-11-19).

    This endpoint requires the character owner's authorization, so it is
    called with the bearer token provided by the user — either pasted on the
    login form / POST /auth/token, or obtained through the EVE SSO redirect:

        Authorization: Bearer <access_token>
        X-Compatibility-Date: 2026-11-19

    Without a token (or on 401/403) we return None so callers can fall back
    to manual entry."""
    status, payload = esi_get_auth(f"/latest/characters/{character_id}/"
                                   f"location/")
    if status == 200 and isinstance(payload, dict):
        return payload
    return None


def _most_recent(entries):
    """Return the most recent entry of an ESI history list.

    Both /characters/{id}/corporationhistory/ and
    /corporations/{id}/alliancehistory/ come back newest-first, but we sort
    explicitly on ``start_date`` so the current record is picked even if ESI
    ever changes the ordering. Records without an id (the capsuleer left the
    corporation / the corp left the alliance) are kept as-is: they simply mean
    "no corporation" / "no alliance" right now."""
    if not isinstance(entries, list) or not entries:
        return None
    def key(e):
        return e.get("start_date") or ""
    return max((e for e in entries if isinstance(e, dict)), key=key,
               default=None)


def fetch_corporation_history(character_id):
    """GET https://esi.evetech.net/characters/{character_id}/corporationhistory
    -> the full history list (or None when the call fails)."""
    return esi_get(f"/characters/{character_id}/corporationhistory/")


def fetch_current_corporation_id(character_id):
    """Corporation the capsuleer belongs to *now*: the most recent entry of
    GET /characters/{character_id}/corporationhistory/."""
    latest = _most_recent(fetch_corporation_history(character_id))
    return (latest or {}).get("corporation_id")


def fetch_alliance_history(corporation_id):
    """GET https://esi.evetech.net/corporations/{corporation_id}/alliancehistory
    -> the full history list (or None when the call fails)."""
    return esi_get(f"/corporations/{corporation_id}/alliancehistory/")


def fetch_current_alliance_id(corporation_id):
    """Alliance the corporation belongs to *now*: the most recent entry of
    GET /corporations/{corporation_id}/alliancehistory/ (a missing
    ``alliance_id`` means the corp is not in an alliance)."""
    latest = _most_recent(fetch_alliance_history(corporation_id))
    return (latest or {}).get("alliance_id")


def fetch_character_affiliation(character_id):
    """Resolve the capsuleer's current corporation & alliance through ESI:

      1. GET /characters/{character_id}/corporationhistory/  -> corp id
         (only the most recent entry is used);
      2. GET /corporations/{corporation_id}/alliancehistory/ -> alliance id
         (only the most recent entry is used);
      3. POST /universe/names/  -> ids to display names.

    Returns a dict with corporation_id / corporation_name / alliance_id /
    alliance_name (values are None when ESI is unreachable or the capsuleer
    has no corp/alliance)."""
    out = {"corporation_id": None, "corporation_name": None,
           "alliance_id": None, "alliance_name": None}
    corp_id = fetch_current_corporation_id(character_id)
    if not corp_id:
        # No usable history record — fall back to the current-corp endpoint.
        corp_id = (esi_get(f"/characters/{character_id}/corporation/")
                   or {}).get("corporation_id")
    out["corporation_id"] = corp_id
    alliance_id = None
    if corp_id:
        alliance_id = fetch_current_alliance_id(corp_id)
        out["alliance_id"] = alliance_id
    names = resolve_names([cid for cid in (corp_id, alliance_id) if cid])
    if corp_id:
        out["corporation_name"] = (names.get(corp_id) or {}).get("name")
    if alliance_id:
        out["alliance_name"] = (names.get(alliance_id) or {}).get("name")
    return out


def alliance_gate_ok(character):
    """True when the identified capsuleer may enter the site, i.e. the most
    recent alliancehistory entry resolves to ``REQUIRED_ALLIANCE``."""
    if not character:
        return False
    name = (character.get("alliance_name") or "").strip()
    if not name:
        return False
    return name.lower() == REQUIRED_ALLIANCE.strip().lower()


@app.before_request
def require_alliance():
    """Only members of ``REQUIRED_ALLIANCE`` may proceed to the site itself.

    The landing page (/), the login/logout/token routes and /health stay
    reachable so a capsuleer can identify (and log out again); every other
    page/API redirects anonymous visitors to the login page and non-members
    back to the "alliance required" notice."""
    path = request.path or "/"
    if path in PUBLIC_PATHS or path.startswith("/static"):
        return None
    character = current_character()
    if not character:
        return redirect(url_for("auth_login", next=path))
    if alliance_gate_ok(character):
        return None
    if _wants_json():
        return jsonify({"ok": False, "error": (
            f"Alliance “{character.get('alliance_name') or 'none'}” is not "
            f"authorised — this site is limited to “{REQUIRED_ALLIANCE}”.")}), 403
    return render_template("no_alliance.html", character=character), 403


def resolve_names(ids):
    """Convert a list of ESI IDs to names via /universe/names/.
    Returns {id: {"name": ..., "category": ...}}."""
    ids = [i for i in dict.fromkeys(ids) if isinstance(i, int)]
    if not ids:
        return {}
    out = {}
    try:
        for item in esi_post(ESI_NAMES_URL, ids) or []:
            out[item["id"]] = item
    except (KeyError, TypeError):
        pass
    return out


def current_character():
    return session.get("character")


@app.context_processor
def inject_globals():
    return dict(logged_in=bool(current_character()),
                character=current_character(),
                is_admin=is_admin_character(current_character()),
                required_alliance=REQUIRED_ALLIANCE)

# ---------------------------------------------------------------------------
# Auth routes (character-name based — no EVE SSO)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/tracker")
def tracker():
    return render_template("tracker.html")


@app.route("/stats")
def stats_page():
    return render_template("stats.html")


def _login_character(name):
    """Resolve *name* -> character id (/universe/ids/), fetch the current
    system id (/characters/{id}/location/) and convert it to a system name
    (/universe/names/). Returns the character dict or None if the name does
    not match any known character."""
    char_id = resolve_character_id(name)
    if not char_id:
        return None
    character = {"id": char_id, "name": name.strip()}

    # 1. Character id -> current solar-system id
    loc = fetch_character_location(char_id) or {}
    system_id = _extract_system(loc)
    character["system_id"] = system_id

    # 2. System id -> system name for display (via /universe/names/)
    if system_id:
        names = resolve_names([system_id])
        hit = names.get(system_id) or {}
        character["system_name"] = hit.get("name")

    # Enrich with the public corporation & alliance info, taken from the ESI
    # history endpoints and using only the most recent entry of each list
    # (best effort; esi_get returns None on error so a missing/forbidden
    # endpoint never breaks login):
    #   GET /characters/{character_id}/corporationhistory/  -> corporation
    #   GET /corporations/{corporation_id}/alliancehistory/ -> alliance
    character.update(fetch_character_affiliation(char_id))
    return character


def _wants_json():
    return request.is_json or \
        request.accept_mimetypes.best == "application/json"


def _user_token_from_request():
    """Read the Authorization bearer token supplied by the user.

    Accepts (form field or JSON body):
      * access_token / token / bearer_token   -> just the token
      * authorization                          -> "Bearer <token>" or "<token>"
    Returns the bare token string ("" when nothing was provided)."""
    body = request.get_json(silent=True) or {}
    raw = (request.form.get("access_token")
           or request.form.get("token")
           or request.form.get("bearer_token")
           or request.form.get("authorization")
           or body.get("access_token")
           or body.get("token")
           or body.get("bearer_token")
           or body.get("authorization")
           or "")
    return normalize_bearer_token(raw)


def _store_user_token(token):
    """Store a user-supplied bearer token in the session so authenticated
    ESI calls (Authorization: Bearer <token>) use it. Any previously stored
    SSO refresh material is dropped: this token came from the user, so we
    cannot refresh it."""
    tok = dict(session.get("sso") or {})
    tok["access_token"] = token
    tok.pop("refresh_token", None)
    tok.pop("expires_at", None)
    tok["manual"] = True
    session["sso"] = tok


@app.route("/auth/login", methods=["GET", "POST"])
def auth_login():
    """Ask the user for their character name — and, optionally, the
    Authorization bearer token used for the private ESI location call —
    then look the character up via ESI."""
    if request.method == "GET":
        return render_template("login.html", error=None, value="",
                               token_value="")
    name = (request.form.get("character_name")
            or (request.get_json(silent=True) or {}).get("character_name")
            or "").strip()
    token = _user_token_from_request()
    if not name:
        error = "Please enter your character name."
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 400
        return render_template("login.html", error=error, value=name,
                               token_value=token), 400
    # The Authorization header value now comes from the user instead of a
    # hard-coded token; store it before the first authenticated ESI call.
    if token:
        _store_user_token(token)
    else:
        session.pop("sso", None)
    try:
        character = _login_character(name)
    except requests.RequestException:
        character = None
        error = ("Could not reach the ESI API. Please try again in a "
                 "moment.")
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 502
        return render_template("login.html", error=error, value=name,
                               token_value=token), 502
    if not character:
        error = (f"No EVE Online character named “{name}” was found via "
                 "ESI /universe/ids/. Check the spelling and try again.")
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 404
        return render_template("login.html", error=error, value=name,
                               token_value=token), 404

    session["character"] = character
    c = db()
    c.execute("INSERT OR REPLACE INTO characters VALUES (?,?,?,?,?,?,?)",
              (character["id"], character["name"],
               character.get("corporation_id"),
               character.get("corporation_name"),
               character.get("alliance_id"),
               character.get("alliance_name"), time.time()))
    c.commit()
    c.close()
    if _wants_json():
        return jsonify({"ok": True, "character": character,
                        "allowed": alliance_gate_ok(character),
                        "required_alliance": REQUIRED_ALLIANCE})
    # Only members of REQUIRED_ALLIANCE may proceed to the site itself;
    # everyone else stays on the login page with an explanatory notice.
    if not alliance_gate_ok(character):
        error = (f"Character “{character['name']}” belongs to the alliance "
                 f"“{character.get('alliance_name') or 'no alliance'}”, but "
                 f"this site is limited to “{REQUIRED_ALLIANCE}”.")
        return render_template("login.html", error=error, value=name,
                               token_value=token), 403
    target = (request.args.get("next") or request.form.get("next")
              or url_for("tracker"))
    if not target.startswith("/"):
        target = url_for("tracker")
    return redirect(target)


@app.route("/auth/token", methods=["GET", "POST"])
def auth_token():
    """Set / replace the Authorization bearer token used for the private ESI
    endpoints (GET /characters/{id}/location/ and /ship/).

    The token comes from the user instead of being hard-coded, e.g.:
        curl -X POST /auth/token -H 'Content-Type: application/json' \
             -d '{"access_token": "Bearer 123"}'
    GET without arguments interactively asks for it (input())."""
    body = request.get_json(silent=True) or {}
    raw = (body.get("access_token") or body.get("authorization")
           or body.get("token") or request.form.get("access_token")
           or request.headers.get("X-Access-Token") or "")
    if not raw and request.method == "GET":
        try:
            raw = input("Authorization (Bearer token): ")
        except EOFError:
            raw = ""
    token = normalize_bearer_token(raw)
    if not token:
        error = ("No access token given. Send JSON {'access_token': "
                 "'Bearer <token>''} or log in with a token.")
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 400
        return render_template("login.html", error=error, value="",
                               token_value=""), 400
    _store_user_token(token)
    ch = current_character() or {}
    if ch.get("id"):
        loc = fetch_character_location(ch["id"]) or {}
        sid = _extract_system(loc)
        if sid:
            ch["system_id"] = sid
            hit = resolve_names([sid]).get(sid) or {}
            ch["system_name"] = hit.get("name")
            session["character"] = ch
    if _wants_json():
        return jsonify({"ok": True, "character": ch or None,
                        "system_id": ch.get("system_id"),
                        "system_name": ch.get("system_name"),
                        "located": bool(ch.get("system_id"))})
    return redirect(url_for("tracker"))


@app.route("/auth/logout")
def auth_logout():
    session.pop("character", None)
    session.pop("sso", None)
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# EVE SSO (OAuth2 authorization-code + PKCE): asks the user to authorize the
# app at login.eveonline.com, then stores the bearer token used by
# GET /characters/{id}/location/ and GET /characters/{id}/ship/.
# ---------------------------------------------------------------------------

@app.route("/auth/login_sso")
def auth_login_sso():
    """Send the user to the EVE SSO authorization page (asks for
    authorization of the location/ship scopes)."""
    if not SSO_CLIENT_ID:
        return render_template(
            "login.html", error=None, value="", token_value="",
            sso_error=("EVE SSO is not configured. Set the EVE_CLIENT_ID "
                       "environment variable (register the app at "
                       "developers.eveonline.com with callback "
                       f"{SSO_CALLBACK_URL}) and restart. You can still log "
                       "in with your character name below."))
    state = secrets.token_urlsafe(16)
    verifier, challenge = _pkce_pair()
    session["sso_state"] = state
    session["sso_verifier"] = verifier
    params = {
        "response_type": "code",
        "redirect_uri": SSO_CALLBACK_URL,
        "client_id": SSO_CLIENT_ID,
        "scope": " ".join(SSO_SCOPES),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return redirect(f"{SSO_AUTHORIZE_URL}?{urlencode(params)}")


def _sso_exchange_token(code, verifier):
    """Exchange the authorization code for access/refresh tokens."""
    try:
        r = requests.post(
            SSO_TOKEN_URL,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            data={"grant_type": "authorization_code",
                  "code": code,
                  "client_id": SSO_CLIENT_ID,
                  "code_verifier": verifier},
            timeout=15)
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    d = r.json()
    return {"access_token": d.get("access_token"),
            "refresh_token": d.get("refresh_token"),
            "expires_at": time.time() + int(d.get("expires_in", 1199))}


def _sso_verify_token(access_token):
    """Validate the JWT locally; returns {character_id, character_name}."""
    try:
        import base64
        payload_b64 = access_token.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (ValueError, IndexError, AttributeError, json.JSONDecodeError):
        return None
    if claims.get("scp") and \
            "esi-location.read_location.v1" not in claims["scp"]:
        return None
    return {"id": claims.get("sub", "").replace("CHARACTER:EVE:", ""),
            "name": claims.get("name")}


@app.route("/auth/callback")
def auth_callback():
    """SSO redirect target: validates state, swaps the code for a bearer
    token and logs the authorized character in."""
    if request.args.get("state") != session.pop("sso_state", None):
        return render_template("login.html", value="", token_value="",
                               error="SSO state mismatch — please retry.",
                               sso_error=None), 400
    code = request.args.get("code")
    if not code or request.args.get("error"):
        return render_template(
            "login.html", value="", token_value="",
            error=f"SSO authorization failed: "
                  f"{request.args.get('error', 'no code received')}",
            sso_error=None), 400
    verifier = session.pop("sso_verifier", "")
    tok = _sso_exchange_token(code, verifier)
    if not tok or not tok.get("access_token"):
        return render_template("login.html", value="", token_value="",
                               error="Could not exchange the SSO code for "
                                     "an access token.", sso_error=None), 502
    who = _sso_verify_token(tok["access_token"])
    session["sso"] = tok
    if who and who.get("id"):
        char_id = int(who["id"])
        name = who.get("name") or ""
        # Reuse the name-based enrichment (public ESI calls) now that an
        # SSO token exists so /characters/{id}/location/ succeeds.
        character = _login_character(name) if name else None
        if not character:
            character = {"id": char_id, "name": name}
        character["id"] = char_id
        session["character"] = character
        c = db()
        c.execute("INSERT OR REPLACE INTO characters VALUES (?,?,?,?,?,?,?)",
                  (character["id"], character.get("name"),
                   character.get("corporation_id"),
                   character.get("corporation_name"),
                   character.get("alliance_id"),
                   character.get("alliance_name"), time.time()))
        c.commit()
        c.close()
    # The alliance gate (/tracker & friends) handles non-members; members of
    # REQUIRED_ALLIANCE proceed to the site itself.
    return redirect(url_for("tracker"))

# ---------------------------------------------------------------------------
# Location snapshot (character name -> id -> system id -> system name,
# via public ESI; falls back to manual/client data)
# ---------------------------------------------------------------------------

def _resolve_system_by_name(name):
    """Resolve a solar-system name typed by the user via ESI /universe/ids/."""
    data = esi_post(ESI_IDS_URL, [name]) or {}
    for hit in data.get("systems", []):
        if hit["name"].lower() == name.lower():
            return hit["id"]
    return None


@app.route("/api/location", methods=["GET", "POST"])
def api_location():
    """Current location + ship.

    Flow: character name -> character id (/universe/ids/) -> current system
    id (/characters/{id}/location/) -> system name (/universe/names/).
    The Authorization bearer token may be supplied by the user in this
    request (JSON body / X-Access-Token header) or comes from the session
    (login form / EVE SSO).
    Manual overrides are supported so the tracker keeps working when ESI
    does not expose the location publicly."""
    ch = current_character() or {}
    result = {"character": ch or None}
    body = request.get_json(silent=True) or {}
    # Per-request token supplied by the user, e.g.
    #   {"access_token": "Bearer 123"}   or   X-Access-Token: Bearer 123
    req_token = normalize_bearer_token(
        body.get("access_token") or body.get("authorization")
        or body.get("token") or request.headers.get("X-Access-Token") or "")
    if req_token:
        _store_user_token(req_token)
    loc = None
    ship = None
    if ch.get("id"):
        # 1. Character id -> current system id (Authorization: Bearer <token>
        #    provided by the user; returns None when no token is available)
        loc = fetch_character_location(ch["id"])
        # Ship: GET /characters/{id}/ship/ (scope esi-location.read_ship_type)
        s_status, ship = esi_get_auth(f"/latest/characters/{ch['id']}/ship/")
        if s_status != 200:
            ship = None
    system_id = body.get("system_id") or _extract_system(loc)
    manual_sec = body.get("security_status")
    manual_region = body.get("region_name")
    manual_ship = body.get("ship_type_name")
    if not system_id and body.get("system_name"):
        system_id = _resolve_system_by_name(body["system_name"])
    elif not system_id and ch.get("system_id"):
        system_id = ch["system_id"]
    ship_type_id = body.get("ship_type_id") or (ship or {}).get("ship_type_id")
    solar = esi_get(f"/universe/structures/{system_id}/") if isinstance(
        system_id, int) and system_id > 40_000_000 else None
    if solar:
        system_id = solar["system_id"]
    system_name = None
    security_status = None
    region_id = None
    if isinstance(system_id, int):
        # 2. System id -> system name for display (via /universe/names/)
        hit = resolve_names([system_id]).get(system_id) or {}
        system_name = hit.get("name")
        # Extra details (security status / constellation) from the systems
        # endpoint; the region is derived via the constellation because ESI's
        # /universe/systems/ response has no region_id field.
        sysinfo = esi_get(f"/universe/systems/{system_id}/") or {}
        security_status = sysinfo.get("security_status")
        constellation_id = sysinfo.get("constellation_id")
        if constellation_id:
            con = esi_get(f"/universe/constellations/{constellation_id}/") or {}
            region_id = con.get("region_id")
    # An unknown/null constellation means the system lives in J-space
    # (wormhole space): those systems are not part of any known constellation.
    is_wh = region_id == 10000043 or (isinstance(system_id, int)
                                      and region_id is None)
    if is_wh and region_id is None:
        region_id = 10000043  # canonical id for Unknown Space (J-space)
    region = esi_get(f"/universe/regions/{region_id}/") if region_id else None
    result.update({
        "system_id": system_id,
        "system_name": system_name or body.get("system_name") \
            or ch.get("system_name"),
        "security_status": security_status,
        "region_id": region_id,
        "region_name": (region or {}).get("name") or manual_region,
        "is_wormhole": is_wh,
        "ship_type_id": ship_type_id,
        "ship_type_name": _type_name(ship_type_id) or manual_ship,
        "source": "esi" if loc else "manual",
        "sso": bool((session.get("sso") or {}).get("access_token")),
        "user_token": bool((session.get("sso") or {}).get("manual")),
    })
    if req_token:
        result["authorization"] = "Bearer <user-supplied token>"
    if is_wh:
        result["security_status"] = None
    # Manual overrides fill gaps where ESI has no public data
    if result["security_status"] is None and manual_sec is not None:
        try:
            sec = float(manual_sec)
            result["security_status"] = sec
            if result["region_name"] is None:
                result["region_name"] = "Wormhole space" if sec < 0.1 else None
        except (TypeError, ValueError):
            pass
    # A manual W-space override (negative security in null-sec/wh systems)
    # should also flip the wormhole flag used by the badge & site filters.
    if not result["is_wormhole"] and result["region_name"] == "Wormhole space":
        result["is_wormhole"] = True
    return jsonify(result)


def _extract_system(loc):
    if not loc:
        return None
    if "solar_system_id" in loc:
        return loc["solar_system_id"]
    sid = loc.get("system_id")
    if sid and sid > 40_000_000:
        st = esi_get(f"/universe/structures/{sid}/")
        if st:
            return st["system_id"]
    return sid


_TYPE_CACHE = {}


def _type_name(type_id):
    if not type_id:
        return None
    if type_id in _TYPE_CACHE:
        return _TYPE_CACHE[type_id]
    hit = resolve_names([type_id]).get(type_id) or {}
    name = hit.get("name")
    _TYPE_CACHE[type_id] = name
    return name

# ---------------------------------------------------------------------------
# Possible-sites lookup (region + security status vs repository table)
# ---------------------------------------------------------------------------

SYSTEMS_FILE = os.path.join(BASE_DIR, "static", "systems.json")
SYSTEMS = []
if os.path.exists(SYSTEMS_FILE):
    with open(SYSTEMS_FILE, encoding="utf-8") as fh:
        SYSTEMS = json.load(fh)  # [id, name, sec, region_id, region_name]


@app.route("/api/systems")
def api_systems():
    """Search solar systems by name prefix (for manual system selection)."""
    q = (request.args.get("q") or "").strip().lower()
    limit = min(int(request.args.get("limit", 30)), 100)
    if not q:
        return jsonify([])
    out = []
    for sid, name, sec, rid, rname in SYSTEMS:
        if name.lower().startswith(q):
            out.append({"system_id": int(sid), "system_name": name,
                        "security_status": sec, "region_name": rname})
            if len(out) >= limit:
                break
    if len(out) < limit:  # also include substring matches
        for sid, name, sec, rid, rname in SYSTEMS:
            if len(out) >= limit:
                break
            if q in name.lower() and not name.lower().startswith(q):
                out.append({"system_id": int(sid), "system_name": name,
                            "security_status": sec, "region_name": rname})
    return jsonify(out)


@app.route("/api/possible_sites")
def api_possible_sites():
    region = request.args.get("region")
    sec = request.args.get("security")
    wh = request.args.get("wormhole") == "1"
    system = request.args.get("system")
    sec_status = float(sec) if sec not in (None, "", "null") else None
    sites = possible_sites(region or None, sec_status, wh, system or None)
    # ------------------------------------------------------------------
    # What the front-end shows: one card per *site type*, grouped into the
    # two real exploration categories, listing only the factions whose
    # versions of that site can spawn here.
    #   * Special / timer sites (Silent Battleground, the Sleeper Caches)
    #     and ghost-site components (Covert Research Facilities, the AEGIS
    #     Capital Ship Security Facility) are folded into relic / data —
    #     there is no separate "special" or "ghost" group any more.
    #   * Tier prefixes ("Local", "Lesser", ...) are stripped from the name;
    #     the tiers survive only as the faction label's tooltip/title.
    # ------------------------------------------------------------------
    grouped = {}
    for s in sites:
        kind = normalise_site(dict(s))["siteType"]
        key = KIND_LABELS.get(kind, kind)
        bucket = grouped.setdefault(key, [])
        name = s["name"]
        tier = s["tier"] or ""
        faction = s["faction"] or ""
        # Strip the tier prefix ("Local Angel Cartel Mainframe" ->
        # "Angel Cartel Mainframe") and then the faction prefix so only the
        # bare site type remains as the display name.  Sites whose *type* is
        # itself faction-flavoured (e.g. "Silent Battleground", a Sleeper
        # site) keep their name untouched.
        if tier and name.startswith(tier + " "):
            name = name[len(tier) + 1:]
        if faction and name.lower().startswith(faction.lower() + " ") \
                and len(name) > len(faction) + 1:
            name = name[len(faction) + 1:]
        # Covert Research Facilities are shown as "<size> Covert Research
        # Facility" (e.g. "Superior Covert Research Facility") — the tier is
        # part of the site's identity here, so put it back in front of the
        # stripped name instead of hiding it in the tooltip.
        if "covert research facility" in name.lower():
            base = "Covert Research Facility"
            size = tier.capitalize() if tier else ""
            name = f"{size} {base}".strip() if size else base
        facet = next((f for f in bucket if f["name"].lower() == name.lower()), None)
        if facet is None:
            # NOTE: the old "region-only" badge was dropped from the panel —
            # it only repeated information the faction list already conveys.
            facet = {"name": name, "facets": [], "tiers": [],
                     "cans": [], "sites": 0, "ghost": False}
            bucket.append(facet)
        facet["sites"] += 1
        # Ghost-site components stay tagged so their origin is still visible,
        # but they live inside the "Data site" group.
        if s.get("isGhostComponent"):
            facet["ghost"] = True
        if faction and faction not in facet["facets"]:
            facet["facets"].append(faction)
        if tier and tier not in facet["tiers"]:
            facet["tiers"].append(tier)
        for c in s["cans"]:
            if not any(c["name"] == e["name"] for e in facet["cans"]):
                facet["cans"].append(c)
    # The UI only lists which factions can spawn a site type, so the faction
    # list is sorted alphabetically and the tier variants are kept purely as
    # tooltip hints (no separate "variants" column any more).
    for bucket in grouped.values():
        for facet in bucket:
            facet["facets"] = sorted(facet["facets"], key=str.lower)
    # Deterministic group order: Data site, Relic site, then the rest.
    grouped = dict(sorted(
        grouped.items(),
        key=lambda kv: KIND_ORDER.index(kv[0]) if kv[0] in KIND_ORDER else 99))
    # Systems from the "Silent Battleground" sheet so the tracker can flag
    # when the pilot is currently sitting in one of them.
    sb_systems = [{"name": s["name"], "system_id": s.get("system_id")}
                  for s in SITE_DB.get("silentBattlegroundSystems", [])]
    return jsonify({"region": region, "security": sec_status,
                    "wormhole": wh, "groups": grouped,
                    "silentBattlegroundSystems": sb_systems})

# ---------------------------------------------------------------------------
# Signature paste + tracking
# ---------------------------------------------------------------------------

@app.route("/api/parse", methods=["POST"])
def api_parse():
    text = (request.get_json(silent=True) or {}).get("text", "")
    sigs = parse_pasted_signatures(text)
    summary = {"total": len(sigs)}
    for s in sigs:
        summary[s["type"]] = summary.get(s["type"], 0) + 1
    return jsonify({"signatures": sigs, "summary": summary})


@app.route("/api/session/start", methods=["POST"])
def api_session_start():
    ch = current_character() or {}
    c = db()
    cur = c.execute("INSERT INTO sessions (character_id, character_name,"
                    " started_at) VALUES (?,?,?)",
                    (ch.get("id"), ch.get("name"), time.time()))
    c.commit()
    sid = cur.lastrowid
    c.close()
    return jsonify({"session_id": sid})


# ---------------------------------------------------------------------------
# System signature-scan progress (paste-by-paste replacement tracking)
# ---------------------------------------------------------------------------

def _sig_key(s):
    """Stable identity of a signature: its overview code when present."""
    return (s.get("code") or "").strip().upper()


def _percent_value(s):
    """Numeric scan percentage of a pasted row (-1 when unknown)."""
    m = re.search(r"([\d.]+)\s?%", str(s.get("percent") or ""))
    if not m:
        m = re.search(r"([\d.]+)\s?%", str(s.get("raw") or ""))
    try:
        return float(m.group(1)) if m else -1.0
    except ValueError:
        return -1.0


def _is_ignorable_site(s):
    """Wormholes, combat sites and gas sites are never scanned down — they
    must not keep a system marked incomplete once all real sigs are done."""
    t = (s.get("type") or "").lower()
    kind = (s.get("kind") or "").lower()
    name = (s.get("name") or s.get("raw") or "").lower()
    return ("wormhole" in t or "gas" in t or t == "combat site"
            or "combat site" in kind or "gas site" in kind
            or "combat site" in name or "gas cloud" in name)


# ---------------------------------------------------------------------------
# Data- & relic-site -> cans mapping (from 'EvE online sites.xlsx' via
# sites.json)
# ---------------------------------------------------------------------------

def _norm_site_text(t):
    """Lower-case, drop punctuation for fuzzy spreadsheet-name matching."""
    return re.sub(r"[^a-z0-9]+", " ", (t or "").lower()).strip()


def _site_core_name(name):
    """Strip the leading 'Data Site -' / 'Relic Site:' prefix that the
    in-game scan window puts in front of the actual site type."""
    n = _norm_site_text(name)
    n = re.sub(r"^(data|relic)\s+sites?\s*[-–]?\s*", "", n).strip()
    return n


# Both explorable site families carry cans in the spreadsheet, so data and
# relic sites are matched the same way; the tables are kept per site type so
# a "Data Site - ..." line never resolves to a relic row (and vice versa).
_CANNED_SITE_TYPES = ("data", "relic")
_CANNED_SITES = {t: {} for t in _CANNED_SITE_TYPES}
for _ds in SITE_DB.get("sites", []):
    _kind = _ds.get("siteType")
    if _kind in _CANNED_SITE_TYPES and _ds.get("cans"):
        _CANNED_SITES[_kind].setdefault(_norm_site_text(_ds["name"]), _ds)

# Backwards-compatible aliases for the data-site table / matcher.
_DATA_SITE_NAMES = _CANNED_SITES["data"]
_RELIC_SITE_NAMES = _CANNED_SITES["relic"]


def _site_kind_of(sig):
    """'data' / 'relic' for a scanned signature, '' when neither."""
    kind = (sig.get("kind") or "").strip().lower()
    if kind in _CANNED_SITE_TYPES:
        return kind
    name = (sig.get("name") or sig.get("raw") or "").strip().lower()
    if name.startswith("data"):
        return "data"
    if name.startswith("relic"):
        return "relic"
    label = (sig.get("type") or "").strip().lower()
    if label == "data site":
        return "data"
    if label == "relic site":
        return "relic"
    return ""


def match_loot_site(sig, prefer=None):
    """Find the spreadsheet row describing a scanned data *or* relic site so
    its cans can be listed. Returns the site dict (with 'cans') or None."""
    text = " ".join(filter(None, [sig.get("name"), sig.get("raw")]))
    core = _site_core_name(text)
    if not core:
        return None
    wanted = prefer if prefer in _CANNED_SITE_TYPES else ""
    if not wanted:
        wanted = _site_kind_of(sig)
    order = ([wanted] + [t for t in _CANNED_SITE_TYPES if t != wanted]
             if wanted else list(_CANNED_SITE_TYPES))
    for t in order:
        names = _CANNED_SITES.get(t) or {}
        exact = names.get(core)
        if exact is not None:
            return exact
        # In-game names sometimes carry extra words (tier prefixes,
        # "Site ..."): accept a containment match against the sheet names.
        best = None
        for key, site in names.items():
            if key == core or key in core or core in key:
                if best is None or len(key) > len(_norm_site_text(best["name"])):
                    best = site
        if best is not None:
            return best
    return None


def match_data_site(sig):
    """Legacy helper: data-site lookup (see :func:`match_loot_site`)."""
    return match_loot_site(sig, prefer="data")


def match_relic_site(sig):
    """Relic-site lookup (see :func:`match_loot_site`)."""
    return match_loot_site(sig, prefer="relic")


def _can_rows(cans):
    """Expand the spreadsheet's 'Nx <container>' entries into one row per
    individual can, in sheet order."""
    rows = []
    for c in cans or []:
        try:
            n = int(c.get("count") or 0)
        except (TypeError, ValueError):
            n = 0
        for i in range(max(n, 1)):
            rows.append({"idx": i + 1, "name": c.get("name") or "Can"})
    return rows


def _loot_row_payload(r):
    try:
        cans = json.loads(r["cans"] or "[]")
    except (json.JSONDecodeError, TypeError):
        cans = []
    return {
        "id": r["id"], "scan_id": r["scan_id"],
        "system_name": r["system_name"], "sig_code": r["sig_code"],
        "sig_key": r["sig_key"], "sig_name": r["sig_name"],
        "site_name": r["site_name"], "cans": cans,
        "complete": bool(r["complete"]),
        "first_ts": r["first_ts"], "updated_ts": r["updated_ts"],
    }


def _sig_ident(s):
    """Stable per-signature identity: overview code, else the site name."""
    return (_sig_key(s) or s.get("name") or s.get("raw") or "").strip().upper()


def _scan_row_payload(r, include_loot=True):
    try:
        detail = json.loads(r["detail"] or "[]")
    except (json.JSONDecodeError, TypeError):
        detail = []
    if include_loot:
        # Attach any loot already recorded for these signatures so the UI
        # can show which scanned data/relic sites still need their cans
        # filled in.
        lc = db()
        loot_rows = lc.execute("SELECT * FROM site_loot WHERE scan_id = ?",
                               (r["id"],)).fetchall()
        lc.close()
        loot = {_loot_row_payload(x)["sig_key"]: _loot_row_payload(x)
                for x in loot_rows}
        for s in detail:
            entry = loot.get(_sig_ident(s))
            if entry is not None:
                s["loot"] = entry
    return {
        "id": r["id"], "system_id": r["system_id"],
        "system_name": r["system_name"], "security": r["security"],
        "region_name": r["region_name"],
        "is_wormhole": bool(r["is_wormhole"]),
        "ship_type_name": r["ship_type_name"],
        "initial_count": r["initial_count"],
        "first_ts": r["first_ts"], "updated_ts": r["updated_ts"],
        "total_pastes": r["total_pastes"],
        "remaining_unscanned": r["remaining_unscanned"],
        "completed": bool(r["completed"]), "completed_ts": r["completed_ts"],
        "signatures": detail,
    }


@app.route("/api/system_scan", methods=["POST"])
def api_system_scan():
    """Track the gradual scanning-down of one system's signatures.

    First paste for a system records the initial number of signatures.
    Every following paste replaces still-unscanned signatures by the ones
    that are scanned down (last column reaching 100%); once nothing
    unscanned is left the record is finalised, wormholes / combat sites /
    gas sites are dropped and the remaining scanned data *and* relic sites
    become loot-entry targets (see /api/site_loot).
    """
    ch = current_character() or {}
    b = request.get_json(silent=True) or {}
    sigs = b.get("signatures") or parse_pasted_signatures(b.get("text", ""))
    sys_name = (b.get("system_name") or "").strip()
    sys_id = b.get("system_id")
    if not sys_name and not sys_id:
        return jsonify({"error": "system name or id required"}), 400
    now = time.time()

    c = db()
    prev_row = c.execute(
        "SELECT * FROM system_scans WHERE completed = 0 AND ("
        " system_id IS NOT NULL AND system_id = ?"
        " OR (? IS NOT NULL AND system_name = ?))"
        " ORDER BY updated_ts DESC LIMIT 1",
        (sys_id, sys_name, sys_name)).fetchone()

    def _site_cans(d):
        """Cans documented for a signature in the spreadsheet (data and
        relic sites both drop cans once the site is scanned down)."""
        if _site_kind_of(d) not in _CANNED_SITE_TYPES:
            return []
        sheet = match_loot_site(d)
        return _can_rows(sheet.get("cans") if sheet else [])

    def _attach_loot(rows_detail):
        """Merge saved loot from site_loot into the detail entries."""
        if not rows_detail:
            return rows_detail
        lc = db()
        loot_rows = lc.execute("SELECT * FROM site_loot WHERE scan_id = ?",
                               (scan_id,)).fetchall()
        lc.close()
        by_key = {}
        for x in loot_rows:
            p = _loot_row_payload(x)
            by_key[p["sig_key"]] = p
        for d in rows_detail:
            entry = by_key.get(_sig_ident(d))
            if entry is not None:
                d["loot"] = entry
        return rows_detail

    if prev_row is None:
        # ---- first paste in this system: count & record ----
        # Wormholes, combat sites and gas sites are not explorable
        # signatures — they are never tracked or scanned down.
        sigs = [s for s in sigs if not _is_ignorable_site(s)]
        detail = []
        for s in sigs:
            e = dict(s, status="unscanned")
            if _percent_value(e) >= 100.0:
                # already fully scanned when the system was first pasted
                e["status"] = "scanned"
                e["scanned_ts"] = now
            detail.append(e)
        cur = c.execute(
            "INSERT INTO system_scans (session_id, character_id, system_id,"
            " system_name, security, region_name, is_wormhole,"
            " ship_type_name, initial_count, first_ts, updated_ts,"
            " total_pastes, remaining_unscanned, completed, detail)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?,0,?)",
            (b.get("session_id"), ch.get("id"), sys_id, sys_name,
             b.get("security_status"), b.get("region_name"),
             1 if b.get("is_wormhole") else 0, b.get("ship_type_name"),
             len(sigs), now, now, len(sigs), json.dumps(detail)))
        scan_id = cur.lastrowid
        # Once every real signature is scanned down the wormholes, combat
        # sites and gas sites are removed from the record and the data- and
        # relic-site cans (from the spreadsheet) become available for loot
        # entry.
        remaining = sum(1 for s in detail if s.get("status") != "scanned")
        completed = 1 if sigs and remaining == 0 else 0
        completed_ts = now if completed else None
        if completed:
            detail = [s for s in detail if not _is_ignorable_site(s)]
            # Drop the cans of every scanned data *and* relic site so loot
            # can be pasted per can.
            for s in detail:
                if s.get("status") == "scanned" and not s.get("cans"):
                    s["cans"] = _site_cans(s)
            remaining = sum(1 for s in detail
                            if s.get("status") != "scanned")
        c.execute("UPDATE system_scans SET completed = ?, completed_ts = ?,"
                  " remaining_unscanned = ?, detail = ? WHERE id = ?",
                  (completed, completed_ts, remaining,
                   json.dumps(detail), cur.lastrowid))
        replaced, gone, added = [], [], []
    else:
        # ---- follow-up paste: replace unscanned by scanned-down ones ----
        detail = json.loads(prev_row["detail"] or "[]")
        prev = {(_sig_key(s) or s.get("raw", "")).upper(): s for s in detail}
        pasted_keys = {(_sig_key(s) or s.get("raw", "")).upper() for s in sigs}

        new_pcts = {(_sig_key(s) or s.get("raw", "")).upper(): _percent_value(s)
                    for s in sigs}
        replaced, gone = [], []
        for s in detail:
            k = (_sig_key(s) or s.get("raw", "")).upper()
            pct = new_pcts.get(k, -1.0)
            if s.get("status") == "unscanned" and (pct >= 100.0
                                                   or k not in pasted_keys):
                # scanned down: the last column reached 100% (or the row
                # disappeared from the scan window altogether)
                s["status"] = "scanned"
                s["scanned_ts"] = now
                replaced.append(k)
            elif s.get("status") == "scanned" and k in pasted_keys \
                    and 0 <= pct < 100.0:
                # reappeared below 100% although previously scanned — pending
                s["status"] = "unscanned"
                s.pop("scanned_ts", None)
        seen = set(prev)
        added = []
        for s in sigs:
            k = (_sig_key(s) or s.get("raw", "")).upper()
            if k not in seen:
                entry = dict(s, status="unscanned", first_seen=now)
                if _percent_value(entry) >= 100.0:
                    entry["status"] = "scanned"
                    entry["scanned_ts"] = now
                detail.append(entry)
                added.append(k)
        # update snapshot fields of entries still present
        for s in sigs:
            k = (_sig_key(s) or s.get("raw", "")).upper()
            for d in detail:
                if (_sig_key(d) or d.get("raw", "")).upper() == k:
                    for f in ("name", "kind", "percent", "distance",
                              "raw", "type"):
                        if s.get(f):
                            d[f] = s[f]
                    break
        gone = [k for k in replaced if k not in pasted_keys]

        # Remove any wormholes / combat sites / gas sites from the record;
        # only real (data/relic/...) signatures count towards completion.
        detail = [s for s in detail if not _is_ignorable_site(s)]

        remaining = sum(1 for s in detail if s.get("status") != "scanned")
        completed = 1 if remaining == 0 else 0
        just_done = bool(completed) and not prev_row["completed"]
        completed_ts = now if just_done else prev_row["completed_ts"]
        if completed:
            # Fully scanned down: every scanned data / relic site gets the
            # list of its cans from the spreadsheet so loot can be entered
            # per can.
            for s in detail:
                if s.get("status") == "scanned" and not s.get("cans"):
                    s["cans"] = _site_cans(s)
        c.execute(
            "UPDATE system_scans SET total_pastes = total_pastes + 1,"
            " updated_ts = ?, remaining_unscanned = ?, completed = ?,"
            " completed_ts = ?, detail = ?, ship_type_name = COALESCE(?, ship_type_name)"
            " WHERE id = ?",
            (now, remaining, completed, completed_ts, json.dumps(detail),
             b.get("ship_type_name"), prev_row["id"]))
        scan_id = prev_row["id"]

    _attach_loot(detail)
    row = c.execute("SELECT * FROM system_scans WHERE id = ?",
                    (scan_id,)).fetchone()
    c.commit()
    c.close()

    payload = _scan_row_payload(row, include_loot=False)
    payload.update({
        "scan_id": scan_id,
        "parsed": len(sigs),
        "replaced": replaced, "gone": gone, "added": added,
        "just_completed": bool(completed_ts)
                          and not (prev_row["completed"]
                                   if prev_row is not None else False),
    })
    return jsonify(payload)


@app.route("/api/system_scan/current")
def api_system_scan_current():
    """Active (or most recent) scan-progress record for a system."""
    name = (request.args.get("system") or "").strip()
    sid = request.args.get("system_id")
    c = db()
    if sid:
        row = c.execute("SELECT * FROM system_scans WHERE system_id = ?"
                        " ORDER BY completed, updated_ts DESC LIMIT 1",
                        (int(sid),)).fetchone()
    elif name:
        row = c.execute("SELECT * FROM system_scans WHERE system_name = ?"
                        " ORDER BY completed, updated_ts DESC LIMIT 1",
                        (name,)).fetchone()
    else:
        row = None
    c.close()
    if row is None:
        return jsonify({"scan": None})
    return jsonify({"scan": _scan_row_payload(row)})


@app.route("/api/system_scans")
def api_system_scans():
    """Completed (and active) system scan summaries for the log panel."""
    c = db()
    rows = c.execute("SELECT * FROM system_scans ORDER BY updated_ts DESC"
                     " LIMIT 200").fetchall()
    c.close()
    return jsonify({"scans": [_scan_row_payload(r) for r in rows]})


# ---------------------------------------------------------------------------
# Data- & relic-site loot entry (once the system is fully scanned down)
# ---------------------------------------------------------------------------

def _find_scan(c, scan_id=None, sig_key=None, code=None):
    """Resolve a scanned data/relic signature to its site_loot row and
    the parent scan."""
    if not scan_id and not code:
        return None, None, None
    q = ("SELECT * FROM site_loot WHERE (? IS NULL OR scan_id = ?)"
         " AND (sig_key = ? OR (? IS NOT NULL AND sig_code = ?))"
         " ORDER BY updated_ts DESC LIMIT 1")
    key = (sig_key or code or "").strip().upper()
    row = c.execute(q, (scan_id, scan_id, key, code, code)).fetchone()
    if row is None:
        return None, None, None
    scan = c.execute("SELECT * FROM system_scans WHERE id = ?",
                     (row["scan_id"],)).fetchone()
    return row, scan, key


@app.route("/api/site_loot", methods=["GET"])
def api_site_loot_get():
    """Cans of one scanned data or relic site (from the spreadsheet) plus
    whatever loot has already been saved for them — feeds the drop-down
    menu."""
    c = db()
    row, scan, _ = _find_scan(c, request.args.get("scan_id", type=int),
                              request.args.get("sig_key"),
                              request.args.get("code"))
    c.close()
    if row is None:
        return jsonify({"error": "site not found"}), 404
    payload = _loot_row_payload(row)
    payload["scan_completed"] = bool(scan["completed"]) if scan else True
    payload["system_name"] = (scan["system_name"] if scan
                              else row["system_name"])
    return jsonify(payload)


@app.route("/api/site_loot", methods=["POST"])
def api_site_loot_post():
    """Save the loot pasted into the cans of one scanned data/relic site.

    Body: {scan_id, sig_key|code, cans:[{idx,name,loot}, ...]}
    The record is marked complete (saved) as soon as every can of the site
    carries loot; partial entries are kept too so nothing is lost.
    """
    ch = current_character() or {}
    b = request.get_json(silent=True) or {}
    scan_id = b.get("scan_id")
    code = (b.get("code") or "").strip().upper() or None
    sig_key = (b.get("sig_key") or code or "").strip().upper()
    if not scan_id or not sig_key:
        return jsonify({"error": "scan_id and sig_key/code required"}), 400

    c = db()
    scan = c.execute("SELECT * FROM system_scans WHERE id = ?",
                     (scan_id,)).fetchone()
    if scan is None:
        c.close()
        return jsonify({"error": "scan not found"}), 404
    row, _s, key = _find_scan(c, scan_id, sig_key, code)

    # Cans come from the spreadsheet ('EvE online sites.xlsx') via the
    # signature recorded in the scan detail.
    sig = None
    try:
        detail = json.loads(scan["detail"] or "[]")
    except (json.JSONDecodeError, TypeError):
        detail = []
    for d in detail:
        if _sig_ident(d) == key:
            sig = d
            break
    sheet = match_loot_site(sig or {})
    template = _can_rows(sheet.get("cans") if sheet else [])

    submitted = b.get("cans") or []
    by_idx = {}
    for x in submitted:
        try:
            idx = int(x.get("idx") or 0)
        except (TypeError, ValueError):
            idx = 0
        by_idx[idx] = str(x.get("loot") or "").strip()
    names = {}
    for x in submitted:
        try:
            names[int(x.get("idx") or 0)] = x.get("name")
        except (TypeError, ValueError):
            pass

    cans = []
    base = template or [{"idx": i, "name": names.get(i, f"Can {i}")}
                        for i in sorted(by_idx)]
    for t in base:
        loot = by_idx.get(t["idx"], "")
        cans.append({"idx": t["idx"],
                     "name": names.get(t["idx"]) or t["name"],
                     "loot": loot, "entered": bool(loot)})
    complete = bool(cans) and all(cn["entered"] for cn in cans)
    now = time.time()

    if row is None:
        cur = c.execute(
            "INSERT INTO site_loot (scan_id, character_id, system_name,"
            " sig_code, sig_key, sig_name, site_name, cans, complete,"
            " first_ts, updated_ts) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, ch.get("id"), scan["system_name"], code, key,
             (sig or {}).get("name") or (sig or {}).get("raw"),
             sheet["name"] if sheet else None, json.dumps(cans, ensure_ascii=False),
             1 if complete else 0, now, now))
        loot_id = cur.lastrowid
    else:
        merged = row["cans"] and json.loads(row["cans"]) or []
        merged_by_idx = {m.get("idx"): m for m in merged}
        for cn in cans:
            prev = merged_by_idx.get(cn["idx"])
            if prev and prev.get("loot") and not cn["loot"]:
                cn["loot"] = prev["loot"]      # keep previously entered loot
                cn["entered"] = True
        complete = bool(cans) and all(cn["entered"] for cn in cans)
        c.execute(
            "UPDATE site_loot SET cans = ?, complete = ?, updated_ts = ?,"
            " sig_code = COALESCE(?, sig_code),"
            " sig_name = COALESCE(?, sig_name),"
            " site_name = COALESCE(?, site_name) WHERE id = ?",
            (json.dumps(cans, ensure_ascii=False), 1 if complete else 0, now,
             code, (sig or {}).get("name"), sheet["name"] if sheet else None,
             row["id"]))
        loot_id = row["id"]
    c.commit()
    new_row = c.execute("SELECT * FROM site_loot WHERE id = ?",
                        (loot_id,)).fetchone()
    c.close()
    payload = _loot_row_payload(new_row)
    payload.update({"ok": True, "just_completed": bool(complete)
                    and not (row["complete"] if row else False),
                    "total_cans": len(cans),
                    "entered_cans": sum(1 for cn in cans if cn["entered"])})
    return jsonify(payload)


@app.route("/api/site_loots")
def api_site_loots():
    """All saved / in-progress loot records (optionally per scan)."""
    c = db()
    scan_id = request.args.get("scan_id", type=int)
    if scan_id:
        rows = c.execute("SELECT * FROM site_loot WHERE scan_id = ?"
                         " ORDER BY updated_ts DESC", (scan_id,)).fetchall()
    else:
        rows = c.execute("SELECT * FROM site_loot ORDER BY updated_ts DESC"
                         " LIMIT 500").fetchall()
    c.close()
    return jsonify({"loots": [_loot_row_payload(r) for r in rows]})


# ---------------------------------------------------------------------------
# Admin panel — visible only to ADMIN_CHARACTER ("Rebellion Amak")
# ---------------------------------------------------------------------------

def _require_admin():
    """Abort with 403 unless the identified character is the admin one."""
    if not is_admin_character(current_character()):
        return (jsonify({"ok": False,
                         "error": "admin access required"}), 403)
    return None


@app.route("/admin")
def admin_panel():
    """Special admin statistics panel (only for ADMIN_CHARACTER)."""
    if not is_admin_character(current_character()):
        return render_template("no_config.html",
                               callback_url="—", scopes="—"), 403
    return render_template("admin.html")


@app.route("/api/admin/overview")
def api_admin_overview():
    """Aggregated overview of everything the site has recorded."""
    deny = _require_admin()
    if deny:
        return deny
    c = db()
    characters = [dict(r) for r in c.execute(
        "SELECT * FROM characters ORDER BY last_login DESC NULLS LAST"
        " LIMIT 200").fetchall()]
    sessions = [dict(r) for r in c.execute(
        "SELECT id, character_id, character_name, started_at, ended_at,"
        " (COALESCE(ended_at, STRFTIME('%s','now')) - started_at)"
        " AS duration FROM sessions ORDER BY started_at DESC"
        " LIMIT 200").fetchall()]
    obs_totals = c.execute(
        "SELECT COUNT(*) AS observations,"
        " COALESCE(SUM(unscanned),0) AS unscanned_cosmic,"
        " COALESCE(SUM(scanned_data),0) AS data_sites,"
        " COALESCE(SUM(scanned_relic),0) AS relic_sites,"
        " COALESCE(SUM(scanned_ghost),0) AS ghost_components,"
        " COALESCE(SUM(total_signatures),0) AS total_signatures,"
        " MIN(ts) AS first_ts, MAX(ts) AS last_ts"
        " FROM observations").fetchone()
    scan_totals = c.execute(
        "SELECT COUNT(*) AS scans,"
        " SUM(completed) AS completed,"
        " SUM(1 - completed) AS in_progress,"
        " COALESCE(SUM(initial_count),0) AS initial_signatures,"
        " COALESCE(SUM(total_pastes),0) AS pastes,"
        " COALESCE(SUM(CASE WHEN completed = 1 THEN 1 ELSE 0 END),0)"
        " AS done2, MAX(updated_ts) AS last_ts FROM system_scans").fetchone()
    site_entry_totals = c.execute(
        "SELECT COUNT(*) AS entries,"
        " COUNT(DISTINCT sig_name) AS distinct_names,"
        " SUM(cleared) AS cleared FROM site_entries").fetchone()
    per_sig_type = [(r["sig_type"], r["n"]) for r in c.execute(
        "SELECT sig_type, COUNT(*) AS n FROM site_entries"
        " GROUP BY sig_type ORDER BY n DESC").fetchall()]
    per_character = [dict(r) for r in c.execute(
        "SELECT COALESCE(s.character_name,"
        " CAST(o.character_id AS TEXT)) AS name,"
        " COUNT(*) AS observations,"
        " COALESCE(SUM(o.scanned_data),0) AS data,"
        " COALESCE(SUM(o.scanned_relic),0) AS relic,"
        " COALESCE(SUM(o.unscanned),0) AS cosmic,"
        " MAX(o.ts) AS last_ts FROM observations o"
        " LEFT JOIN sessions s ON s.id = o.session_id"
        " GROUP BY COALESCE(s.character_name,"
        " CAST(o.character_id AS TEXT))"
        " ORDER BY observations DESC").fetchall()]
    c.close()
    return jsonify({
        "ok": True,
        "admin_character": ADMIN_CHARACTER,
        "totals": dict(obs_totals),
        "system_scans": dict(scan_totals),
        "site_entries": dict(site_entry_totals),
        "per_signature_type": per_sig_type,
        "per_character": per_character,
        "characters": characters,
        "sessions": sessions,
    })


@app.route("/api/admin/observations")
def api_admin_observations():
    """Every recorded observation (full detail) — admin only."""
    deny = _require_admin()
    if deny:
        return deny
    limit = min(int(request.args.get("limit", 500)), 2000)
    c = db()
    rows = c.execute("SELECT * FROM observations ORDER BY ts DESC LIMIT ?",
                     (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["detail"] = json.loads(d.get("detail") or "[]")
        except (json.JSONDecodeError, TypeError):
            pass
        try:
            d["other_types"] = json.loads(d.get("other_types") or "{}")
        except (json.JSONDecodeError, TypeError):
            pass
        out.append(d)
    c.close()
    return jsonify({"observations": out})


@app.route("/api/admin/system_scans")
def api_admin_system_scans():
    """All system-scan records with full per-signature detail — admin only."""
    deny = _require_admin()
    if deny:
        return deny
    c = db()
    rows = c.execute("SELECT * FROM system_scans ORDER BY updated_ts DESC"
                     " LIMIT 500").fetchall()
    c.close()
    return jsonify({"scans": [_scan_row_payload(r) for r in rows]})


@app.route("/api/admin/site_entries")
def api_admin_site_entries():
    """Known signature/site names with sighting counts — admin only."""
    deny = _require_admin()
    if deny:
        return deny
    q = (request.args.get("q") or "").lower()
    c = db()
    sql = ("SELECT sig_name, sig_type, COUNT(*) AS sightings,"
           " MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,"
           " MAX(cleared) AS cleared FROM site_entries"
           " GROUP BY sig_name, sig_type")
    rows = c.execute(sql).fetchall()
    c.close()
    out = []
    for r in rows:
        d = dict(r)
        key = f"{d['sig_name']} {d['sig_type']}".lower()
        if q and q not in key:
            continue
        out.append(d)
    out.sort(key=lambda d: -d["sightings"])
    return jsonify({"entries": out[:600]})


@app.route("/api/observation", methods=["POST"])
def api_observation():
    """Store one snapshot: where the capsuleer is on the site + what the
    scan window contained at that moment."""
    ch = current_character() or {}
    b = request.get_json(silent=True) or {}
    sigs = b.get("signatures") or parse_pasted_signatures(b.get("text", ""))
    counts = {}
    for s in sigs:
        counts[s["type"]] = counts.get(s["type"], 0) + 1
    unscanned = int(b.get("unscanned", counts.get("Cosmic Anomaly", 0)))
    c = db()
    cur = c.execute(
        "INSERT INTO observations (session_id, character_id, ts, system_id,"
        " system_name, security, region_name, is_wormhole, ship_type_id,"
        " ship_type_name, total_signatures, unscanned, scanned_data,"
        " scanned_relic, scanned_ghost, other_types, detail)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (b.get("session_id"), ch.get("id"), time.time(),
         b.get("system_id"), b.get("system_name"), b.get("security_status"),
         b.get("region_name"), 1 if b.get("is_wormhole") else 0,
         b.get("ship_type_id"), b.get("ship_type_name"),
         len(sigs), unscanned,
         counts.get("Data Site", 0), counts.get("Relic Site", 0),
         counts.get("Ghost Site", 0),
         json.dumps({k: v for k, v in counts.items()
                     if k not in ("Data Site", "Relic Site", "Ghost Site")}),
         json.dumps(sigs)))
    obs_id = cur.lastrowid
    now = time.time()
    for s in sigs:
        c.execute("INSERT INTO site_entries (observation_id, sig_name,"
                  " sig_type, first_seen, last_seen, sig_code)"
                  " VALUES (?,?,?,?,?,?)",
                  (obs_id, s.get("raw", s.get("name", "?")), s["type"],
                   now, now, s.get("code") or None))
    c.commit()
    c.close()
    return jsonify({"observation_id": obs_id, "counts": counts})


@app.route("/api/stats")
def api_stats():
    c = db()
    rows = c.execute("SELECT * FROM observations ORDER BY ts DESC LIMIT 500"
                     ).fetchall()
    totals = {"observations": len(rows), "unscanned_cosmic": 0,
              "data_sites": 0, "relic_sites": 0, "ghost_components": 0}
    per_site_type = {}
    per_system = {}
    for r in rows:
        totals["unscanned_cosmic"] += r["unscanned"] or 0
        totals["data_sites"] += r["scanned_data"] or 0
        totals["relic_sites"] += r["scanned_relic"] or 0
        totals["ghost_components"] += r["scanned_ghost"] or 0
        try:
            sigs = json.loads(r["detail"] or "[]")
        except json.JSONDecodeError:
            sigs = []
        for s in sigs:
            nm = s.get("raw", "").strip()
            key = nm if s["type"] in ("Data Site", "Relic Site",
                                      "Ghost Site") else s["type"]
            per_site_type[key] = per_site_type.get(key, 0) + 1
        sysn = r["system_name"] or str(r["system_id"])
        d = per_system.setdefault(sysn, {"system": sysn,
                                         "security": r["security"],
                                         "region": r["region_name"],
                                         "visits": 0, "data": 0, "relic": 0,
                                         "cosmic": 0})
        d["visits"] += 1
        d["data"] += r["scanned_data"] or 0
        d["relic"] += r["scanned_relic"] or 0
        d["cosmic"] += r["unscanned"] or 0
    recent = [dict(r) for r in rows[:25]]
    c.close()
    top_types = sorted(per_site_type.items(), key=lambda kv: -kv[1])[:30]
    return jsonify({"totals": totals, "top_site_types": top_types,
                    "systems": list(per_system.values()), "recent": recent})

# ---------------------------------------------------------------------------
# Static reference endpoints
# ---------------------------------------------------------------------------

@app.route("/api/reference")
def api_reference():
    q = (request.args.get("q") or "").lower()
    sec = request.args.get("sec")
    kind = request.args.get("kind")
    sites = SITE_DB["sites"]
    if q:
        sites = [s for s in sites if q in s["name"].lower()
                 or any(q in r.lower() for r in s["regions"])
                 or any(q in w.lower() for w in s.get("wormholes", []))]
    if sec:
        sites = [s for s in sites if s["secClass"] == sec]
    if kind:
        sites = [s for s in sites if s["siteType"] == kind]
    # The wormhole list and the Silent Battleground system list are returned
    # separately so clients can render them as distinct groups (the J-systems
    # used to be merged into "wormholes" and polluted every datalist).
    return jsonify({"count": len(sites), "sites": sites[:400],
                    "regions": SITE_DB["regions"],
                    "wormholes": SITE_DB.get("wormholes", []),
                    "silent_battleground_systems":
                        [s["name"] for s in
                         SITE_DB.get("silentBattlegroundSystems", [])]})


@app.route("/health")
def health():
    return jsonify({"ok": True, "sites": SITE_DB["siteCount"]})


# ---------------------------------------------------------------------------
# Inline stylesheet
#
# The site used to look like raw unstyled HTML for some visitors because the
# external /static/style.css request never reached them (proxies that strip
# static paths, cached old HTML, file:// previews, …).  To make that impossible
# the stylesheet is now inlined into every rendered page below, so a page can
# never be served as bare text.  Templates keep using {{ style_tag }}.
# ---------------------------------------------------------------------------
STYLE_FILE = os.path.join(BASE_DIR, "static", "style.css")
_STYLE_CACHE = {"mtime": None, "css": ""}


def get_style_css():
    """Read static/style.css (cached per modification time)."""
    try:
        mtime = os.path.getmtime(STYLE_FILE)
    except OSError:
        return _STYLE_CACHE["css"]
    if _STYLE_CACHE["mtime"] != mtime:
        try:
            with open(STYLE_FILE, encoding="utf-8") as fh:
                _STYLE_CACHE["css"] = fh.read()
            _STYLE_CACHE["mtime"] = mtime
        except OSError:
            pass
    return _STYLE_CACHE["css"]


@app.context_processor
def inject_style():
    css = get_style_css()
    # "</style>" cannot appear inside an inline <style> element.
    css = css.replace("</sty", "<\\/sty")
    return dict(style_tag=Markup("<style>\n%s\n</style>" % css))


# ---------------------------------------------------------------------------
# Self-contained snapshot export
#
# If a viewer ends up looking at the site through a proxy that serves files
# raw (GitHub "View" on .html, repo file previews, saved copies), a normal
# Flask page still depends on routes + the /static/ request.  /export writes a
# fully self-contained static copy of every page (CSS inlined, no external
# requests) into static/export/.  Those .html files render correctly even when
# served as plain text by such viewers, and can also be opened directly or
# hosted on GitHub Pages from that folder.
# ---------------------------------------------------------------------------

EXPORT_DIR = os.path.join(BASE_DIR, "static", "export")
_EXPORT_PAGES = ["/", "/tracker", "/stats", "/admin", "/auth/login"]


def _render_export_page(path):
    """Render *path* for the static export.  Pages behind the alliance gate
    are rendered with a viewer session so the snapshot contains real content
    (the live routes still enforce the real checks); /admin additionally uses
    the admin character so the admin page is exported too."""
    client = app.test_client()
    if path not in ("/auth/login",):
        with client.session_transaction() as ss:
            ss["character"] = {"id": 0, "name": ADMIN_CHARACTER,
                               "alliance_name": REQUIRED_ALLIANCE}
    return client.get(path).get_data(as_text=True)


def build_static_export():
    """Render every HTML page to static/export/*.html with CSS inlined."""
    os.makedirs(EXPORT_DIR, exist_ok=True)
    written = []
    client = app.test_client()
    for path in _EXPORT_PAGES:
        with app.test_request_context(path):
            html = _render_export_page(path)
            name = ("index" if path == "/" else
                    path.strip("/").replace("/", "_")) + ".html"
            out = os.path.join(EXPORT_DIR, name)
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(html)
            written.append(name)
    return written


@app.route("/admin/export")
def admin_export():
    written = build_static_export()
    return jsonify({"ok": True, "files": written, "dir": EXPORT_DIR})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
            debug=False)
