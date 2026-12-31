#!/usr/bin/env python3
"""
Exploration Site Statistics Collector for EVE Online.

- EVE SSO login (OAuth2 + PKCE) requesting scopes for:
    * character location (current system / body)
    * character ship (current active ship type)
    * corporation & alliance membership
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

import base64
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EXPLORDB_PATH", os.path.join(BASE_DIR, "explor.db"))

# ---------------------------------------------------------------------------
# EVE SSO configuration  (register an app at https://developers.eveonline.com)
# Scopes requested per the task: location, ship, corporation, alliance.
# ---------------------------------------------------------------------------
SSO_CLIENT_ID = os.environ.get("EVE_SSO_CLIENT_ID", "")
SSO_CLIENT_SECRET = os.environ.get("EVE_SSO_CLIENT_SECRET", "")
SSO_CALLBACK_URL = os.environ.get(
    "EVE_SSO_CALLBACK_URL", "http://localhost:5000/auth/callback")
SSO_SCOPES = [
    "esi-characters.read_location.v1",
    "esi-characters.read_ships.v1",
    "esi-characters.read_corporation_roles.v1",
    "esi-corporations.read_corporation_membership.v1",
    "esi-alliances.read_contacts.v1",
]
SSO_AUTH_URL = "https://login.eveonline.com/v2/oauth/authorize/"
SSO_TOKEN_URL = "https://login.eveonline.com/v2/oauth/token/"
SSO_JWKS_URL = ("https://login.eveonline.com/jwt/jwks/"
                "strategies/best")
ESI_BASE = "https://esi.evetech.net/latest"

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
               "ghost": "Ghost-site component", "other": "Special site"}


def possible_sites(region=None, sec_status=None, is_wormhole=False):
    """Return sites that may appear for the given region + security status."""
    bucket = "wormhole" if is_wormhole else sec_bucket(sec_status)
    out = []
    for s in SITE_DB["sites"]:
        sc = s["secClass"]
        regions = s["regions"]
        region_match = True
        if region:
            region_match = (region in regions or
                            any("All Low-Security" in r for r in regions))
        if is_wormhole:
            sec_match = sc in ("wormhole", "nullsec", "any") or \
                any(r.startswith("Class") or r == "J-space" for r in regions)
        elif bucket == "nullsec":
            sec_match = sc in ("nullsec", "any")
        elif bucket == "lowsec":
            sec_match = sc in ("lowsec", "nullsec", "any")
        elif bucket == "highsec":
            sec_match = sc in ("highsec", "any")
        else:
            sec_match = True
        if region_match and sec_match:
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
    for label, keys in SIGNATURE_RULES:
        for k in keys:
            if k in n:
                return label
    return "Other"


def parse_pasted_signatures(text):
    """Parse text pasted straight from the in-game scan window.

    Handles lines like:
        Data Site - Local Angel Cartel Mainframe
        R 16m  L  Cosmic Signature  ...   (overview style)
        D 22km  Relic Site - Ruined Blood Raider Excavation
    """
    sigs = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Strip leading overview columns like "D 22km  L" / timestamps
        line = line.replace("\t", " ")
        m = None
        # Keep only the meaningful part after a signature-type keyword
        for kw in ("Data Site", "Relic Site", "Cosmic Anomaly", "Ghost Site",
                   "Wormhole", "Signature", "Anomaly"):
            idx = line.lower().find(kw.lower())
            if idx != -1:
                line = line[idx:]
                break
        else:
            # drop distance tokens like "16m", "22km", "1.4 AU"
            line = " ".join(t for t in line.split()
                            if not re.fullmatch(r"[\d.,]+\s?(m|km|au)", t,
                                                re.I))
        if len(line) < 4:
            continue
        sig_type = classify_signature(line)
        sigs.append({"raw": line, "type": sig_type})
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
        first_seen REAL, last_seen REAL, cleared INTEGER DEFAULT 0
    );
    """)
    c.commit()
    c.close()


init_db()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def esi_get(path, token=None, params=None):
    headers = {"Accept": "application/json",
               "User-Agent": "EveExplorationStats/1.0 (contact: local dev)"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = requests.get(ESI_BASE + path, headers=headers, params=params,
                     timeout=15)
    if r.status_code != 200:
        return None
    return r.json()


def refresh_sso_token():
    tok = session.get("sso")
    if not tok:
        return None
    if tok.get("expires_at", 0) - 30 > time.time():
        return tok["access_token"]
    data = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]}
    auth = requests.auth.HTTPBasicAuth(SSO_CLIENT_ID, SSO_CLIENT_SECRET)
    try:
        r = requests.post(SSO_TOKEN_URL, data=data, auth=auth,
                          headers={"Content-Type": "application/x-www-form-urlencoded"},
                          timeout=15)
    except requests.RequestException:
        return tok["access_token"]
    if r.status_code != 200:
        return tok["access_token"]
    j = r.json()
    tok["access_token"] = j["access_token"]
    tok["refresh_token"] = j.get("refresh_token", tok["refresh_token"])
    tok["expires_at"] = time.time() + j.get("expires_in", 1199)
    session["sso"] = tok
    return tok["access_token"]


def current_character():
    return session.get("character")


@app.context_processor
def inject_globals():
    return dict(logged_in=bool(current_character()),
                character=current_character(),
                sso_configured=bool(SSO_CLIENT_ID))

# ---------------------------------------------------------------------------
# Auth routes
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


def _jwt_payload(token):
    """Decode JWT claims without signature verification (display only)."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return {}


@app.route("/auth/login")
def auth_login():
    if not SSO_CLIENT_ID:
        return render_template("no_config.html",
                               callback_url=SSO_CALLBACK_URL,
                               scopes=" ".join(SSO_SCOPES)), 500
    import base64
    import hashlib
    state = secrets.token_urlsafe(16)
    verifier = secrets.token_urlsafe(64)[:128]
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    session["oauth_state"] = state
    session["pkce_verifier"] = verifier
    params = {
        "response_type": "code",
        "redirect_uri": SSO_CALLBACK_URL,
        "client_id": SSO_CLIENT_ID,
        "scope": " ".join(SSO_SCOPES),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return redirect(f"{SSO_AUTH_URL}?{urlencode(params)}")


@app.route("/auth/callback")
def auth_callback():
    code = request.args.get("code")
    state = request.args.get("state")
    if not code or state != session.get("oauth_state"):
        return "Invalid OAuth state", 400
    auth = (SSO_CLIENT_ID, SSO_CLIENT_SECRET) if SSO_CLIENT_SECRET else None
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": SSO_CLIENT_ID,
        "code_verifier": session.get("pkce_verifier", ""),
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    r = requests.post(SSO_TOKEN_URL, data=data, auth=auth, headers=headers,
                      timeout=15)
    if r.status_code != 200:
        return f"SSO token exchange failed: {r.text}", 500
    tok = r.json()
    access = tok["access_token"]
    # Decode the JWT payload locally. NOTE: this reads claims without
    # verifying the signature; a production deployment must validate the
    # token against SSO_JWKS_URL first.
    payload = _jwt_payload(access)
    char_id = int(payload.get("sub", "CHARACTER:EVE:0").split(":")[-1])
    char_name = payload.get("name", f"Character {char_id}")
    session["sso"] = {"access_token": access,
                      "refresh_token": tok.get("refresh_token"),
                      "expires_at": time.time() + tok.get("expires_in", 1199)}
    session["character"] = {"id": char_id, "name": char_name}

    # Pull corporation / alliance info
    corp = esi_get(f"/characters/{char_id}/corporation/", token=access) or {}
    char_info = esi_get(f"/characters/{char_id}/", token=access) or {}
    corp_id = corp.get("corporation_id")
    corp_name = None
    alliance_id = corp.get("alliance_id")
    alliance_name = None
    if corp_id:
        cinfo = esi_get(f"/corporations/{corp_id}/") or {}
        corp_name = cinfo.get("ticker") and \
            f"{cinfo['name']} [{cinfo['ticker']}]" or cinfo.get("name")
        alliance_id = cinfo.get("alliance_id", alliance_id)
    if alliance_id:
        ainfo = esi_get(f"/alliances/{alliance_id}/") or {}
        alliance_name = ainfo.get("name")
    session["character"].update({
        "corporation_id": corp_id, "corporation_name": corp_name,
        "alliance_id": alliance_id, "alliance_name": alliance_name,
        "birthday": char_info.get("birthday"),
    })
    c = db()
    c.execute("INSERT OR REPLACE INTO characters VALUES (?,?,?,?,?,?,?)",
              (char_id, char_name, corp_id, corp_name, alliance_id,
               alliance_name, time.time()))
    c.commit()
    c.close()
    return redirect(url_for("tracker"))


@app.route("/auth/logout")
def auth_logout():
    session.pop("sso", None)
    session.pop("character", None)
    return redirect(url_for("index"))

# ---------------------------------------------------------------------------
# Location snapshot (uses ESI where token permits, falls back to client data)
# ---------------------------------------------------------------------------

def _resolve_system_by_name(name):
    """Resolve a solar-system name typed by the user via ESI /universe/ids/."""
    try:
        r = requests.post(ESI_BASE + "/universe/ids/",
                          json=[name], timeout=10)
        if r.status_code != 200:
            return None
        for hit in r.json().get("systems", []):
            if hit["name"].lower() == name.lower():
                return hit["id"]
    except Exception:
        pass
    return None


@app.route("/api/location", methods=["GET", "POST"])
def api_location():
    """Current location + ship. Prefer ESI; allow manual override so the
    tracker keeps working even without full token scopes."""
    ch = current_character()
    result = {"character": ch}
    body = request.get_json(silent=True) or {}
    token = refresh_sso_token() if ch else None
    loc = None
    ship = None
    if ch and token:
        loc = esi_get(f"/characters/{ch['id']}/location/", token=token)
        ship = esi_get(f"/characters/{ch['id']}/ship/", token=token)
    system_id = body.get("system_id") or _extract_system(loc)
    manual = bool(body.get("manual"))
    manual_sec = body.get("security_status")
    manual_region = body.get("region_name")
    manual_ship = body.get("ship_type_name")
    if not system_id and body.get("system_name"):
        system_id = _resolve_system_by_name(body["system_name"])
    ship_type_id = body.get("ship_type_id") or (ship or {}).get("ship_type_id")
    solar = esi_get(f"/universe/structures/{system_id}/") if isinstance(
        system_id, int) and system_id > 40_000_000 else None
    if solar:
        system_id = solar["system_id"]
    sysinfo = esi_get(f"/universe/systems/{system_id}/") if system_id else None
    region_id = (sysinfo or {}).get("region_id")
    region = esi_get(f"/universe/regions/{region_id}/") if region_id else None
    is_wh = region_id == 10000043  # 10000043 = Wormhole space
    result.update({
        "system_id": system_id,
        "system_name": (sysinfo or {}).get("name") or body.get("system_name"),
        "security_status": (sysinfo or {}).get("security_status"),
        "region_id": region_id,
        "region_name": (region or {}).get("name") or manual_region,
        "is_wormhole": is_wh,
        "ship_type_id": ship_type_id,
        "ship_type_name": _type_name(ship_type_id) or manual_ship,
        "source": "esi" if (loc or ship or sysinfo) else "manual",
    })
    if is_wh:
        result["security_status"] = None
    # Manual overrides fill gaps where ESI has no data (no SSO / no scope)
    if result["security_status"] is None and manual_sec is not None:
        try:
            sec = float(manual_sec)
            result["security_status"] = sec
            if result["region_name"] is None:
                result["region_name"] = "Wormhole space" if sec < 0.1 else None
        except (TypeError, ValueError):
            pass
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
    try:
        names = requests.post(ESI_BASE + "/universe/names/",
                              json=[{"id": type_id, "category": "inventory_type"}],
                              timeout=10).json()
        name = names[0]["name"] if names else None
    except Exception:
        name = None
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
    sec_status = float(sec) if sec not in (None, "", "null") else None
    sites = possible_sites(region or None, sec_status, wh)
    grouped = {}
    for s in sites:
        key = KIND_LABELS.get(s["siteType"], s["siteType"])
        grouped.setdefault(key, []).append(
            {"name": s["name"], "faction": s["faction"],
             "tier": s["tier"], "cans": s["cans"],
             "restricted_to_region": bool(region) and region in s["regions"]})
    return jsonify({"region": region, "security": sec_status,
                    "wormhole": wh, "groups": grouped})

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
                  " sig_type, first_seen, last_seen) VALUES (?,?,?,?,?)",
                  (obs_id, s.get("raw", s.get("name", "?")), s["type"],
                   now, now))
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
                 or any(q in r.lower() for r in s["regions"])]
    if sec:
        sites = [s for s in sites if s["secClass"] == sec]
    if kind:
        sites = [s for s in sites if s["siteType"] == kind]
    return jsonify({"count": len(sites), "sites": sites[:400],
                    "regions": SITE_DB["regions"]})


@app.route("/health")
def health():
    return jsonify({"ok": True, "sites": SITE_DB["siteCount"]})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
            debug=False)
