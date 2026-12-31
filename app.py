#!/usr/bin/env python3
"""
Exploration Site Statistics Collector for EVE Online.

- Simple authentication: the user enters their character name. The name is
  resolved to a character ID via ESI POST /universe/ids/, the character's
  current solar-system ID is fetched with GET /characters/{id}/location/ and
  converted back to a system name with POST /universe/names/ for display.
  (No EVE SSO / OAuth involved.)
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EXPLORDB_PATH", os.path.join(BASE_DIR, "explor.db"))

# ---------------------------------------------------------------------------
# ESI endpoints (public API — no authentication required)
# ---------------------------------------------------------------------------
ESI_BASE = "https://esi.evetech.net/latest"
ESI_IDS_URL = "https://esi.evetech.net/universe/ids"        # names -> ids
ESI_NAMES_URL = "https://esi.evetech.net/universe/names"    # ids -> names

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


def _sso_headers():
    """Headers for an authenticated ESI call using the stored SSO access
    token — mirrors the sample integration:

        Authorization: Bearer <access_token>
        X-Compatibility-Date: 2026-11-19
        Accept: application/json

    Returns None when the user has not authorized via EVE SSO yet."""
    tok = session.get("sso") or {}
    token = tok.get("access_token")
    if not token:
        return None
    # Refresh the token if it is about to expire and we have a refresh token.
    if tok.get("refresh_token") and tok.get("expires_at", 0) - 30 < time.time():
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
    """Authenticated GET against ESI (Bearer token from EVE SSO).
    Returns (status_code, payload_or_None)."""
    headers = _sso_headers()
    if headers is None:
        return (None, None)  # not logged in via SSO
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
    called with the EVE SSO bearer token obtained through /auth/login:

        Authorization: Bearer <access_token>
        X-Compatibility-Date: 2026-11-19

    Without an SSO token (or on 401/403) we return None so callers can fall
    back to manual entry."""
    status, payload = esi_get_auth(f"/latest/characters/{character_id}/"
                                   f"location/")
    if status == 200 and isinstance(payload, dict):
        return payload
    return None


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
                character=current_character())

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

    # Enrich with public corporation info (best effort; esi_get returns
    # None on error so a missing/forbidden endpoint never breaks login)
    corp_info = esi_get(f"/characters/{char_id}/corporation/") or {}
    corp_id = corp_info.get("corporation_id")
    if corp_id:
        corp_names = resolve_names([corp_id])
        character["corporation_id"] = corp_id
        character["corporation_name"] = (corp_names.get(corp_id) or {}).get(
            "name")
    return character


def _wants_json():
    return request.is_json or \
        request.accept_mimetypes.best == "application/json"


@app.route("/auth/login", methods=["GET", "POST"])
def auth_login():
    """Ask the user for their character name and look it up via ESI."""
    if request.method == "GET":
        return render_template("login.html", error=None, value="")
    name = (request.form.get("character_name")
            or (request.get_json(silent=True) or {}).get("character_name")
            or "").strip()
    if not name:
        error = "Please enter your character name."
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 400
        return render_template("login.html", error=error, value=name), 400
    try:
        character = _login_character(name)
    except requests.RequestException:
        character = None
        error = ("Could not reach the ESI API. Please try again in a "
                 "moment.")
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 502
        return render_template("login.html", error=error, value=name), 502
    if not character:
        error = (f"No EVE Online character named “{name}” was found via "
                 "ESI /universe/ids/. Check the spelling and try again.")
        if _wants_json():
            return jsonify({"ok": False, "error": error}), 404
        return render_template("login.html", error=error, value=name), 404

    session["character"] = character
    c = db()
    c.execute("INSERT OR REPLACE INTO characters VALUES (?,?,?,?,?,?,?)",
              (character["id"], character["name"],
               character.get("corporation_id"),
               character.get("corporation_name"),
               None, None, time.time()))
    c.commit()
    c.close()
    if _wants_json():
        return jsonify({"ok": True, "character": character})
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
            "login.html", error=None, value="",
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


def _sso_finish(code):
    """Swap an authorization code for tokens (asking the user to paste the
    code if needed) and log the authorized character in."""
    verifier = session.pop("sso_verifier", "")
    tok = _sso_exchange_token(code, verifier)
    if not tok or not tok.get("access_token"):
        return render_template("login.html", value="",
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
                   None, None, time.time()))
        c.commit()
        c.close()
    return redirect(url_for("tracker"))


@app.route("/auth/callback")
def auth_callback():
    """SSO redirect target. If the browser delivered ?code= directly we use
    it; otherwise (copy/paste flow) we ask the user to enter the code."""
    if request.args.get("state") != session.pop("sso_state", None):
        # A manually-entered code has no state param; only warn when a
        # redirect was actually attempted with a mismatched/missing state.
        if "code" in request.args or request.args.get("error"):
            return render_template("login.html", value="",
                                   error="SSO state mismatch — please retry.",
                                   sso_error=None), 400
    err = request.args.get("error")
    code = request.args.get("code")
    if err or not code:
        # Ask the user for the authorization code instead of failing.
        return render_template(
            "login.html", value="", error=None, sso_error=None,
            ask_code=True,
            code_hint=("EVE SSO did not redirect back automatically"
                       + (f" ({err})" if err else "") +
                       ". If your browser shows a URL like "
                       "localhost:5000/auth/callback?code=XXXX..., copy the "
                       "value of the code parameter and paste it below."))
    return _sso_finish(code.strip())


@app.route("/auth/code", methods=["GET", "POST"])
def auth_code():
    """Manual entry of the EVE SSO authorization code (for users whose
    browser cannot complete the redirect automatically)."""
    if request.method == "GET":
        return render_template("login.html", value="", error=None,
                               sso_error=None, ask_code=True,
                               code_hint="Paste the code from the SSO "
                                         "redirect URL below.")
    code = (request.form.get("code") or "").strip()
    if not code:
        return render_template("login.html", value="", error=None,
                               sso_error=None, ask_code=True,
                               code_hint="Please paste the authorization "
                                         "code you received."), 400
    return _sso_finish(code)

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
    Manual overrides are supported so the tracker keeps working when ESI
    does not expose the location publicly."""
    ch = current_character() or {}
    result = {"character": ch or None}
    body = request.get_json(silent=True) or {}
    loc = None
    ship = None
    if ch.get("id"):
        # 1. Character id -> current system id (Bearer token from EVE SSO;
        #    returns None when the user has not authorized via SSO)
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
    })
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
