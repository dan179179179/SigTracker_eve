# EVE Online — Exploration Site Statistics Collector

A web app for collecting statistics on EVE Online exploration sites.

## Features
- **Character-name authentication** (no EVE SSO / OAuth). The user enters
  their character name, which is then resolved entirely through the public
  ESI API:
  1. `POST https://esi.evetech.net/universe/ids` converts the character
     **name → character ID**;
  2. `GET https://esi.evetech.net/characters/{character_id}/location`
     returns the character's current **system ID**;
  3. `POST https://esi.evetech.net/universe/names` converts the system
     **ID → system name**, which is displayed in the header and tracker.
  (Note: ESI only exposes a character's location to its owner, so when the
  lookup is unavailable the tracker falls back to manual system entry.)
- **Signature paste**: paste rows directly from the in-game scan window /
  overview; signatures are parsed & classified automatically (data site,
  relic site, cosmic anomaly, wormhole, gas cloud, ghost components…).
- **Position tracking**: every paste is stored as a timestamped observation
  (system, security status, region, ship) so the capsuleer's location on the
  site is tracked over time.
- **Voice advice** (Web Speech API): when you enter a new system the app
  speaks *“You have entered X. Please paste the current number of signatures.”*
- **Collected stats**: number of unscanned signatures (they will appear as
  cosmic anomalies), counts of each relic and data site type, per-system
  breakdowns.
- **Possible-sites lookup**: shows which exploration sites may appear at the
  pilot's current location by matching their **region** and the current
  system **security status** against the table in this repository
  (`EvE online sites.xlsx`, parsed to `static/sites.json`). The spreadsheet
  has two sheets: the main site list (with explicit wormhole-system columns)
  and a **Silent Battleground** sheet listing J-space systems with timer
  sites — the tracker flags you when you enter one of those systems.

## Setup

### One-command launch
```bash
./launch.sh
```
`launch.sh` runs every step below automatically (git pull → pip install →
build_sites.py → app.py). Override the interpreter with `PYTHON=... ./launch.sh`
or the port with `PORT=8080 ./launch.sh`.

### Manual steps
```bash
cd  _PRG
cd SigTracker_eve
git pull https://github.com/dan179179179/SigTracker_eve.git
pip install -r requirements.txt
python build_sites.py
python app.py
```
Open http://localhost:5000 → click **“Identify by character name”**, enter
your character name, then Home → Tracker → Statistics.

Pages work without identification too (manual location entry); identifying
only attaches observations to your character and pre-fills your current
system from ESI.

## Layout
- `launch.sh` – one-command launcher (runs all Setup steps and starts the app)
- `app.py` – Flask server (character-name auth via ESI, parse/classify, stats API)
- `build_sites.py` – spreadsheet → JSON converter
- `templates/` – index, login, tracker, stats pages
- `static/` – CSS + generated `sites.json`
