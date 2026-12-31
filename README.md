# EVE Online — Exploration Site Statistics Collector

A web app for collecting statistics on EVE Online exploration sites.

## Features
- **EVE SSO authentication** (OAuth2 + PKCE). Scopes requested at login:
  current **location**, current **ship**, **corporation** and **alliance**.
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
  (`EvE online sites.xlsx`, parsed to `static/sites.json`).

## Setup
```bash
pip install -r requirements.txt
python build_sites.py          # regenerate static/sites.json from the xlsx
```

Register an app at https://developers.eveonline.com/applications with
callback `http://localhost:5000/auth/callback` and the scopes listed above, then:
```bash
EVE_SSO_CLIENT_ID=... EVE_SSO_CLIENT_SECRET=... python app.py
```
Open http://localhost:5000 — Home → Tracker → Statistics.

Pages work without SSO too (manual location entry); login only enriches
observations with character/ship/corp/alliance data pulled from ESI.

## Layout
- `app.py` – Flask server (SSO, ESI proxy, parse/classify, stats API)
- `build_sites.py` – spreadsheet → JSON converter
- `templates/` – index, tracker, stats pages
- `static/` – CSS + generated `sites.json`
