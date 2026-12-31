#!/usr/bin/env python3
"""Checks that the ESI Authorization bearer token comes from user input
(login form / POST /auth/token / request body) instead of a hard-coded value."""
import json

import app as appmod


class FakeResp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload


seen_headers = []


def fake_get(url, headers=None, params=None, timeout=None, **kw):
    seen_headers.append((url, dict(headers or {})))
    if "location" in url:
        return FakeResp({"solar_system_id": 30000142})
    return FakeResp({"ship_type_id": 587}, status=403)


def fake_post(url, headers=None, json=None, timeout=None, **kw):
    if url.endswith("/universe/ids"):
        names = json or []
        return FakeResp({"characters": [{"id": 90000001, "name": n}
                                        for n in names],
                         "systems": [{"id": 30000142, "name": n}
                                     for n in names]})
    if url.endswith("/universe/names"):
        ids = json or []
        return FakeResp([{"id": i, "name": f"Name{i}", "category": "system"}
                         for i in ids])
    return FakeResp({})


appmod.requests.get = fake_get
appmod.requests.post = fake_post
appmod.app.config["TESTING"] = True


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    assert cond, name


# --- token normalization ("Bearer 123" and bare tokens both accepted) ---
check("normalize strips Bearer prefix",
      appmod.normalize_bearer_token("Bearer 123") == "123")
check("normalize keeps bare token",
      appmod.normalize_bearer_token("  abc.def ") == "abc.def")
check("normalize handles empty", appmod.normalize_bearer_token("") == "")

with appmod.app.test_client() as c:
    # --- login without a token: no Authorization header is sent to ESI ---
    seen_headers.clear()
    r = c.post("/auth/login", data={"character_name": "Test Char"})
    check("login (no token) redirects", r.status_code == 302)
    check("login (no token) sends no authed ESI call",
          not any("Authorization" in h for _, h in seen_headers))

    # --- login WITH a user-supplied token ---
    seen_headers.clear()
    with c.session_transaction() as s:
        s.pop("sso", None)
    r = c.post("/auth/login", data={"character_name": "Test Char",
                                    "access_token": "Bearer 123"})
    check("login (token) redirects", r.status_code == 302)
    auth_calls = [(u, h) for u, h in seen_headers
                  if "Authorization" in h]
    check("location call carries user token", len(auth_calls) >= 1)
    check("header value is 'Bearer 123'",
          all(h["Authorization"] == "Bearer 123" for _, h in auth_calls))
    check("compat date header present",
          all(h.get("X-Compatibility-Date") == "2026-11-19"
              for _, h in auth_calls))
    check("session stores bare token",
          c.get("/api/location").status_code == 200)

    # --- /auth/token replaces the token later on ---
    r = c.post("/auth/token", json={"access_token": "fresh-token-xyz"},
               headers={"Accept": "application/json"})
    d = json.loads(r.data)
    check("/auth/token ok", r.status_code == 200 and d.get("ok"))
    seen_headers.clear()
    r = c.post("/api/location", json={})
    d = json.loads(r.data)
    check("api/location uses new user token",
          d.get("user_token") is True and d.get("sso") is True)
    check("new token sent to ESI",
          all(h.get("Authorization") == "Bearer fresh-token-xyz"
              for _, h in seen_headers if "Authorization" in h))

    # --- per-request token through /api/location body ---
    seen_headers.clear()
    r = c.post("/api/location", json={"access_token": "Bearer one-shot"})
    d = json.loads(r.data)
    check("per-request token accepted", d.get("user_token") is True)
    check("per-request token used",
          all(h.get("Authorization") == "Bearer one-shot"
              for _, h in seen_headers if "Authorization" in h))

print("\nAll checks passed.")
