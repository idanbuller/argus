"""Probe the local Timesketch API: CSRF header + login + sketch + upload contract."""

import http.cookiejar
import json
import os
import re
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:5000"
USER, PASSWORD = os.environ.get("TIMESKETCH_USER", "argus"), os.environ.get("TIMESKETCH_PASSWORD", "ArgusLab!2026")

cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
state = {"csrf": ""}


def call(method, path, data=None, headers=None):
    h = {"X-CSRFToken": state["csrf"], "Referer": BASE + "/"}
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        r = op.open(req, timeout=25)
        return r.status, r.read()[:400].decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        return getattr(e, "code", 0), str(e)[:150]


status, page = call("GET", "/")
m = re.search(r'name="csrf-token" content="([^"]+)"', page)
state["csrf"] = m.group(1) if m else ""
print("1) csrf from SPA:", bool(state["csrf"]))

form = urllib.parse.urlencode({"username": USER, "password": PASSWORD}).encode()
print("2) login POST:", call("POST", "/login/", form,
                            {"Content-Type": "application/x-www-form-urlencoded"}))
print("3) api sketches:", call("GET", "/api/v1/sketches/"))

payload = json.dumps({"name": "argus-probe", "description": "integration probe"}).encode()
status, body = call("POST", "/api/v1/sketches/", payload, {"Content-Type": "application/json"})
print("4) sketch create:", status, body[:200])
