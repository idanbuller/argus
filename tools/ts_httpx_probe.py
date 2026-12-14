"""Try the Timesketch upload with httpx multipart, to compare against our hand-rolled body."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".pylibs"))
ROOT.joinpath("lab/.tmp").mkdir(parents=True, exist_ok=True)

import httpx  # noqa: E402

BASE = "http://127.0.0.1:5000"
csv = ROOT / "lab/.tmp/ts_live_timeline.csv"

with httpx.Client(base_url=BASE, timeout=60) as c:
    token = ""
    for path in ("/", "/login/"):
        r = c.get(path)
        if 'name="csrf-token" content="' in r.text:
            token = r.text.split('name="csrf-token" content="')[1].split('"')[0]
            break
    print("csrf:", bool(token))
    c.headers["X-CSRFToken"] = token
    r = c.post("/login/", data={
        "username": os.environ.get("TIMESKETCH_USER", "argus"),
        "password": os.environ.get("TIMESKETCH_PASSWORD", "ArgusLab!2026"),
    })
    print("login:", r.status_code)
    r = c.post("/api/v1/sketches/", json={"name": "argus-httpx", "description": "probe"})
    print("sketch:", r.status_code, r.text[:120])
    sketch_id = r.json()["objects"][0]["id"] if r.status_code < 400 else None
    if sketch_id:
        with csv.open("rb") as fh:
            r = c.post("/api/v1/upload/",
                       data={"sketch_id": str(sketch_id), "name": "httpx-timeline",
                             "timeline_name": "httpx-timeline"},
                       files={"file": (csv.name, fh, "text/csv")})
        print("upload:", r.status_code, r.text[:300])

