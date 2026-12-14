"""
timesketch_core - push timelines into Timesketch and open sketches, with a session + CSRF handshake.

Contract verified against a live Timesketch (2026-12): GET / for the `<meta name="csrf-token">`,
POST /login/ with form credentials, then JSON API at /api/v1/... with the X-CSRFToken header.

Nothing here deletes or edits existing sketches: create a sketch, upload a timeline, list what exists.
"""

from __future__ import annotations

import http.cookiejar
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[2]
ENV_FILE = ARGUS / ".env"


class TsError(Exception):
    pass


def load_env() -> None:
    if not ENV_FILE.exists():
        return
    for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() not in os.environ:
            os.environ[k.strip()] = v.strip().strip('"').strip("'")


def config() -> dict:
    load_env()
    return {"url": os.environ.get("TIMESKETCH_URL", "http://127.0.0.1:5000").rstrip("/"),
            "user": os.environ.get("TIMESKETCH_USER", "argus"),
            "password": os.environ.get("TIMESKETCH_PASSWORD", "ArgusLab!2026")}


class Client:
    def __init__(self) -> None:
        self.cfg = config()
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""
        self.logged_in = False

    # ------------------------------------------------------------------ plumbing
    def _request(self, method: str, path: str, data: bytes | None = None,
                 headers: dict | None = None, timeout: int = 60):
        h = {"X-CSRFToken": self.csrf, "Referer": self.cfg["url"] + "/"}
        h.update(headers or {})
        req = urllib.request.Request(self.cfg["url"] + path, data=data, method=method, headers=h)
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()[:500]
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise TsError(f"cannot reach Timesketch at {self.cfg['url']}: {e}") from e

    def _json(self, status: int, body: bytes, what: str):
        if status in (401, 403):
            raise TsError(f"{what}: auth rejected (HTTP {status}) - check TIMESKETCH_USER/PASSWORD")
        if status >= 400:
            raise TsError(f"{what}: HTTP {status}: {body[:200]!r}")
        try:
            return json.loads(body)
        except ValueError as e:
            raise TsError(f"{what}: response was not JSON: {body[:120]!r}") from e

    def login(self) -> dict:
        status, page = self._request("GET", "/", timeout=30)
        m = re.search(rb'name="csrf-token" content="([^"]+)"', page or b"")
        self.csrf = m.group(1).decode() if m else ""
        form = urllib.parse.urlencode({"username": self.cfg["user"],
                                       "password": self.cfg["password"]}).encode()
        status, body = self._request("POST", "/login/", form,
                                     {"Content-Type": "application/x-www-form-urlencoded"}, timeout=30)
        if status >= 400:
            raise TsError(f"login failed (HTTP {status}) - check the timesketch user credentials")
        self.logged_in = True
        return {"logged_in": True, "csrf": bool(self.csrf)}

    def ensure_login(self) -> None:
        if not self.logged_in:
            self.login()

    # --------------------------------------------------------------------- read
    def status(self) -> dict:
        try:
            self.ensure_login()
            status, body = self._request("GET", "/api/v1/sketches/")
            data = self._json(status, body, "sketch list")
            return {"reachable": True, "url": self.cfg["url"], "user": self.cfg["user"],
                    "sketches": data.get("meta", {}).get("total_items", len(data.get("objects") or []))}
        except TsError as e:
            return {"reachable": False, "url": self.cfg["url"], "error": str(e)}

    def sketches(self) -> list[dict]:
        """All sketches, paging until the API says there is no next page (the API defaults to ~10)."""
        self.ensure_login()
        out: list[dict] = []
        page = 1
        while page <= 50:
            status, body = self._request("GET", f"/api/v1/sketches/?page={page}")
            data = self._json(status, body, "sketch list")
            for s in data.get("objects") or []:
                out.append({"id": s.get("id"), "name": s.get("name"),
                            "description": s.get("description", ""),
                            "created_at": s.get("created_at"), "status": s.get("status")})
            if not data.get("meta", {}).get("has_next"):
                break
            page += 1
        return out

    # -------------------------------------------------------------------- write
    def create_sketch(self, name: str, description: str = "") -> dict:
        self.ensure_login()
        payload = json.dumps({"name": name, "description": description}).encode()
        status, body = self._request("POST", "/api/v1/sketches/", payload,
                                     {"Content-Type": "application/json"})
        data = self._json(status, body, "create sketch")
        obj = (data.get("objects") or [{}])[0]
        return {"id": obj.get("id"), "name": obj.get("name", name),
                "url": f"{self.cfg['url']}/sketch/{obj.get('id')}/"}

    def upload(self, sketch_id: int | str, file_path: str, timeline_name: str = "") -> dict:
        self.ensure_login()
        p = Path(file_path).expanduser()
        if not p.exists():
            raise TsError(f"no such timeline file: {p}")
        if p.stat().st_size > 500 * 1024 * 1024:
            raise TsError("file larger than 500 MB; split the timeline before uploading")
        boundary = "----argus" + uuid.uuid4().hex
        parts: list[bytes] = []

        def field(name: str, value: str) -> None:
            parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode())

        field("sketch_id", str(sketch_id))
        field("name", timeline_name or p.stem)
        field("timeline_name", timeline_name or p.stem)
        # Timesketch refuses an upload whose declared size is 0 ("File is empty"), even when bytes follow.
        data = p.read_bytes()
        field("total_file_size", str(len(data)))
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{p.name}\"\r\n"
            f"Content-Type: text/csv\r\n\r\n".encode())
        parts.append(data)
        parts.append(f"\r\n--{boundary}--\r\n".encode())
        payload = b"".join(parts)
        status, body = self._request("POST", "/api/v1/upload/", payload,
                                     {"Content-Type": f"multipart/form-data; boundary={boundary}"},
                                     timeout=600)
        data = self._json(status, body, "timeline upload")
        objs = data.get("objects") or [{}]
        return {"sketch_id": sketch_id, "uploaded": p.name, "bytes": len(payload),
                "timelines": [o.get("name") for o in objs if isinstance(o, dict)][:5],
                "url": f"{self.cfg['url']}/sketch/{sketch_id}/"}
