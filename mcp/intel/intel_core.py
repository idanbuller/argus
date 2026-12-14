"""
intel_core - read-only indicator enrichment with provenance.

Design rules:

  * Every provider returns `status` in {MATCH, NO_MATCH, UNAVAILABLE}. A missing key is UNAVAILABLE,
    never "clean" - the single most important honesty rule in enrichment.
  * The platform's own words are preserved in `summary`; we never synthesise a verdict.
  * Results are cached in SQLite with a TTL, because these APIs are rate-limited and evidence is queried
    repeatedly during a case.
  * Keys come from the environment (or argus/.env), never from the transcript and never from a case file.

Providers without a key work today: Shodan InternetDB, CIRCL hashlookup, crt.sh, RDAP, Team Cymru DNS.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[2]
CACHE_DB = ARGUS / "evals" / "intel-cache.sqlite"
ENV_FILE = ARGUS / ".env"
UA = {"User-Agent": "argus-intel/1.0 (+dfir-lab)", "Accept": "application/json"}
TTL = {"ip": 86400, "domain": 86400, "hash": 30 * 86400, "url": 86400, "email": 86400}

KEYS = {
    "virustotal": "VT_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "otx": "OTX_API_KEY",
    "abusech": "ABUSECH_AUTH_KEY",
    "greynoise": "GREYNOISE_API_KEY",
}

MATCH, NO_MATCH, UNAVAILABLE = "MATCH", "NO_MATCH", "UNAVAILABLE"


class IntelError(Exception):
    pass


# ------------------------------------------------------------------ env / keys
def load_env() -> None:
    """Load argus/.env if present (KEY=VALUE lines). Never overrides a real environment variable."""
    if not ENV_FILE.exists():
        return
    for line in ENV_FILE.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def key_for(provider: str) -> str:
    load_env()
    return os.environ.get(KEYS.get(provider, ""), "")


# ---------------------------------------------------------------------- typing
def classify(indicator: str) -> str:
    s = indicator.strip().strip('"').strip("'")
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", s):
        return "hash"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if "@" in s and "." in s.split("@")[-1]:
        return "email"
    if s.lower().startswith(("http://", "https://")):
        return "url"
    if "." in s and " " not in s:
        return "domain"
    return "unknown"


# ----------------------------------------------------------------------- http
def _get(url: str, headers: dict | None = None, timeout: int = 15) -> tuple[int, dict | list | str | None]:
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(body)
            except json.JSONDecodeError:
                return r.status, body[:2000]
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, None


def _post(url: str, payload: dict, headers: dict | None = None, timeout: int = 20) -> tuple[int, dict | None]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={**UA, "Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, None


# --------------------------------------------------------------------- cache
def _db() -> sqlite3.Connection:
    CACHE_DB.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(CACHE_DB)
    db.execute("""CREATE TABLE IF NOT EXISTS cache (
                    provider TEXT, indicator TEXT, kind TEXT, payload TEXT, at INTEGER,
                    PRIMARY KEY (provider, indicator))""")
    return db


def cache_get(provider: str, indicator: str) -> dict | None:
    db = _db()
    try:
        row = db.execute("SELECT payload, at FROM cache WHERE provider=? AND indicator=?",
                         (provider, indicator)).fetchone()
        if not row:
            return None
        payload, at = json.loads(row[0]), row[1]
        kind = payload.get("kind", "ip")
        if time.time() - at > TTL.get(kind, 86400):
            return None
        payload["cached"] = True
        return payload
    finally:
        db.close()


def cache_put(provider: str, indicator: str, payload: dict) -> None:
    db = _db()
    try:
        db.execute("INSERT OR REPLACE INTO cache(provider, indicator, kind, payload, at) VALUES(?,?,?,?,?)",
                   (provider, indicator, payload.get("kind", ""), json.dumps(payload), int(time.time())))
        db.commit()
    finally:
        db.close()


# ------------------------------------------------------------------ providers
def _result(provider: str, indicator: str, kind: str, status: str, summary: str,
            url: str = "", raw: dict | None = None) -> dict:
    return {"provider": provider, "indicator": indicator, "kind": kind, "status": status,
            "summary": summary, "url": url, "raw": raw or {}, "cached": False,
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def shodan_internetdb(ind: str, kind: str) -> dict:
    """Free, no key. Open ports and known vulns for an IP."""
    status, data = _get(f"https://internetdb.shodan.io/{ind}")
    if status == 404:
        return _result("shodan_internetdb", ind, kind, NO_MATCH, "no record for this IP", raw={"http": 404})
    if status != 200 or not isinstance(data, dict):
        return _result("shodan_internetdb", ind, kind, UNAVAILABLE, f"HTTP {status}", raw={"http": status})
    ports = data.get("ports") or []
    vulns = data.get("vulns") or []
    summary = f"{len(ports)} open ports ({', '.join(map(str, ports[:8]))})" + \
              (f"; {len(vulns)} known vulns" if vulns else "")
    return _result("shodan_internetdb", ind, kind, MATCH, summary,
                   f"https://www.shodan.io/host/{ind}", data)


def circl_hashlookup(ind: str, kind: str) -> dict:
    """Free, no key. Known-file lookup (NSRL/known-good + community)."""
    algo = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(ind), "sha256")
    status, data = _get(f"https://hashlookup.circl.lu/lookup/{algo}/{ind}")
    if status == 404:
        return _result("circl_hashlookup", ind, kind, NO_MATCH, "not in the known-file corpus",
                       raw={"http": 404})
    if status != 200 or not isinstance(data, dict):
        return _result("circl_hashlookup", ind, kind, UNAVAILABLE, f"HTTP {status}", raw={"http": status})
    name = data.get("FileName") or data.get("fileName") or "known file"
    return _result("circl_hashlookup", ind, kind, MATCH, f"known file: {name}",
                   f"https://hashlookup.circl.lu/lookup/{algo}/{ind}", data)


def crtsh(ind: str, kind: str) -> dict:
    """Free, no key. Certificate transparency subdomains."""
    status, data = _get(f"https://crt.sh/?q=%25.{urllib.parse.quote(ind)}&output=json")
    if status != 200 or not isinstance(data, list):
        return _result("crt_sh", ind, kind, UNAVAILABLE, f"HTTP {status}", raw={"http": status})
    names = sorted({n.strip().lower() for row in data for n in (row.get("name_value") or "").split("\n") if n})
    if not names:
        return _result("crt_sh", ind, kind, NO_MATCH, "no certificates in CT logs")
    return _result("crt_sh", ind, kind, MATCH, f"{len(names)} names in CT logs, e.g. {', '.join(names[:5])}",
                   f"https://crt.sh/?q=%25.{urllib.parse.quote(ind)}", {"names": names[:100]})


def rdap(ind: str, kind: str) -> dict:
    """Free, no key. Registration data for a domain."""
    status, data = _get(f"https://rdap.org/domain/{ind}")
    if status == 404:
        return _result("rdap", ind, kind, NO_MATCH, "not a registered domain", raw={"http": 404})
    if status != 200 or not isinstance(data, dict):
        return _result("rdap", ind, kind, UNAVAILABLE, f"HTTP {status}", raw={"http": status})
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar = ""
    for ent in data.get("entities", []) or []:
        for v in (ent.get("vcardArray") or [[], []])[1] if isinstance(ent.get("vcardArray"), list) else []:
            if isinstance(v, list) and v and v[0] == "fn":
                registrar = registrar or str(v[3])
    summary = f"registered" + (f", registrar {registrar}" if registrar else "") + \
              (f", created {events.get('registration')}" if events.get("registration") else "")
    return _result("rdap", ind, kind, MATCH, summary, f"https://rdap.org/domain/{ind}",
                   {"events": events, "registrar": registrar})


def virustotal(ind: str, kind: str) -> dict:
    key = key_for("virustotal")
    if not key:
        return _result("virustotal", ind, kind, UNAVAILABLE, "no VT_API_KEY configured")
    if kind == "hash":
        status, data = _get(f"https://www.virustotal.com/api/v3/files/{ind}", {"x-apikey": key})
        if status == 404:
            return _result("virustotal", ind, kind, NO_MATCH, "file unknown to VirusTotal", raw={"http": 404})
        if status in (401, 403):
            return _result("virustotal", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
        if status != 200 or not isinstance(data, dict):
            return _result("virustotal", ind, kind, UNAVAILABLE, f"HTTP {status}")
        attrs = (data.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal, total = stats.get("malicious", 0), sum(stats.values()) or 0
        return _result("virustotal", ind, kind, MATCH if mal else NO_MATCH,
                       f"{mal}/{total} engines malicious" + (f"; names: {', '.join(list(attrs.get('names') or [])[:3])}" if attrs.get("names") else ""),
                       f"https://www.virustotal.com/gui/file/{ind}", {"stats": stats})
    if kind == "ip":
        status, data = _get(f"https://www.virustotal.com/api/v3/ip_addresses/{ind}", {"x-apikey": key})
    elif kind == "domain":
        status, data = _get(f"https://www.virustotal.com/api/v3/domains/{ind}", {"x-apikey": key})
    else:
        return _result("virustotal", ind, kind, UNAVAILABLE, "unsupported indicator type")
    if status in (401, 403):
        return _result("virustotal", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("virustotal", ind, kind, UNAVAILABLE, f"HTTP {status}")
    stats = ((data.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
    mal = stats.get("malicious", 0)
    return _result("virustotal", ind, kind, MATCH if mal else NO_MATCH,
                   f"{mal} engines malicious of {sum(stats.values()) or 0}",
                   f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'domain'}/{ind}", stats)


def abuseipdb(ind: str, kind: str) -> dict:
    key = key_for("abuseipdb")
    if not key:
        return _result("abuseipdb", ind, kind, UNAVAILABLE, "no ABUSEIPDB_API_KEY configured")
    url = ("https://api.abuseipdb.com/api/v2/check?ipAddress=" + urllib.parse.quote(ind) +
           "&maxAgeInDays=365")
    status, data = _get(url, {"Key": key, "Accept": "application/json"})
    if status in (401, 403):
        return _result("abuseipdb", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("abuseipdb", ind, kind, UNAVAILABLE, f"HTTP {status}")
    d = data.get("data") or {}
    score = d.get("abuseConfidenceScore", 0)
    reports = d.get("totalReports", 0) or 0
    # A record with reports is a signal even when the confidence score is 0 today: the reports are the
    # observation, the score is the provider's weighting of it.
    return _result("abuseipdb", ind, kind, MATCH if (reports or score) else NO_MATCH,
                   f"abuse confidence {score}%, {reports} reports from "
                   f"{d.get('numDistinctUsers', 0)} users", f"https://www.abuseipdb.com/check/{ind}", d)


def urlscan(ind: str, kind: str) -> dict:
    key = key_for("urlscan")
    if not key:
        return _result("urlscan", ind, kind, UNAVAILABLE, "no URLSCAN_API_KEY configured")
    q = f'page.url:"{ind}"' if kind in ("domain", "url") else f'page.ip:"{ind}"'
    status, data = _get(f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote(q)}&size=5",
                        {"api-key": key})
    if status in (401, 403):
        return _result("urlscan", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("urlscan", ind, kind, UNAVAILABLE, f"HTTP {status}")
    results = data.get("results") or []
    if not results:
        return _result("urlscan", ind, kind, NO_MATCH, "no scans", raw={})
    titles = [r.get("page", {}).get("title", "") for r in results[:3]]
    return _result("urlscan", ind, kind, MATCH, f"{len(results)} scans; titles: {', '.join(t for t in titles if t)[:120]}",
                   f"https://urlscan.io/search/#{urllib.parse.quote(q)}", {"results": results[:3]})


def otx(ind: str, kind: str) -> dict:
    key = key_for("otx")
    if not key:
        return _result("otx", ind, kind, UNAVAILABLE, "no OTX_API_KEY configured")
    section = {"ip": "IPv4", "domain": "domain", "hash": "file"}.get(kind)
    if not section:
        return _result("otx", ind, kind, UNAVAILABLE, "unsupported indicator type")
    status, data = _get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{ind}/general",
                        {"X-OTX-API-KEY": key})
    if status in (401, 403):
        return _result("otx", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("otx", ind, kind, UNAVAILABLE, f"HTTP {status}")
    pulses = data.get("pulse_info", {}).get("count", 0)
    return _result("otx", ind, kind, MATCH if pulses else NO_MATCH,
                   f"in {pulses} pulses", f"https://otx.alienvault.com/indicator/{kind}/{ind}",
                   {"pulses": pulses, "names": [p.get("name") for p in
                                                (data.get("pulse_info", {}).get("pulses") or [])[:5]]})


def abusech_malwarebazaar(ind: str, kind: str) -> dict:
    """Free account key. Is this hash a known malware sample?"""
    key = key_for("abusech")
    if not key:
        return _result("abusech_malwarebazaar", ind, kind, UNAVAILABLE, "no ABUSECH_AUTH_KEY configured")
    status, data = _post("https://mb-api.abuse.ch/api/v1/", {"query": "get_info", "hash": ind},
                         {"Auth-Key": key})
    if status in (401, 403):
        return _result("abusech_malwarebazaar", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("abusech_malwarebazaar", ind, kind, UNAVAILABLE, f"HTTP {status}")
    if data.get("query_status") == "hash_not_found":
        return _result("abusech_malwarebazaar", ind, kind, NO_MATCH, "not in MalwareBazaar", raw=data)
    rows = data.get("data") or []
    sig = (rows[0].get("signature") if rows else "") or "unknown family"
    tags = ", ".join((rows[0].get("tags") or [])[:5]) if rows else ""
    return _result("abusech_malwarebazaar", ind, kind, MATCH,
                   f"sample known: {sig}" + (f"; tags {tags}" if tags else ""),
                   "https://bazaar.abuse.ch/", {"rows": rows[:1]})


def urlhaus(ind: str, kind: str) -> dict:
    """Free account key. Has this host served malware URLs?"""
    key = key_for("abusech")
    if not key:
        return _result("urlhaus", ind, kind, UNAVAILABLE, "no ABUSECH_AUTH_KEY configured")
    status, data = _post("https://urlhaus-api.abuse.ch/v1/host/", {"host": ind}, {"Auth-Key": key})
    if status in (401, 403):
        return _result("urlhaus", ind, kind, UNAVAILABLE, f"auth rejected (HTTP {status})")
    if status != 200 or not isinstance(data, dict):
        return _result("urlhaus", ind, kind, UNAVAILABLE, f"HTTP {status}")
    if data.get("query_status") == "no_results":
        return _result("urlhaus", ind, kind, NO_MATCH, "host not in URLhaus", raw=data)
    urls = data.get("urls") or []
    return _result("urlhaus", ind, kind, MATCH, f"{len(urls)} malware URLs hosted",
                   "https://urlhaus.abuse.ch/", {"urls": urls[:5]})


PROVIDERS = {
    "shodan_internetdb": {"fn": shodan_internetdb, "kinds": ["ip"], "key": None},
    "circl_hashlookup": {"fn": circl_hashlookup, "kinds": ["hash"], "key": None},
    "crt_sh": {"fn": crtsh, "kinds": ["domain"], "key": None},
    "rdap": {"fn": rdap, "kinds": ["domain"], "key": None},
    "virustotal": {"fn": virustotal, "kinds": ["hash", "ip", "domain"], "key": "VT_API_KEY"},
    "abuseipdb": {"fn": abuseipdb, "kinds": ["ip"], "key": "ABUSEIPDB_API_KEY"},
    "urlscan": {"fn": urlscan, "kinds": ["domain", "ip", "url"], "key": "URLSCAN_API_KEY"},
    "otx": {"fn": otx, "kinds": ["ip", "domain", "hash"], "key": "OTX_API_KEY"},
    "abusech_malwarebazaar": {"fn": abusech_malwarebazaar, "kinds": ["hash"], "key": "ABUSECH_AUTH_KEY"},
    "urlhaus": {"fn": urlhaus, "kinds": ["domain", "ip"], "key": "ABUSECH_AUTH_KEY"},
}


def provider_status() -> list[dict]:
    load_env()
    out = []
    for name, spec in PROVIDERS.items():
        env = spec["key"]
        out.append({"provider": name, "kinds": spec["kinds"], "needs_key": bool(env),
                    "configured": True if not env else bool(os.environ.get(env)),
                    "env_var": env or ""})
    return out


def lookup(indicator: str, providers: list[str] | None = None, use_cache: bool = True) -> dict:
    ind = indicator.strip()
    kind = classify(ind)
    if kind == "unknown":
        raise IntelError(f"cannot classify indicator {indicator!r} as ip/domain/hash/url/email")
    chosen = providers or [n for n, s in PROVIDERS.items() if kind in s["kinds"]]
    results = []
    for name in chosen:
        spec = PROVIDERS.get(name)
        if not spec:
            results.append(_result(name, ind, kind, UNAVAILABLE, "unknown provider"))
            continue
        if kind not in spec["kinds"]:
            results.append(_result(name, ind, kind, UNAVAILABLE, f"does not support {kind}"))
            continue
        if use_cache:
            hit = cache_get(name, ind)
            if hit:
                results.append(hit)
                continue
        try:
            res = spec["fn"](ind, kind)
        except Exception as e:  # noqa: BLE001 - a provider bug must not sink the lookup
            res = _result(name, ind, kind, UNAVAILABLE, f"{type(e).__name__}: {e}")
        if res["status"] != UNAVAILABLE:
            cache_put(name, ind, res)
        results.append(res)
    matched = [r for r in results if r["status"] == MATCH]
    unavailable = [r for r in results if r["status"] == UNAVAILABLE]
    return {"indicator": ind, "kind": kind, "providers": results,
            "verdict": ("INDICATOR_SEEN" if matched else
                        "NO_EVIDENCE" if not unavailable else "INCONCLUSIVE"),
            "note": ("NO_EVIDENCE means the queried sources had no record; it is not a clean verdict. "
                     "INCONCLUSIVE means at least one source could not be asked."),
            "matched": len(matched), "queried": len(results)}
