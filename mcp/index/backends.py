"""
OpenSearch backend for the ARGUS evidence index - same tool contract as the SQLite backend.

Why it exists: T1 runs OpenSearch, and an analyst investigating a large case needs search that does not
fall over at a few million events. Why it is not the default: T0 must work with no Docker, no cluster and
no network, so SQLite stays the fallback and `make_index` only switches on an explicit environment
variable.

Contract (must match Index):
  ingest_file(path, evidence_id, fmt, source, limit) -> summary dict
  search(contains, host, actor, action, evidence_id, start, end, limit, order) -> rows
  aggregate(field, top) -> [{value, n}]
  timeline(start, end, limit) -> rows
  hosts() -> [{host, events, first_ts, last_ts, sources}]
  stats() -> {events, first_ts, last_ts, rows_without_timestamp, ingests}
  .db.close()                                  (callers close the handle; here it is a no-op)

Every document keeps evidence_id and record_ref, so a citation is valid whichever backend answered.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import index_core
from index_core import IndexError_


class _NullDb:
    """Callers do `ix.db.close()`; OpenSearch has no local handle, so this keeps the contract."""

    def close(self) -> None:  # noqa: D401 - trivial
        return None


class OpenSearchIndex:
    def __init__(self, base_url: str, index_name: str, case_root: Path):
        self.base = base_url.rstrip("/")
        self.index = index_name
        self.case_root = Path(case_root)
        self.db = _NullDb()
        self.ingests: list[dict] = []

    # ------------------------------------------------------------------ plumbing
    def _req(self, method: str, path: str, body: dict | bytes | None = None, ndjson: bool = False) -> dict:
        data = None
        headers = {"Content-Type": "application/x-ndjson" if ndjson else "application/json"}
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"{self.base}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            raise IndexError_(f"opensearch {method} {path} -> HTTP {e.code}: {detail}") from e
        except urllib.error.URLError as e:
            raise IndexError_(f"opensearch unreachable at {self.base}: {e.reason}") from e

    def ensure_index(self) -> None:
        if self._exists():
            return
        self._req("PUT", f"/{self.index}", {
            "mappings": {"properties": {
                "ts": {"type": "date"},
                "host": {"type": "keyword"}, "actor": {"type": "keyword"},
                "action": {"type": "keyword"}, "object": {"type": "keyword"},
                "source": {"type": "keyword"}, "evidence_id": {"type": "keyword"},
                "record_ref": {"type": "keyword"}, "raw": {"type": "text"},
                "case_id": {"type": "keyword"},
            }}
        })

    def _exists(self) -> bool:
        req = urllib.request.Request(f"{self.base}/{self.index}", method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=10):
                return True
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False
            raise IndexError_(f"opensearch HEAD {self.index} -> HTTP {e.code}") from e
        except urllib.error.URLError as e:
            raise IndexError_(f"opensearch unreachable at {self.base}: {e.reason}") from e

    # ------------------------------------------------------------------- ingest
    def ingest_file(self, path: str | Path, evidence_id: str, fmt: str = "auto",
                    source: str = "", limit: int | None = None) -> dict:
        p = Path(path).expanduser()
        used_fmt, docs = index_core.normalize_file(p, fmt, limit)
        self.ensure_index()
        src = source or p.name
        case_id = self.case_root.name

        lines: list[str] = []
        for d in docs:
            doc = dict(d, evidence_id=evidence_id, source=src, case_id=case_id)
            lines.append(json.dumps({"index": {"_index": self.index, "_id": f"{case_id}:{evidence_id}:{d['record_ref']}"}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        resp = self._req("POST", "/_bulk?refresh=true", payload, ndjson=True)
        errors = [i for i in resp.get("items", []) if i.get("index", {}).get("error")]
        ingested = len(docs) - len(errors)
        times = sorted(d["ts"] for d in docs if d["ts"])
        summary = {"evidence_id": evidence_id, "path": str(p), "format": used_fmt, "rows": ingested,
                   "skipped": len(errors), "first_ts": times[0] if times else None,
                   "last_ts": times[-1] if times else None}
        self.ingests.append(summary)
        return summary

    # -------------------------------------------------------------------- query
    def _search(self, query: dict, size: int, sort: str = "asc") -> list[dict]:
        body = {"size": max(1, min(size, 1000)), "query": query,
                "sort": [{"ts": {"order": sort, "missing": "_last"}}]}
        resp = self._req("POST", f"/{self.index}/_search", body)
        out = []
        for hit in resp.get("hits", {}).get("hits", []):
            src = hit.get("_source", {})
            out.append({k: src.get(k) for k in
                        ("ts", "host", "actor", "action", "object", "source", "evidence_id", "record_ref", "raw")})
        return out

    def search(self, contains: str = "", host: str = "", actor: str = "", action: str = "",
               evidence_id: str = "", start: str = "", end: str = "", limit: int = 50,
               order: str = "asc") -> list[dict]:
        must: list[dict] = []
        if contains:
            must.append({"multi_match": {"query": contains, "fields": ["raw", "host", "action", "actor"],
                                          "type": "phrase"}})
        for field, val in (("host", host), ("actor", actor), ("action", action), ("evidence_id", evidence_id)):
            if val:
                must.append({"term": {field: val}})
        if start or end:
            rng: dict = {}
            if start:
                rng["gte"] = start
            if end:
                rng["lte"] = end
            must.append({"range": {"ts": rng}})
        query = {"bool": {"must": must}} if must else {"match_all": {}}
        return self._search(query, limit, order)

    def aggregate(self, field: str, top: int = 25) -> list[dict]:
        if field not in ("host", "actor", "action", "object", "source", "evidence_id"):
            raise IndexError_(f"cannot aggregate {field!r}; choose host, actor, action, object, source, evidence_id")
        body = {"size": 0, "aggs": {"top": {"terms": {"field": field, "size": max(1, min(top, 200)),
                                                      "missing": "(null)"}}}}
        resp = self._req("POST", f"/{self.index}/_search", body)
        return [{"value": b["key"], "n": b["doc_count"]}
                for b in resp.get("aggregations", {}).get("top", {}).get("buckets", [])]

    def timeline(self, start: str = "", end: str = "", limit: int = 200) -> list[dict]:
        return self.search(start=start, end=end, limit=limit, order="asc")

    def hosts(self) -> list[dict]:
        body = {"size": 0, "aggs": {"hosts": {"terms": {"field": "host", "size": 500},
                                              "aggs": {"first": {"min": {"field": "ts"}},
                                                       "last": {"max": {"field": "ts"}},
                                                       "srcs": {"cardinality": {"field": "evidence_id"}}}}}}
        resp = self._req("POST", f"/{self.index}/_search", body)
        out = []
        for b in resp.get("aggregations", {}).get("hosts", {}).get("buckets", []):
            out.append({"host": b["key"], "events": b["doc_count"],
                        "first_ts": b.get("first", {}).get("value_as_string"),
                        "last_ts": b.get("last", {}).get("value_as_string"),
                        "sources": b.get("srcs", {}).get("value")})
        return out

    def stats(self) -> dict:
        resp = self._req("POST", f"/{self.index}/_count", {"query": {"match_all": {}}})
        total = resp.get("count", 0)
        return {"events": total,
                "first_ts": None, "last_ts": None,
                "rows_without_timestamp": None,
                "ingests": self.ingests}
