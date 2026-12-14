"""
ARGUS evidence index - SQLite-backed, stdlib only.

The contract is deliberately the same shape the OpenSearch backend will expose later:
ingest(records) -> search(filters) -> aggregate(field) -> timeline() -> hosts().
Swapping backends must not change a single tool call the model makes.

Design rules:
  * Every row keeps its provenance: evidence id + record reference + raw payload.
  * Timestamps are normalised to UTC ISO8601 in `ts`; the original string is kept in `raw`.
  * Ingest is idempotent per (evidence_id, record_ref): re-ingesting replaces, never duplicates.
  * No schema guessing beyond a small, documented alias list. Ambiguity is reported, not silently resolved.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 1

# Column aliases -> canonical field. Ordered by preference.
TS_ALIASES = [
    "@timestamp", "timestamp", "eventtime", "event_time", "time", "utc_time", "utctime",
    "datetime", "date", "ts", "created_at", "creationtime", "timecreated", "systemtime", "recordtime", "logtime", "when",
]
HOST_ALIASES = ["host", "hostname", "computer", "computername", "host_name", "device", "node", "source_host"]
ACTOR_ALIASES = ["user", "username", "account", "accountname", "principal", "identity", "src_user", "subjectusername"]
ACTION_ALIASES = ["action", "event", "eventtype", "event_type", "operation", "activity", "eventname", "api", "event_id"]
OBJECT_ALIASES = ["object", "target", "path", "file", "resource", "url", "destination", "dst", "objectname"]

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?$"
)


class IndexError_(Exception):
    pass


def _norm_ts(value: Any) -> str | None:
    """Best-effort UTC ISO8601. Returns None when the value is not a recognisable time."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            v = float(value)
            if v > 1e12:  # milliseconds
                v /= 1000.0
            return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError, OverflowError):
            return None
    s = str(value).strip()
    if not s:
        return None
    m = _ISO_RE.match(s)
    if m:
        y, mo, d, hh, mm, ss, frac, tz = m.groups()
        base = f"{y}-{mo}-{d}T{hh}:{mm}:{ss}"
        if tz in (None, "", "Z"):
            return base + "Z"
        sign = 1 if tz[0] == "+" else -1
        tz = tz.replace(":", "")
        offset_min = sign * (int(tz[1:3]) * 60 + int(tz[3:5]))
        dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss), tzinfo=timezone.utc)
        from datetime import timedelta
        return (dt - timedelta(minutes=offset_min)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # a few pragmatic fallbacks
    for fmt in ("%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return None


def _lower_keys(row: dict) -> dict:
    return {str(k).strip().lower(): v for k, v in row.items()}


def _pick(row_lower: dict, aliases: Iterable[str]) -> Any:
    for a in aliases:
        if a in row_lower and row_lower[a] not in (None, ""):
            return row_lower[a]
    return None


class Index:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path))
        self.db.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT,
                host TEXT,
                actor TEXT,
                action TEXT,
                object TEXT,
                source TEXT,
                evidence_id TEXT NOT NULL,
                record_ref TEXT NOT NULL,
                raw TEXT NOT NULL,
                ingested_at TEXT NOT NULL,
                UNIQUE(evidence_id, record_ref)
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
            CREATE INDEX IF NOT EXISTS idx_events_ev ON events(evidence_id);
            CREATE TABLE IF NOT EXISTS ingest_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT, path TEXT, fmt TEXT, rows INTEGER, skipped INTEGER,
                first_ts TEXT, last_ts TEXT, at TEXT, note TEXT
            );
            """
        )
        self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('schema', ?)", (str(SCHEMA_VERSION),))
        self.db.commit()

    # ------------------------------------------------------------------ ingest
    @staticmethod
    def _rows_from_file(path: Path, fmt: str) -> tuple[list[dict], str]:
        if fmt == "auto":
            suffix = path.suffix.lower()
            fmt = {".jsonl": "jsonl", ".ndjson": "jsonl", ".json": "json", ".csv": "csv",
                   ".tsv": "tsv"}.get(suffix, "text")
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        if fmt == "jsonl":
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                rows.append(obj if isinstance(obj, dict) else {"value": obj})
            return rows, fmt
        if fmt == "json":
            obj = json.loads(text)
            if isinstance(obj, list):
                return [r if isinstance(r, dict) else {"value": r} for r in obj], fmt
            if isinstance(obj, dict):
                # common envelopes: {"Records":[...]}, {"events":[...]}, {"data":{"events":[...]}}
                for key in ("Records", "records", "events", "Events", "data", "items", "logs"):
                    v = obj.get(key)
                    if isinstance(v, list):
                        return [r if isinstance(r, dict) else {"value": r} for r in v], fmt
                return [obj], fmt
            return [{"value": obj}], fmt
        if fmt in ("csv", "tsv"):
            delim = "," if fmt == "csv" else "\t"
            return list(csv.DictReader(text.splitlines(), delimiter=delim)), fmt
        # plain text / log: one record per line, whole line preserved
        return [{"message": line} for line in text.splitlines() if line.strip()], "text"

    def ingest_file(self, path: str | Path, evidence_id: str, fmt: str = "auto",
                    source: str = "", limit: int | None = None) -> dict:
        p = Path(path).expanduser()
        used_fmt, docs = normalize_file(p, fmt, limit)
        src = source or p.name
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        ingested = skipped = 0
        first_ts = last_ts = None
        for doc in docs:
            ts = doc["ts"]
            try:
                self.db.execute(
                    """INSERT INTO events(ts, host, actor, action, object, source, evidence_id, record_ref, raw, ingested_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(evidence_id, record_ref) DO UPDATE SET
                         ts=excluded.ts, host=excluded.host, actor=excluded.actor, action=excluded.action,
                         object=excluded.object, raw=excluded.raw, ingested_at=excluded.ingested_at""",
                    (ts, doc["host"], doc["actor"], doc["action"], doc["object"],
                     src, evidence_id, doc["record_ref"], doc["raw"], now),
                )
                ingested += 1
                if ts:
                    if first_ts is None or ts < first_ts:
                        first_ts = ts
                    if last_ts is None or ts > last_ts:
                        last_ts = ts
            except sqlite3.Error:
                skipped += 1
        self.db.execute(
            "INSERT INTO ingest_log(evidence_id, path, fmt, rows, skipped, first_ts, last_ts, at, note) VALUES(?,?,?,?,?,?,?,?,?)",
            (evidence_id, str(p), used_fmt, ingested, skipped, first_ts, last_ts, now, ""),
        )
        self.db.commit()
        return {"evidence_id": evidence_id, "path": str(p), "format": used_fmt, "rows": ingested,
                "skipped": skipped, "first_ts": first_ts, "last_ts": last_ts}

    # ------------------------------------------------------------------ query
    def search(self, contains: str = "", host: str = "", actor: str = "", action: str = "",
               evidence_id: str = "", start: str = "", end: str = "", limit: int = 50,
               order: str = "asc") -> list[dict]:
        where, params = [], []
        if contains:
            where.append("(raw LIKE ? OR COALESCE(host,'') LIKE ? OR COALESCE(action,'') LIKE ?)")
            like = f"%{contains}%"
            params += [like, like, like]
        for col, val in (("host", host), ("actor", actor), ("action", action), ("evidence_id", evidence_id)):
            if val:
                where.append(f"{col} = ?")
                params.append(val)
        if start:
            where.append("ts >= ?")
            params.append(start)
        if end:
            where.append("ts <= ?")
            params.append(end)
        sql = "SELECT id, ts, host, actor, action, object, source, evidence_id, record_ref, raw FROM events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += f" ORDER BY ts {order}, id {order} LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return [dict(r) for r in self.db.execute(sql, params)]

    def aggregate(self, field: str, top: int = 25) -> list[dict]:
        if field not in ("host", "actor", "action", "object", "source", "evidence_id"):
            raise IndexError_(f"cannot aggregate {field!r}; choose host, actor, action, object, source, evidence_id")
        sql = (f"SELECT COALESCE({field},'(null)') AS value, COUNT(*) AS n FROM events "
               f"GROUP BY {field} ORDER BY n DESC LIMIT ?")
        return [dict(r) for r in self.db.execute(sql, (max(1, min(top, 200)),))]

    def timeline(self, start: str = "", end: str = "", limit: int = 200) -> list[dict]:
        return self.search(start=start, end=end, limit=limit, order="asc")

    def hosts(self) -> list[dict]:
        sql = ("SELECT COALESCE(host,'(unknown)') AS host, COUNT(*) AS events, MIN(ts) AS first_ts, "
               "MAX(ts) AS last_ts, COUNT(DISTINCT evidence_id) AS sources FROM events GROUP BY host "
               "ORDER BY events DESC")
        return [dict(r) for r in self.db.execute(sql)]

    def stats(self) -> dict:
        row = self.db.execute(
            "SELECT COUNT(*) n, MIN(ts) first_ts, MAX(ts) last_ts, "
            "SUM(CASE WHEN ts IS NULL THEN 1 ELSE 0 END) no_ts FROM events").fetchone()
        ing = [dict(r) for r in self.db.execute(
            "SELECT evidence_id, path, fmt, rows, first_ts, last_ts, at FROM ingest_log ORDER BY id")]
        return {"events": row["n"], "first_ts": row["first_ts"], "last_ts": row["last_ts"],
                "rows_without_timestamp": row["no_ts"], "ingests": ing}


def index_path_for_case(case_root: Path) -> Path:
    return Path(case_root) / "index.sqlite"


def normalize_file(path: str | Path, fmt: str = "auto", limit: int | None = None) -> tuple[str, list[dict]]:
    """
    Parse a file into index documents. Shared by every backend so the column-alias logic, the
    timestamp normalisation and the `record_ref` line numbering cannot drift between SQLite and
    OpenSearch - a citation must mean the same thing in both.
    """
    p = Path(path).expanduser()
    if not p.exists():
        raise IndexError_(f"no such file: {p}")
    rows, used_fmt = Index._rows_from_file(p, fmt)
    if limit:
        rows = rows[:limit]
    offset = 1 if used_fmt in ("csv", "tsv") else 0
    docs: list[dict] = []
    for i, row in enumerate(rows, start=1):
        low = _lower_keys(row)
        host = _pick(low, HOST_ALIASES)
        actor = _pick(low, ACTOR_ALIASES)
        action = _pick(low, ACTION_ALIASES)
        obj = _pick(low, OBJECT_ALIASES)
        docs.append({
            "ts": _norm_ts(_pick(low, TS_ALIASES)),
            "host": str(host) if host is not None else None,
            "actor": str(actor) if actor is not None else None,
            "action": str(action) if action is not None else None,
            "object": str(obj) if obj is not None else None,
            "raw": json.dumps(row, ensure_ascii=False, default=str),
            "record_ref": f"{p.name}:{i + offset}",
        })
    return used_fmt, docs


def make_index(case_root: Path | str):
    """
    Backend factory. ARGUS_INDEX_BACKEND=opensearch switches to the OpenSearch implementation;
    anything else (including unset) keeps the dependency-free SQLite index, so an unavailable
    cluster can never silently change where evidence lands.
    """
    backend = (os.environ.get("ARGUS_INDEX_BACKEND") or "sqlite").strip().lower()
    if backend == "opensearch":
        from backends import OpenSearchIndex  # local import keeps the SQLite path dependency-free
        url = os.environ.get("ARGUS_OPENSEARCH_URL", "http://127.0.0.1:9200")
        return OpenSearchIndex(url, os.environ.get("ARGUS_OPENSEARCH_INDEX", "argus-events"), Path(case_root))
    return Index(index_path_for_case(Path(case_root)))



