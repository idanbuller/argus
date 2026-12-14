"""
knowledge_core - local retrieval over authoritative DFIR corpora, with citations.

Lexical retrieval (SQLite FTS5 with BM25 ranking), not embeddings: it needs no model, no GPU and no
network at query time, and every hit can be traced to a source document. That is the property a report
needs - "this is T1059.001, per ATT&CK" rather than a plausible-sounding paragraph.

Corpora:
  * MITRE ATT&CK enterprise techniques (STIX JSON)
  * any additional JSONL of {id,title,text,source,url} documents

The index lives in evals/knowledge.sqlite and is rebuilt by tools/build_knowledge.py.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[2]
DB = ARGUS / "evals" / "knowledge.sqlite"
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")


class KnowledgeError(Exception):
    pass


def _connect(create: bool = False) -> sqlite3.Connection:
    if not create and not DB.exists():
        raise KnowledgeError(f"no knowledge index at {DB}; run tools/build_knowledge.py")
    DB.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def _strip_markdown(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text or "")
    text = re.sub(r"[*_`>#]+", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def build_attack(stix: dict) -> int:
    """Index ATT&CK techniques from a STIX bundle. Returns the number of documents written."""
    db = _connect(create=True)
    try:
        db.execute("DROP TABLE IF EXISTS docs")
        db.execute("CREATE VIRTUAL TABLE docs USING fts5("
                   "doc_id UNINDEXED, title, body, source UNINDEXED, url UNINDEXED, kind UNINDEXED, "
                   "tokenize='porter')")
        rows = []
        for obj in stix.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext = obj.get("external_references") or []
            attack_id = ""
            url = ""
            for e in ext:
                if e.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                    attack_id = e.get("external_id", "")
                    url = e.get("url", "")
                    break
            if not attack_id:
                continue
            tactics = [p.get("phase_name", "").replace("-", " ")
                       for p in obj.get("kill_chain_phases", []) or []]
            body_parts = [_strip_markdown(obj.get("description", ""))]
            if obj.get("x_mitre_detection"):
                body_parts.append("Detection: " + _strip_markdown(obj["x_mitre_detection"]))
            if tactics:
                body_parts.append("Tactics: " + ", ".join(tactics))
            # the technique id goes into the searchable body so "T1558.003" is findable
            rows.append((attack_id, obj.get("name", ""), f"{attack_id} " + " ".join(body_parts),
                         "MITRE ATT&CK", url or f"https://attack.mitre.org/techniques/{attack_id}",
                         "technique"))
        db.executemany("INSERT INTO docs(doc_id,title,body,source,url,kind) VALUES (?,?,?,?,?,?)", rows)
        db.commit()
        return len(rows)
    finally:
        db.close()


def add_documents(docs: list[dict]) -> int:
    """Append arbitrary documents: {id, title, text, source, url, kind}."""
    db = _connect(create=True)
    try:
        db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS docs USING fts5("
                   "doc_id UNINDEXED, title, body, source UNINDEXED, url UNINDEXED, kind UNINDEXED, "
                   "tokenize='porter')")
        rows = [(d.get("id", ""), d.get("title", ""), _strip_markdown(d.get("text", "")),
                 d.get("source", "local"), d.get("url", ""), d.get("kind", "note")) for d in docs]
        db.executemany("INSERT INTO docs(doc_id,title,body,source,url,kind) VALUES (?,?,?,?,?,?)", rows)
        db.commit()
        return len(rows)
    finally:
        db.close()


def search(query: str, limit: int = 5) -> dict:
    if not query or not query.strip():
        raise KnowledgeError("empty query")
    db = _connect()
    try:
        # FTS5 treats punctuation as syntax; quote each term so a query can never be an injection
        terms = [t for t in re.split(r"[^A-Za-z0-9_.-]+", query) if t]
        if not terms:
            raise KnowledgeError("query had no searchable terms")
        quoted = [f'"{t}"' for t in terms[:12]]
        sql = ("SELECT doc_id, title, source, url, kind, "
               "snippet(docs, 2, '[', ']', ' ... ', 24) AS excerpt, bm25(docs) AS rank "
               "FROM docs WHERE docs MATCH ? ORDER BY rank LIMIT ?")
        # AND first: a document that mentions every term is a better answer than one that mentions a
        # rare third term. Fall back to OR only when the strict query finds nothing.
        rows = db.execute(sql, (" AND ".join(quoted), limit)).fetchall()
        if not rows:
            rows = db.execute(sql, (" OR ".join(quoted), limit)).fetchall()
        return {"query": query, "count": len(rows),
                "results": [{"id": r["doc_id"], "title": r["title"], "source": r["source"],
                             "url": r["url"], "kind": r["kind"], "excerpt": r["excerpt"],
                             "rank": round(r["rank"], 4)} for r in rows]}
    finally:
        db.close()


def status() -> dict:
    if not DB.exists():
        return {"indexed": False, "path": str(DB), "documents": 0, "sources": []}
    db = _connect()
    try:
        total = db.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
        sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM docs").fetchall()]
        return {"indexed": True, "path": str(DB), "documents": total, "sources": sources}
    finally:
        db.close()

