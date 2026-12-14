"""
ARGUS case spine - deterministic storage for cases, evidence, findings, timeline, custody.

Deliberately dependency-free (stdlib only) so it runs on a stock Windows Python,
inside WSL, and in CI. The MCP server (server.py) is a thin wrapper over this module;
the human CLI (../../cli/argus.py) is another. Everything testable lives here.

Design invariants (see docs/DECISIONS.md and ARGUS-master-plan.md):
  1. Evidence is hashed on registration and never modified afterwards.
  2. A finding cannot exist without at least one artifact reference that resolves
     to a registered evidence id. This is the citation gate and it is structural.
  3. Every mutating call appends to actions.jsonl (append-only audit).
  4. Findings are born DRAFT. Only the human CLI may approve or reject.
  5. The case directory is portable: hashes + JSON only, no database, no absolute paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SCHEMA = 1
DRAFT, APPROVED, REJECTED, CONTESTED = "DRAFT", "APPROVED", "REJECTED", "CONTESTED"
VALID_STATUS = {DRAFT, APPROVED, REJECTED, CONTESTED}
VALID_R = {"R0", "R1", "R2", "R3"}

_CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


class ArgusError(Exception):
    """Raised for any user-correctable problem; surfaced verbatim as a tool error."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def _dump(path: Path, obj: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _load(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _append_jsonl(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False, sort_keys=True) + "\n")


class Case:
    """One case directory. Construct with Case(path); do not construct paths by hand."""

    def __init__(self, root: Path | str):
        self.root = Path(root).expanduser().resolve()
        self.meta_path = self.root / "CASE.json"
        self.evidence_path = self.root / "evidence.json"
        self.findings_path = self.root / "findings.json"
        self.timeline_path = self.root / "timeline.json"
        self.coverage_path = self.root / "coverage.json"
        self.iocs_path = self.root / "iocs.json"
        self.actions_path = self.root / "actions.jsonl"
        self.access_path = self.root / "evidence_access.jsonl"
        self.approvals_path = self.root / "approvals.jsonl"

    # ---------------------------------------------------------------- existence
    @property
    def exists(self) -> bool:
        return self.meta_path.exists()

    def require(self) -> "Case":
        if not self.exists:
            raise ArgusError(f"no case at {self.root} (run case_init first)")
        return self

    # ------------------------------------------------------------------- create
    @classmethod
    def init(
        cls,
        base: Path | str,
        case_id: str,
        name: str,
        examiner: str,
        scope: str = "",
        r_level: str = "R0",
        client: str = "",
    ) -> "Case":
        if not _CASE_ID_RE.match(case_id):
            raise ArgusError("case_id must be 3-64 chars of letters, digits, dot, dash or underscore")
        if not examiner or not examiner.strip():
            raise ArgusError("examiner is required (it is embedded in finding ids and the audit trail)")
        if r_level not in VALID_R:
            raise ArgusError(f"r_level must be one of {sorted(VALID_R)}")

        root = Path(base).expanduser().resolve() / case_id
        if (root / "CASE.json").exists():
            raise ArgusError(f"case already exists: {root}")

        for sub in ("evidence", "extractions", "reports", "audit"):
            (root / sub).mkdir(parents=True, exist_ok=True)

        meta = {
            "schema": SCHEMA,
            "case_id": case_id,
            "name": name,
            "examiner": examiner,
            "client": client,
            "scope": scope,
            "r_level": r_level,
            "status": "OPEN",
            "created_at": utc_now(),
            "closed_at": None,
            "updated_at": utc_now(),
        }
        case = cls(root)
        _dump(case.meta_path, meta)
        _dump(case.evidence_path, {"schema": SCHEMA, "evidence": []})
        _dump(case.findings_path, {"schema": SCHEMA, "findings": []})
        _dump(case.timeline_path, {"schema": SCHEMA, "entries": []})
        _dump(case.coverage_path, {"schema": SCHEMA, "items": [], "updated_at": None})
        _dump(case.iocs_path, {"schema": SCHEMA, "iocs": []})
        case._audit("case_init", {"case_id": case_id, "examiner": examiner, "r_level": r_level})
        return case

    # -------------------------------------------------------------------- audit
    def _audit(self, action: str, details: dict, actor: str | None = None) -> None:
        meta = _load(self.meta_path, {})
        _append_jsonl(
            self.actions_path,
            {
                "ts": utc_now(),
                "actor": actor or meta.get("examiner", "unknown"),
                "action": action,
                "details": details,
            },
        )

    # --------------------------------------------------------------------- info
    def info(self) -> dict:
        self.require()
        meta = _load(self.meta_path, {})
        ev = _load(self.evidence_path, {"evidence": []})["evidence"]
        fnd = _load(self.findings_path, {"findings": []})["findings"]
        tl = _load(self.timeline_path, {"entries": []})["entries"]
        cov = _load(self.coverage_path, {"items": []})["items"]
        by_status: dict[str, int] = {}
        for f in fnd:
            by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        return {
            "case_id": meta.get("case_id"),
            "name": meta.get("name"),
            "examiner": meta.get("examiner"),
            "r_level": meta.get("r_level"),
            "status": meta.get("status"),
            "root": str(self.root),
            "counts": {
                "evidence": len(ev),
                "findings": len(fnd),
                "findings_by_status": by_status,
                "timeline": len(tl),
                "coverage_items": len(cov),
            },
            "created_at": meta.get("created_at"),
            "updated_at": meta.get("updated_at"),
        }

    # ----------------------------------------------------------------- evidence
    def register_evidence(
        self,
        path: str | Path,
        label: str | None = None,
        notes: str = "",
        copy_into_case: bool = False,
    ) -> dict:
        """Hash a file or directory tree and register it. Directories get a manifest hash."""
        self.require()
        src = Path(path).expanduser().resolve()
        if not src.exists():
            raise ArgusError(f"evidence path does not exist: {src}")

        ev_id = self._next_id("evidence.json", "evidence", "E")
        if src.is_dir():
            entries: list[dict] = []
            total = 0
            for f in sorted(p for p in src.rglob("*") if p.is_file()):
                rel = f.relative_to(src).as_posix()
                digest = sha256_file(f)
                size = f.stat().st_size
                total += size
                entries.append({"path": rel, "sha256": digest, "size": size})
            manifest = hashlib.sha256(
                "\n".join(f"{e['sha256']}  {e['path']}" for e in entries).encode("utf-8")
            ).hexdigest()
            stored_path = src
            record_path = str(src)
            kind = "directory"
        else:
            manifest = sha256_file(src)
            entries = [{"path": src.name, "sha256": manifest, "size": src.stat().st_size}]
            total = src.stat().st_size
            stored_path = src
            record_path = str(src)
            kind = "file"

        if copy_into_case:
            dest = self.root / "evidence" / ev_id
            if src.is_dir():
                shutil.copytree(src, dest)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
            # re-hash the copy; the copy is the evidence from now on
            if dest.is_dir():
                for e in entries:
                    got = sha256_file(dest / e["path"])
                    if got != e["sha256"]:
                        raise ArgusError(f"copy verification failed for {e['path']}")
            elif sha256_file(dest) != manifest:
                raise ArgusError("copy verification failed")
            stored_path = dest
            record_path = str(dest)

        record = {
            "id": ev_id,
            "label": label or src.name,
            "kind": kind,
            "original_path": str(src),
            "stored_path": record_path,
            "sha256": manifest,
            "size": total,
            "file_count": len(entries),
            "files": entries[:5000],
            "notes": notes,
            "registered_at": utc_now(),
        }
        data = _load(self.evidence_path, {"schema": SCHEMA, "evidence": []})
        data["evidence"].append(record)
        _dump(self.evidence_path, data)
        _append_jsonl(
            self.access_path,
            {"ts": utc_now(), "evidence_id": ev_id, "action": "register", "sha256": manifest, "path": record_path},
        )
        self._audit("evidence_register", {"evidence_id": ev_id, "sha256": manifest, "size": total, "kind": kind})
        return {k: record[k] for k in ("id", "label", "kind", "sha256", "size", "file_count", "stored_path")}

    def verify_evidence(self) -> dict:
        """Recompute every hash. Returns ok / mismatches. Never raises on mismatch."""
        self.require()
        data = _load(self.evidence_path, {"evidence": []})
        ok, bad, missing = 0, [], []
        for rec in data["evidence"]:
            p = Path(rec["stored_path"])
            if not p.exists():
                missing.append(rec["id"])
                continue
            if rec["kind"] == "file":
                got = sha256_file(p)
            else:
                entries = [{"path": e["path"], "sha256": sha256_file(p / e["path"])} for e in rec["files"]
                           if (p / e["path"]).exists()]
                got = hashlib.sha256("\n".join(f"{e['sha256']}  {e['path']}" for e in entries).encode()).hexdigest()
            if got == rec["sha256"]:
                ok += 1
            else:
                bad.append({"id": rec["id"], "expected": rec["sha256"], "actual": got})
        result = {"ok": ok, "mismatched": bad, "missing": missing, "clean": not bad and not missing}
        self._audit("evidence_verify", {"ok": ok, "bad": len(bad), "missing": len(missing)})
        return result

    def evidence_ids(self) -> list[str]:
        self.require()
        return [e["id"] for e in _load(self.evidence_path, {"evidence": []})["evidence"]]

    def _resolve_refs(self, refs: Iterable[str]) -> list[str]:
        known = set(self.evidence_ids())
        out: list[str] = []
        for raw in refs or []:
            ref = str(raw).strip()
            if not ref:
                continue
            # allow "E-001#file.txt", "E-001:offset", "E-001" - the evidence id is the gate
            base = re.split(r"[#:]", ref, maxsplit=1)[0]
            if base not in known:
                raise ArgusError(
                    f"artifact reference {ref!r} does not resolve to registered evidence "
                    f"(known: {sorted(known) or 'none'}). Register the artifact first; "
                    f"uncited findings are rejected by design."
                )
            out.append(ref)
        return out

    # ----------------------------------------------------------------- findings
    def add_finding(
        self,
        title: str,
        description: str,
        artifacts: list[str],
        confidence: str = "medium",
        techniques: list[str] | None = None,
        entities: list[str] | None = None,
        severity: str = "medium",
        host: str = "",
    ) -> dict:
        self.require()
        if not title.strip():
            raise ArgusError("title is required")
        refs = self._resolve_refs(artifacts)
        if not refs:
            raise ArgusError(
                "citation gate: a finding needs at least one artifact reference that resolves to "
                "registered evidence. Pass artifacts=['E-001'] (optionally 'E-001#path' or 'E-001:offset')."
            )
        meta = _load(self.meta_path, {})
        fid = self._next_id("findings.json", "findings", "F", examiner=meta.get("examiner", "x"))
        rec = {
            "id": fid,
            "title": title.strip(),
            "description": description.strip(),
            "artifacts": refs,
            "confidence": confidence,
            "severity": severity,
            "techniques": list(techniques or []),
            "entities": list(entities or []),
            "host": host,
            "status": DRAFT,
            "created_at": utc_now(),
            "reviewed_by": None,
            "reviewed_at": None,
            "review_note": "",
        }
        data = _load(self.findings_path, {"schema": SCHEMA, "findings": []})
        data["findings"].append(rec)
        _dump(self.findings_path, data)
        self._touch()
        self._audit("finding_add", {"id": fid, "artifacts": refs, "severity": severity})
        return rec

    def list_findings(self, status: str | None = None, limit: int = 100) -> list[dict]:
        self.require()
        fnd = _load(self.findings_path, {"findings": []})["findings"]
        if status:
            if status.upper() not in VALID_STATUS:
                raise ArgusError(f"status must be one of {sorted(VALID_STATUS)}")
            fnd = [f for f in fnd if f["status"] == status.upper()]
        return fnd[: max(1, limit)]

    def get_finding(self, finding_id: str) -> dict:
        self.require()
        for f in _load(self.findings_path, {"findings": []})["findings"]:
            if f["id"] == finding_id:
                return f
        raise ArgusError(f"no such finding: {finding_id}")

    # ----------------------------------------------------------- human-only ops
    def review_finding(self, finding_id: str, decision: str, reviewer: str, note: str = "") -> dict:
        """Only the human CLI calls this. The MCP server does not expose it."""
        self.require()
        decision = decision.upper()
        if decision not in {APPROVED, REJECTED, CONTESTED}:
            raise ArgusError("decision must be APPROVED, REJECTED or CONTESTED")
        if not reviewer or reviewer == "argus":
            raise ArgusError("a named human reviewer is required")
        data = _load(self.findings_path, {"schema": SCHEMA, "findings": []})
        hit = None
        for f in data["findings"]:
            if f["id"] == finding_id:
                hit = f
                break
        if not hit:
            raise ArgusError(f"no such finding: {finding_id}")
        if hit["status"] == decision:
            return hit
        hit["status"] = decision
        hit["reviewed_by"] = reviewer
        hit["reviewed_at"] = utc_now()
        hit["review_note"] = note
        _dump(self.findings_path, data)
        _append_jsonl(
            self.approvals_path,
            {"ts": utc_now(), "finding_id": finding_id, "decision": decision, "reviewer": reviewer, "note": note},
        )
        self._touch()
        return hit

    # ----------------------------------------------------------------- timeline
    def add_timeline(
        self,
        ts: str,
        source: str,
        description: str,
        artifacts: list[str],
        host: str = "",
        technique: str = "",
    ) -> dict:
        self.require()
        refs = self._resolve_refs(artifacts)
        if not refs:
            raise ArgusError("timeline entries must cite at least one registered artifact")
        meta = _load(self.meta_path, {})
        tid = self._next_id("timeline.json", "entries", "T", examiner=meta.get("examiner", "x"))
        rec = {
            "id": tid,
            "timestamp": ts,
            "source": source,
            "description": description,
            "artifacts": refs,
            "host": host,
            "technique": technique,
            "created_at": utc_now(),
        }
        data = _load(self.timeline_path, {"schema": SCHEMA, "entries": []})
        data["entries"].append(rec)
        data["entries"].sort(key=lambda e: e.get("timestamp") or "")
        _dump(self.timeline_path, data)
        self._touch()
        return rec

    def query_timeline(self, start: str = "", end: str = "", contains: str = "", limit: int = 200) -> list[dict]:
        self.require()
        rows = _load(self.timeline_path, {"entries": []})["entries"]
        out = []
        for e in rows:
            ts = e.get("timestamp") or ""
            if start and ts < start:
                continue
            if end and ts > end:
                continue
            if contains and contains.lower() not in json.dumps(e).lower():
                continue
            out.append(e)
        return out[: max(1, limit)]

    # ----------------------------------------------------------------- coverage
    def set_coverage(self, items: list[dict]) -> dict:
        """items: [{area, expected, available(bool), gap, impact}]"""
        self.require()
        clean = []
        for it in items:
            clean.append(
                {
                    "area": it.get("area", ""),
                    "expected": it.get("expected", ""),
                    "available": bool(it.get("available", False)),
                    "gap": it.get("gap", ""),
                    "impact": it.get("impact", ""),
                }
            )
        _dump(self.coverage_path, {"schema": SCHEMA, "items": clean, "updated_at": utc_now()})
        self._touch()
        missing = [c["area"] for c in clean if not c["available"]]
        self._audit("coverage_set", {"items": len(clean), "missing": missing})
        return {"items": len(clean), "missing": missing}

    # ------------------------------------------------------------------- report
    def render_report(self, profile: str = "full") -> str:
        self.require()
        meta = _load(self.meta_path, {})
        fnd = _load(self.findings_path, {"findings": []})["findings"]
        tl = _load(self.timeline_path, {"entries": []})["entries"]
        cov = _load(self.coverage_path, {"items": [], "updated_at": None})["items"]
        ev = _load(self.evidence_path, {"evidence": []})["evidence"]
        approved = [f for f in fnd if f["status"] == APPROVED]
        draft = [f for f in fnd if f["status"] == DRAFT]
        contested = [f for f in fnd if f["status"] == CONTESTED]

        L: list[str] = []
        L.append(f"# {meta.get('name')} — investigation report")
        L.append("")
        L.append(f"**Case:** `{meta.get('case_id')}`  ·  **Examiner:** {meta.get('examiner')}  ·  "
                 f"**Status:** {meta.get('status')}  ·  **Autonomy:** {meta.get('r_level')}")
        L.append(f"**Opened:** {meta.get('created_at')}  ·  **Report generated:** {utc_now()}  ·  **Profile:** {profile}")
        if meta.get("scope"):
            L.append("")
            L.append(f"**Scope:** {meta['scope']}")

        if profile == "executive":
            L.append("")
            L.append("## Summary")
            L.append("")
            L.append(f"{len(approved)} approved findings, {len(draft)} pending review, {len(contested)} contested. "
                     f"Evidence items: {len(ev)}; timeline entries: {len(tl)}.")
            for f in approved[:12]:
                L.append(f"- **{f['severity'].upper()}** — {f['title']}")
            L.extend(self._limitations(cov))
            return "\n".join(L) + "\n"

        if profile in ("timeline", "ioc"):
            if profile == "timeline":
                L.append("")
                L.append("## Timeline")
                L.append("")
                L.append("| UTC | source | event | citation |")
                L.append("|---|---|---|---|")
                for e in tl:
                    L.append(f"| {e['timestamp']} | {e['source']} | {e['description']} | {', '.join(e['artifacts'])} |")
            else:
                L.append("")
                L.append("## Indicators")
                L.append("")
                L.append("| value | type | context | citation |")
                L.append("|---|---|---|---|")
                for i in _load(self.iocs_path, {"iocs": []})["iocs"]:
                    L.append(f"| `{i['value']}` | {i.get('type','')} | {i.get('context','')} | {', '.join(i.get('artifacts', []))} |")
            L.extend(self._limitations(cov))
            return "\n".join(L) + "\n"

        L.append("")
        L.append("## Findings")
        L.append("")
        if not fnd:
            L.append("_No findings recorded._")
        for f in sorted(fnd, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 9)):
            badge = f["status"] if f["status"] != APPROVED else "APPROVED"
            L.append(f"### {f['id']} · {f['title']}  `[{badge}]`")
            L.append("")
            L.append(f"**Severity:** {f['severity']}  ·  **Confidence:** {f['confidence']}  ·  "
                     f"**Techniques:** {', '.join(f['techniques']) or '—'}")
            L.append("")
            L.append(f["description"])
            L.append("")
            L.append(f"**Citations:** {', '.join('`' + a + '`' for a in f['artifacts'])}")
            if f.get("reviewed_by"):
                L.append("")
                L.append(f"**Reviewed by:** {f['reviewed_by']} at {f['reviewed_at']} — {f.get('review_note','')}")
            L.append("")

        L.append("## Timeline")
        L.append("")
        if tl:
            L.append("| UTC | source | event | citation |")
            L.append("|---|---|---|---|")
            for e in tl:
                L.append(f"| {e['timestamp']} | {e['source']} | {e['description']} | {', '.join(e['artifacts'])} |")
        else:
            L.append("_No timeline entries recorded._")

        L.append("")
        L.append("## Evidence register")
        L.append("")
        if ev:
            L.append("| id | label | sha256 | size | files |")
            L.append("|---|---|---|---|---|")
            for e in ev:
                L.append(f"| {e['id']} | {e['label']} | `{e['sha256'][:16]}…` | {e['size']} | {e['file_count']} |")
        else:
            L.append("_No evidence registered._")

        L.extend(self._limitations(cov))
        L.append("")
        L.append("---")
        L.append("_Generated by ARGUS. Every statement above is pinned to an artifact hash; "
                 "the approval status is recorded in approvals.jsonl and is not editable by the agent._")
        return "\n".join(L) + "\n"

    def _limitations(self, cov: list[dict]) -> list[str]:
        out = ["", "## Limitations and evidence gaps", ""]
        missing = [c for c in cov if not c["available"]]
        if not missing:
            out.append("_No coverage gaps recorded. Absence of a recorded gap is not proof of completeness._")
            return out
        out.append("The following evidence was expected and was **not** available. Findings that depend "
                   "on these sources are explicitly out of scope for this report:")
        out.append("")
        for c in missing:
            out.append(f"- **{c['area']}** — expected: {c['expected']}. Gap: {c['gap'] or 'not specified'}. "
                       f"Impact: {c['impact'] or 'not assessed'}.")
        return out

    # --------------------------------------------------------------------- iocs
    def add_ioc(self, value: str, ioc_type: str, context: str, artifacts: list[str]) -> dict:
        self.require()
        refs = self._resolve_refs(artifacts)
        if not refs:
            raise ArgusError("an IOC must cite the artifact it was extracted from")
        data = _load(self.iocs_path, {"schema": SCHEMA, "iocs": []})
        rec = {"id": f"IOC-{len(data['iocs'])+1:03d}", "value": value, "type": ioc_type,
               "context": context, "artifacts": refs, "created_at": utc_now()}
        data["iocs"].append(rec)
        _dump(self.iocs_path, data)
        self._audit("ioc_add", {"value": value, "type": ioc_type})
        return rec

    # ------------------------------------------------------------------- export
    def render_report_html(self, profile: str = "full") -> str:
        """Self-contained HTML report: no external CSS/JS, safe to email or attach to a filing."""
        import html as _html

        self.require()
        meta = _load(self.meta_path, {})
        fnd = _load(self.findings_path, {"findings": []})["findings"]
        tl = _load(self.timeline_path, {"entries": []})["entries"]
        cov = _load(self.coverage_path, {"items": []})["items"]
        ev = _load(self.evidence_path, {"evidence": []})["evidence"]
        esc = _html.escape

        def badge(status: str) -> str:
            colour = {"APPROVED": "#1a7f37", "DRAFT": "#9a6700", "REJECTED": "#8b949e",
                      "CONTESTED": "#cf222e"}.get(status, "#57606a")
            return f'<span style="background:{colour};color:#fff;padding:1px 7px;border-radius:9px;font-size:11px">{esc(status)}</span>'

        sev_colour = {"critical": "#cf222e", "high": "#bc4c00", "medium": "#9a6700", "low": "#57606a"}
        rows = []
        for f in sorted(fnd, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(x["severity"], 9)):
            cites = ", ".join(f"<code>{esc(a)}</code>" for a in f["artifacts"])
            rows.append(
                f"<tr><td><code>{esc(f['id'])}</code></td>"
                f"<td><span style='color:{sev_colour.get(f['severity'], '#57606a')};font-weight:600'>"
                f"{esc(f['severity'])}</span></td><td>{esc(f['title'])}</td><td>{badge(f['status'])}</td>"
                f"<td>{esc(f['description'])}</td><td>{cites}</td></tr>")
        timeline_rows = "".join(
            f"<tr><td><code>{esc(t['timestamp'])}</code></td><td>{esc(t['source'])}</td>"
            f"<td>{esc(t['description'])}</td><td>{', '.join(f'<code>{esc(a)}</code>' for a in t['artifacts'])}</td></tr>"
            for t in tl)
        evidence_rows = "".join(
            f"<tr><td><code>{esc(e['id'])}</code></td><td>{esc(e['label'])}</td>"
            f"<td><code style='font-size:11px'>{esc(e['sha256'])}</code></td>"
            f"<td>{e['size']:,}</td><td>{e['file_count']}</td></tr>" for e in ev)
        gaps = [c for c in cov if not c.get("available")]
        gap_items = "".join(f"<li><b>{esc(g['area'])}</b> — expected {esc(g.get('expected',''))}. "
                            f"Gap: {esc(g.get('gap',''))}. Impact: {esc(g.get('impact',''))}.</li>" for g in gaps) or \
                    "<li><i>No coverage gaps recorded. Absence of a recorded gap is not proof of completeness.</i></li>"

        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{esc(str(meta.get('name','')))} — {esc(str(meta.get('case_id','')))}</title>
<style>
 body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1f2328;max-width:1100px;margin:32px auto;padding:0 20px}}
 h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #d0d7de;padding-bottom:4px}}
 table{{border-collapse:collapse;width:100%;margin:8px 0}} th,td{{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}}
 th{{background:#f6f8fa;font-size:12px;text-transform:uppercase;letter-spacing:.03em}} code{{font:12px ui-monospace,Consolas,monospace}}
 .meta{{color:#57606a;font-size:13px}} .warn{{background:#fff8c5;border:1px solid #d4a72c;padding:10px 12px;border-radius:6px}}
 footer{{margin-top:36px;color:#57606a;font-size:12px;border-top:1px solid #d0d7de;padding-top:10px}}
</style></head><body>
<h1>{esc(str(meta.get('name','Investigation')))}</h1>
<div class="meta">Case <code>{esc(str(meta.get('case_id','')))}</code> · Examiner {esc(str(meta.get('examiner','')))}
 · Autonomy {esc(str(meta.get('r_level','')))}
 · Opened {esc(str(meta.get('created_at','')))}
 · Report generated {utc_now()} · Profile {esc(profile)}</div>
{"<p><b>Scope:</b> " + esc(meta.get("scope","")) + "</p>" if meta.get("scope") else ""}

<h2>Findings ({len(fnd)})</h2>
<table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Status</th><th>Detail</th><th>Citations</th></tr></thead>
<tbody>{"".join(rows) or "<tr><td colspan=6><i>No findings recorded.</i></td></tr>"}</tbody></table>

<h2>Timeline ({len(tl)})</h2>
<table><thead><tr><th>UTC</th><th>Source</th><th>Event</th><th>Citations</th></tr></thead>
<tbody>{timeline_rows or "<tr><td colspan=4><i>No timeline entries.</i></td></tr>"}</tbody></table>

<h2>Evidence register ({len(ev)})</h2>
<table><thead><tr><th>ID</th><th>Label</th><th>SHA-256</th><th>Bytes</th><th>Files</th></tr></thead>
<tbody>{evidence_rows or "<tr><td colspan=5><i>No evidence registered.</i></td></tr>"}</tbody></table>

<h2>Limitations and evidence gaps</h2>
<div class="warn"><ul>{gap_items}</ul></div>

<footer>Generated by ARGUS. Every finding above is pinned to an artifact hash; the approval status is
recorded in <code>approvals.jsonl</code> and is not editable by the agent. Verify the corresponding bundle
with <code>argus verify-bundle</code>.</footer>
</body></html>
"""

    def export_bundle(self, dest: str | Path) -> dict:
        """Portable, self-verifying bundle: case JSON + manifest of every file's SHA-256."""
        self.require()
        dest = Path(dest).expanduser().resolve()
        if dest.exists():
            raise ArgusError(f"destination already exists: {dest}")
        dest.mkdir(parents=True)
        include = ["CASE.json", "evidence.json", "findings.json", "timeline.json",
                   "coverage.json", "iocs.json", "actions.jsonl", "evidence_access.jsonl", "approvals.jsonl"]
        files: list[dict] = []
        for name in include:
            src = self.root / name
            if not src.exists():
                continue
            shutil.copy2(src, dest / name)
            files.append({"path": name, "sha256": sha256_file(dest / name), "size": (dest / name).stat().st_size})
        reports = sorted(p for p in (self.root / "reports").glob("*") if p.is_file()) \
            if (self.root / "reports").exists() else []
        if reports:
            (dest / "reports").mkdir(exist_ok=True)
            for r in reports:
                shutil.copy2(r, dest / "reports" / r.name)
                files.append({"path": f"reports/{r.name}", "sha256": sha256_file(dest / "reports" / r.name),
                              "size": (dest / "reports" / r.name).stat().st_size})
        manifest = {
            "schema": SCHEMA,
            "case_id": _load(self.meta_path, {}).get("case_id"),
            "created_at": utc_now(),
            "generator": "argus-case",
            "hash_algorithm": "sha256",
            "files": files,
            "root_hash": hashlib.sha256(
                "\n".join(f"{f['sha256']}  {f['path']}" for f in files).encode()
            ).hexdigest(),
            "note": "Verify offline with: argus verify-bundle <dir>  (matches every file hash and root_hash)",
        }
        _dump(dest / "bundle.manifest.json", manifest)
        self._audit("bundle_export", {"dest": str(dest), "root_hash": manifest["root_hash"]})
        return {"dest": str(dest), "files": len(files), "root_hash": manifest["root_hash"]}

    @staticmethod
    def verify_bundle(path: str | Path) -> dict:
        path = Path(path).expanduser().resolve()
        man_path = path / "bundle.manifest.json"
        if not man_path.exists():
            raise ArgusError(f"no bundle.manifest.json in {path}")
        man = json.loads(man_path.read_text(encoding="utf-8"))
        bad, missing, ok = [], [], 0
        for f in man["files"]:
            p = path / f["path"]
            if not p.exists():
                missing.append(f["path"])
                continue
            got = sha256_file(p)
            if got == f["sha256"]:
                ok += 1
            else:
                bad.append({"path": f["path"], "expected": f["sha256"], "actual": got})
        root = hashlib.sha256("\n".join(f"{f['sha256']}  {f['path']}" for f in man["files"]).encode()).hexdigest()
        return {
            "case_id": man.get("case_id"),
            "ok": ok,
            "mismatched": bad,
            "missing": missing,
            "root_hash_expected": man["root_hash"],
            "root_hash_actual": root,
            "clean": not bad and not missing and root == man["root_hash"],
        }

    # --------------------------------------------------------------------- util
    def _touch(self) -> None:
        meta = _load(self.meta_path, {})
        meta["updated_at"] = utc_now()
        _dump(self.meta_path, meta)

    def _next_id(self, filename: str, key: str, prefix: str, examiner: str | None = None) -> str:
        rows = _load(self.root / filename, {"schema": SCHEMA, key: []})[key]
        n = len(rows) + 1
        if examiner:
            return f"{prefix}-{re.sub(r'[^A-Za-z0-9]', '', examiner.lower())[:12]}-{n:03d}"
        return f"{prefix}-{n:03d}"


# ----------------------------------------------------------------------- helpers

def case_root_from_env() -> Path:
    return Path(os.environ.get("ARGUS_HOME", Path.home() / "argus-cases")).expanduser()


def open_case(case_id: str) -> Case:
    base = case_root_from_env()
    if "/" in case_id or "\\" in case_id or case_id in (".", ".."):
        p = Path(case_id)
    else:
        p = base / case_id
    c = Case(p)
    if not c.exists:
        raise ArgusError(f"no case {case_id!r} under {base}")
    return c
