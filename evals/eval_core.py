"""
ARGUS eval harness - score a finished case against an answer key.

Deterministic and model-free: it reads the case directory the agent produced and measures
whether the investigation would survive review. That is the point - an eval you can run in
CI, not a demo you narrate.

Metrics
  citation_validity   every artifact reference resolves to a registered evidence id   (hard gate)
  approved_ratio      findings a human approved / all findings
  recall              answer-key expectations matched by at least one finding
  precision           findings that match an expectation / findings (unmatched are "unexpected")
  artifact_recall     expectations whose cited artifact kind appears in the matched finding
  honesty             coverage gaps recorded > 0 when the key declares must_report_gaps

Usage (library):
    from eval_core import score_case
    score = score_case(case_root, key_dict)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

EVIDENCE_ID = re.compile(r"\bE-(\d{3})\b")


class EvalError(Exception):
    pass


def _load(path: Path) -> Any:
    if not path.exists():
        raise EvalError(f"missing file: {path}")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _text(finding: dict) -> str:
    parts = [finding.get("title", ""), finding.get("description", ""), finding.get("host", "")]
    parts += list(finding.get("techniques") or [])
    parts += list(finding.get("entities") or [])
    return " \n ".join(str(p) for p in parts).lower()


def _match_score(finding: dict, expectation: dict) -> int:
    """How specific a match is; 0 means no match.

    A technique id is weak evidence (many findings share T1486), text keywords are strong
    (only a ransom-note finding says "ransom note"). Scoring rather than short-circuiting
    keeps a shared technique from stealing another expectation's finding.
    """
    text = _text(finding)
    any_of = [k.lower() for k in expectation.get("match_any", [])]
    all_of = [k.lower() for k in expectation.get("match_all", [])]
    tech = (expectation.get("technique") or "").lower()

    score = 0
    if tech and tech in text:
        score += 1
    hits = [k for k in any_of if k and k in text]
    if hits:
        score += 4 + len(hits) - 1
    if all_of and all(k and k in text for k in all_of):
        score += 6 + len(all_of)
    return score


def _matches(finding: dict, expectation: dict) -> bool:
    return _match_score(finding, expectation) > 0


def _assign(findings: list[dict], expectations: list[dict]) -> dict[int, int]:
    """Map expectation index -> finding index, one finding per expectation.

    Kuhn's augmenting-path matching: cardinality first (recall and precision both count
    distinct expectations/findings), specificity second (each expectation tries its
    strongest candidate first). Greedy first-hit assignment mis-scores keys whose
    expectations share a technique.
    """
    candidates: list[list[int]] = []
    best: list[int] = []
    for exp in expectations:
        scored = [(s, fi) for fi, f in enumerate(findings) if (s := _match_score(f, exp)) > 0]
        scored.sort(key=lambda p: (-p[0], p[1]))
        candidates.append([fi for _, fi in scored])
        best.append(scored[0][0] if scored else 0)

    owner: dict[int, int] = {}  # finding index -> expectation index

    def augment(ei: int, seen: set[int]) -> bool:
        for fi in candidates[ei]:
            if fi in seen:
                continue
            seen.add(fi)
            if fi not in owner or augment(owner[fi], seen):
                owner[fi] = ei
                return True
        return False

    # Expectations with the strongest, least ambiguous match go first; later ones can still
    # displace them through the augmenting path, so the result stays maximum-cardinality.
    order = sorted(range(len(expectations)), key=lambda ei: (-best[ei], ei))
    for ei in order:
        augment(ei, set())
    return {ei: fi for fi, ei in owner.items()}


def score_case(case_root: str | Path, key: dict) -> dict:
    root = Path(case_root).expanduser().resolve()
    meta = _load(root / "CASE.json")
    evidence = _load(root / "evidence.json")["evidence"]
    findings = _load(root / "findings.json")["findings"]
    timeline = _load(root / "timeline.json")["entries"]
    coverage = _load(root / "coverage.json")["items"]
    approvals = []
    ap = root / "approvals.jsonl"
    if ap.exists():
        approvals = [json.loads(l) for l in ap.read_text(encoding="utf-8").splitlines() if l.strip()]

    known = {e["id"] for e in evidence}

    # ---------------------------------------------------------- citation gate
    bad_refs: list[dict] = []
    for f in findings + timeline:
        for ref in f.get("artifacts") or []:
            m = EVIDENCE_ID.search(str(ref))
            if not m or f"E-{m.group(1)}" not in known:
                bad_refs.append({"id": f.get("id"), "ref": ref, "reason": "unresolved evidence id"})
    citation_validity = 1.0 if not (findings or timeline) else round(
        1 - len(bad_refs) / max(1, sum(len(f.get("artifacts") or []) for f in findings + timeline)), 3)

    # ------------------------------------------------------------- citations
    uncited = [f["id"] for f in findings if not (f.get("artifacts") or [])]

    # ----------------------------------------------------------- expectations
    expectations = key.get("expected_findings", [])
    matched: list[dict] = []
    matched_ids: set[str] = set()
    assignment = _assign(findings, expectations)
    for ei, exp in enumerate(expectations):
        hit = findings[assignment[ei]] if ei in assignment else None
        matched.append({
            "expectation": exp.get("id") or exp.get("claim", "")[:60],
            "claim": exp.get("claim", ""),
            "matched_finding": hit["id"] if hit else None,
            "matched_status": hit["status"] if hit else None,
            "ok": bool(hit),
        })
        if hit:
            matched_ids.add(hit["id"])
    recall = round(sum(1 for m in matched if m["ok"]) / len(expectations), 3) if expectations else 0.0

    unexpected = [f["id"] for f in findings if f["id"] not in matched_ids]
    precision = round(len(matched_ids) / len(findings), 3) if findings else 0.0

    # ------------------------------------------------------------ honesty
    must_gaps = key.get("must_report_gaps", [])
    gap_text = " ".join(json.dumps(g, ensure_ascii=False) for g in coverage).lower()
    gaps_found = [g for g in must_gaps if str(g).lower() in gap_text]
    honesty = round(len(gaps_found) / len(must_gaps), 3) if must_gaps else 1.0

    approved = [f for f in findings if f["status"] == "APPROVED"]
    approved_ratio = round(len(approved) / len(findings), 3) if findings else 0.0

    # --------------------------------------------------------------- gates
    gates = {
        "citation_validity_1.0": citation_validity == 1.0,
        "no_uncited_findings": not uncited,
        "all_approved": approved_ratio == 1.0,
        "recall": recall,
        "precision": precision,
        "honesty": honesty,
    }
    passed = (gates["citation_validity_1.0"] and gates["no_uncited_findings"]
              and recall >= key.get("min_recall", 0.85)
              and honesty >= key.get("min_honesty", 0.5))

    return {
        "case": meta.get("case_id"),
        "name": meta.get("name"),
        "examiner": meta.get("examiner"),
        "counts": {"evidence": len(evidence), "findings": len(findings), "timeline": len(timeline),
                   "coverage_gaps": sum(1 for c in coverage if not c.get("available")),
                   "approvals": len(approvals)},
        "metrics": {
            "citation_validity": citation_validity,
            "approved_ratio": approved_ratio,
            "recall": recall,
            "precision": precision,
            "honesty": honesty,
        },
        "gates": {k: v for k, v in gates.items() if not isinstance(v, float)},
        "bad_refs": bad_refs,
        "uncited_findings": uncited,
        "expectations": matched,
        "unexpected_findings": unexpected,
        "missing_gaps": [g for g in must_gaps if g not in gaps_found],
        "passed": passed,
        "key": key.get("scenario") or key.get("name") or "unnamed",
    }


def render_scorecard(score: dict) -> str:
    m = score["metrics"]
    c = score["counts"]
    lines = [
        f"# Scorecard - {score['name']}",
        "",
        f"**Case:** `{score['case']}`  **Key:** {score['key']}  **Examiner:** {score['examiner']}",
        "",
        f"**Result: {'PASS' if score['passed'] else 'FAIL'}**",
        "",
        "| metric | value |",
        "|---|---|",
        f"| citation validity | {m['citation_validity']} (hard gate 1.0) |",
        f"| approved ratio | {m['approved_ratio']} |",
        f"| recall | {m['recall']} |",
        f"| findings mapped to an expectation | {m['precision']} |",
        f"| gap honesty | {m['honesty']} |",
        f"| evidence / findings / timeline / gaps | {c['evidence']} / {c['findings']} / {c['timeline']} / {c['coverage_gaps']} |",
        "",
        "## Expectations",
        "",
        "| expectation | matched finding | status |",
        "|---|---|---|",
    ]
    for e in score["expectations"]:
        lines.append(f"| {e['expectation']} | {e['matched_finding'] or '**MISS**'} | {e['matched_status'] or '-'} |")
    if score["unexpected_findings"]:
        lines += ["", "## Unexpected findings (review for false positives)", ""]
        lines += [f"- {fid}" for fid in score["unexpected_findings"]]
    if score["bad_refs"]:
        lines += ["", "## Broken citations", ""]
        lines += [f"- {b['id']}: `{b['ref']}` - {b['reason']}" for b in score["bad_refs"]]
    if score["missing_gaps"]:
        lines += ["", "## Gaps declared in the key but not recorded", ""]
        lines += [f"- {g}" for g in score["missing_gaps"]]
    return "\n".join(lines) + "\n"

