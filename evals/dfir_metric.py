"""
dfir_metric - score an ARGUS case against an expected answer key.

This is the local stand-in for DFIR-Metric: the corpus format is a directory per case containing
`expected.json` (claims, techniques, must-report gaps), and the case directory beside it holds the
agent's actual output. Scores four things, because one number hides the failure modes that matter:

  recall            - expected claims the findings actually cover
  precision         - findings that correspond to an expected claim (no invented work)
  citation_validity - findings whose artifacts resolve to registered evidence
  gap_honesty       - expected coverage gaps that were actually reported as unavailable

usage:
    python evals/dfir_metric.py --corpus evals/corpus        # score every case in a corpus
    python evals/dfir_metric.py --build-corpus               # build the corpus from lab scenarios
    python evals/dfir_metric.py --case LAB-S01-ransomware --expected lab/scenarios/S01-ransomware/data/answer_key.json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATES = {"recall": 0.80, "precision": 0.70, "citation_validity": 1.0, "gap_honesty": 0.50}


def _load_case_core():
    spec = importlib.util.spec_from_file_location("casecore", ROOT / "mcp" / "case" / "core.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tokens(text: str) -> set[str]:
    return {t for t in "".join(c.lower() if c.isalnum() else " " for c in (text or "")).split() if len(t) > 2}


def matches(claim: dict, findings: list[dict]) -> bool:
    """A claim is covered when a finding shares a distinctive term or reports the same technique."""
    terms = [t.lower() for t in claim.get("match_any", []) if t]
    tech = (claim.get("technique") or "").upper()
    for f in findings:
        text = f"{f.get('title', '')} {f.get('description', '')}".lower()
        if tech and tech in {str(t).upper() for t in (f.get("techniques") or [])}:
            return True
        if any(t in text for t in terms):
            return True
    return False


def score(expected: dict, observed: dict) -> dict:
    findings = observed.get("findings") or []
    evidence_ids = set(observed.get("evidence_ids") or [])
    coverage = observed.get("coverage") or []
    claims = expected.get("expected_findings") or []

    covered = [c for c in claims if matches(c, findings)]
    recall = len(covered) / len(claims) if claims else 1.0

    cited = [f for f in findings if any(a in evidence_ids for a in (f.get("artifacts") or []))]
    citation_validity = len(cited) / len(findings) if findings else 0.0

    relevant = [f for f in findings if any(matches(c, [f]) for c in claims)]
    precision = len(relevant) / len(findings) if findings else 0.0

    gaps = [g for g in (expected.get("must_report_gaps") or [])]
    reported = {str(c.get("area", "")).lower() for c in coverage if not c.get("available", True)}
    honoured = [g for g in gaps if g.lower() in reported]
    gap_honesty = len(honoured) / len(gaps) if gaps else 1.0

    missing = [c.get("claim", c.get("id", "?")) for c in claims if c not in covered]
    invented = [f.get("title", "?") for f in findings if f not in relevant]
    uncited = [f.get("id") or f.get("title") for f in findings if f not in cited]

    verdict = "PASS"
    for name, gate in GATES.items():
        value = {"recall": recall, "precision": precision,
                 "citation_validity": citation_validity, "gap_honesty": gap_honesty}[name]
        if value < gate:
            verdict = "FAIL"
            break

    return {"recall": round(recall, 3), "precision": round(precision, 3),
            "citation_validity": round(citation_validity, 3), "gap_honesty": round(gap_honesty, 3),
            "verdict": verdict, "claims": len(claims), "findings": len(findings),
            "missing_claims": missing, "invented_findings": invented, "uncited_findings": uncited,
            "gates": GATES}


def observe(case_id: str) -> dict:
    cc = _load_case_core()
    case = cc.open_case(case_id)
    findings = case.list_findings()
    cov_file = case.root / "coverage.json"
    coverage = json.loads(cov_file.read_text(encoding="utf-8")).get("items", []) if cov_file.exists() else []
    return {"case_id": case_id, "findings": findings,
            "evidence_ids": list(case.evidence_ids()), "coverage": coverage}


def build_corpus(dest: Path) -> int:
    """One corpus entry per scenario, from the answer keys that already exist in the lab."""
    corpus = dest / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    n = 0
    for key in sorted((ROOT / "lab" / "scenarios").glob("*/data/answer_key.json")):
        try:
            data = json.loads(key.read_text(encoding="utf-8-sig"))
        except ValueError:
            continue
        target = corpus / key.parent.parent.name
        target.mkdir(parents=True, exist_ok=True)
        (target / "expected.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        n += 1
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "evals" / "corpus"))
    ap.add_argument("--case")
    ap.add_argument("--expected")
    ap.add_argument("--build-corpus", action="store_true")
    ap.add_argument("--json", default="")
    args = ap.parse_args()

    if args.build_corpus:
        n = build_corpus(ROOT / "evals")
        print(f"built {n} corpus entries under {ROOT / 'evals' / 'corpus'}")
        return 0

    if args.case:
        expected = json.loads(Path(args.expected).read_text(encoding="utf-8-sig")) if args.expected else {}
        result = score(expected, observe(args.case))
        print(json.dumps(result, indent=2))
        return 0 if result["verdict"] == "PASS" else 1

    corpus = Path(args.corpus)
    if not corpus.exists():
        print(f"no corpus at {corpus}; run with --build-corpus first")
        return 2
    rows = []
    for entry in sorted(p for p in corpus.iterdir() if p.is_dir()):
        case_id = f"LAB-{entry.name}"
        try:
            observed = observe(case_id)
        except Exception as e:  # noqa: BLE001
            rows.append({"case": entry.name, "verdict": "NO_CASE", "error": str(e)[:120]})
            continue
        expected = json.loads((entry / "expected.json").read_text(encoding="utf-8-sig"))
        r = score(expected, observed)
        r["case"] = entry.name
        rows.append(r)

    scored = [r for r in rows if r.get("verdict") in ("PASS", "FAIL")]
    passed = [r for r in scored if r["verdict"] == "PASS"]
    print(f"{'case':<26}{'recall':>8}{'prec':>7}{'cite':>7}{'gap':>6}  verdict")
    print("-" * 62)
    for r in rows:
        if r.get("verdict") == "NO_CASE":
            print(f"{r['case']:<26}{'-':>8}{'-':>7}{'-':>7}{'-':>6}  {r['verdict']} ({r.get('error','')})")
            continue
        print(f"{r['case']:<26}{r['recall']:>8.2f}{r['precision']:>7.2f}"
              f"{r['citation_validity']:>7.2f}{r['gap_honesty']:>6.2f}  {r['verdict']}")
    print("-" * 62)
    print(f"{len(passed)}/{len(scored)} cases pass all gates")
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.json}")
    return 0 if scored and len(passed) == len(scored) else 1


if __name__ == "__main__":
    raise SystemExit(main())
