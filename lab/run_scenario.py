"""
scenario_spec - one runner for every scenario, driven by a `scenario.json` instead of bespoke code.

A scenario declares:

  {
    "id": "S01", "name": "...", "kind": "host",
    "data": "*.csv",                     # which files to ingest
    "detections": [                      # detection content, reviewable on its own
      {"title": "...", "contains": "-enc", "technique": "T1059.001",
       "severity": "high", "mode": "each", "limit": 3}
    ],
    "answer_key": "answer_key.json"
  }

`mode`: each (one finding per matching record) · count (single finding with the count) ·
note (a note file matched by `note_glob`). Coverage comes from `telemetry.json` when present.

Adding a host scenario is now a data file, not a new runner. Cloud scenarios keep their own runner until
this one grows provider normalisation (see docs/PROGRESS.md for why that was deferred).

usage: python lab/run_scenario.py lab/scenarios/S01-ransomware
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parent
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "index"))
sys.path.insert(0, str(ARGUS / "evals"))

import core  # noqa: E402
import index_core  # noqa: E402
from core import Case  # noqa: E402
from eval_core import render_scorecard, score_case  # noqa: E402
from index_core import Index  # noqa: E402


def _ensure_data(scen: Path) -> Path:
    data = scen / "data"
    gen = scen / "generate.py"
    has_data = data.exists() and any(p.is_file() for p in data.iterdir())
    if gen.exists() and not has_data:
        spec = importlib.util.spec_from_file_location("gen", gen)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        sys.argv = ["generate", str(data)]
        mod.main()
    return data


def run(scen: Path) -> int:
    scen = scen.resolve()
    spec_path = scen / "scenario.json"
    if not spec_path.exists():
        print(f"no scenario.json in {scen}")
        return 2
    spec = json.loads(spec_path.read_text(encoding="utf-8-sig"))
    data = _ensure_data(scen)
    key = json.loads((data / spec.get("answer_key", "answer_key.json")).read_text(encoding="utf-8-sig"))

    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    default_prefix = ("CLOUD-" if spec.get("kind") == "cloud" else "HOST-") + spec["id"]
    prefix = spec.get("case_prefix", default_prefix)
    case_id = prefix + ("-" + uuid.uuid4().hex[:6] if (base / prefix).exists() else "")
    case = Case.init(base, case_id, key["name"], "idan", scope=spec.get("scope", "synthetic scenario"),
                     r_level="R0")
    ev = case.register_evidence(data, label=f"{spec['id']} artefacts")
    ix = Index(index_core.index_path_for_case(case.root))

    def cite(ref: str) -> list[str]:
        return [f"{ev['id']}#{ref}"]

    def add(title, desc, ref, sev, tech, host=""):
        case.add_finding(title=title, description=desc, artifacts=cite(ref), confidence="high",
                         severity=sev, techniques=[tech] if tech else [], host=host)

    # ------------------------------------------------------------------ cloud
    if spec.get("kind") == "cloud":
        import cloud_pipeline as cp
        rows = cp.normalize_files(data)
        norm_path = case.root / "extractions" / "normalized.jsonl"
        norm_path.parent.mkdir(exist_ok=True)
        norm_path.write_text("\n".join(json.dumps({k: v for k, v in r.items() if k != "raw"}) for r in rows),
                             encoding="utf-8")
        ing = ix.ingest_file(norm_path, ev["id"], fmt="jsonl", source="normalized")
        print(f"case {case_id}: {len(rows)} cloud records ({ing['rows']} indexed) "
              f"{ing['first_ts']}..{ing['last_ts']}")

        made = 0
        for r in sorted([x for x in rows if x.get("ts")], key=lambda x: x["ts"]):
            spec_w = cp.watch(r["provider"], r["action"])
            if not spec_w:
                continue
            label, tech, sev = spec_w
            ref = f"{r['_source']}:{r['_line']}"
            add(f"{label}: {r['action']}",
                f"{r['ts']} {r['provider']} {r['action']} by {r['actor'] or 'unknown'} from "
                f"{r['source_ip'] or 'unknown IP'} against {r['resource'] or 'n/a'}"
                f"{' (account ' + r['account'] + ')' if r['account'] else ''}. Result: {r['result']}.",
                ref, sev, tech, r["actor"] or "")
            case.add_timeline(r["ts"], r["_source"], f"{label} by {r['actor'] or 'unknown'}",
                              cite(ref), host=r["actor"] or "", technique=tech)
            made += 1

        chain = cp.cloud_core.identity_chain(rows)
        if chain["hops"]:
            first = chain["hops"][0]
            case.add_finding(
                title="Identity chain crosses a principal boundary",
                description=(f"{first['ts']}: {first['from']} -> {first['to']} via {first['via']} from "
                             f"{first['source_ip'] or 'unknown'}. {len(chain['hops'])} hop(s), "
                             f"{len(chain['principals'])} principals."),
                artifacts=[f"{ev['id']}#{first['provider']}"], confidence="high", severity="critical",
                techniques=["T1078.004"])
            made += 1

        audit = cp.coverage(scen / "telemetry.json", [r["provider"] for r in rows])
        missing = audit["missing"]
        if missing:
            case.set_coverage([{"area": m, "expected": m, "available": False,
                                "gap": "not present in the collected evidence",
                                "impact": "scope and impact cannot be confirmed from this source"}
                               for m in missing])
        print(f"findings {made}; chain hops {len(chain['hops'])}; coverage {audit['readiness_pct']}%")

        md = case.render_report("full")
        (case.root / "reports" / "report.md").write_text(md, encoding="utf-8")
        bundle = case.export_bundle(case.root / "reports" / "bundle")
        ver = Case.verify_bundle(bundle["dest"])
        score = score_case(case.root, key)
        (case.root / "reports" / "scorecard.md").write_text(render_scorecard(score), encoding="utf-8")
        print(f"bundle_clean={ver['clean']} passed={score['passed']}")
        ix.db.close()
        return 0 if ver["clean"] and score["passed"] else 1

    # ------------------------------------------------------------------- host
    ingested = 0
    for path in sorted(data.glob(spec.get("data", "*.csv"))):
        if path.suffix.lower() in (".csv", ".tsv", ".jsonl", ".json", ".txt"):
            out = ix.ingest_file(path, ev["id"], source=path.name)
            ingested += out["rows"]
    print(f"case {case_id}: {ingested} records from {len(list(data.glob(spec.get('data', '*.csv'))))} files")

    made = 0
    for det in spec.get("detections", []):
        mode, tech = det.get("mode", "each"), det.get("technique", "")
        sev, title = det.get("severity", "medium"), det["title"]
        if mode == "note":
            note = next(iter(data.glob(det.get("note_glob", "*NOTE*.txt"))), None)
            if note:
                text = note.read_text(encoding="utf-8", errors="replace")
                add(title, f"{note.name} ({len(text)} bytes): {text.strip().splitlines()[0][:120]}",
                    note.name, sev, tech)
                made += 1
            continue
        rows = ix.search(contains=det["contains"], limit=int(det.get("limit", 5)))
        if mode == "count":
            if rows:
                hosts = sorted({r["host"] for r in rows if r["host"]})
                add(title, f"{len(rows)} matching records across {', '.join(hosts) or 'unknown hosts'}; "
                           f"earliest {rows[0]['ts']} ({rows[0]['record_ref']}).",
                    rows[0]["record_ref"], sev, tech, rows[0]["host"] or "")
                case.add_timeline(rows[0]["ts"], rows[0]["source"], f"{len(rows)} matching records",
                                  cite(rows[0]["record_ref"]), host=rows[0]["host"] or "", technique=tech)
                made += 1
            continue
        for row in rows:
            add(title, f"{row['ts']} on {row['host']}: {row['raw'][:220]}", row["record_ref"], sev, tech,
                row["host"] or "")
            case.add_timeline(row["ts"], row["source"], title, cite(row["record_ref"]),
                              host=row["host"] or "", technique=tech)
            made += 1

    tel = scen / "telemetry.json"
    missing = (json.loads(tel.read_text(encoding="utf-8-sig")).get("missing", [])
               if tel.exists() else key.get("must_report_gaps", []))
    if missing:
        case.set_coverage([{"area": m, "expected": f"{m} telemetry", "available": False,
                            "gap": "not collected in this evidence set",
                            "impact": "behaviour around the detected activity cannot be corroborated"}
                           for m in missing])

    md = case.render_report("full")
    (case.root / "reports" / "report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])
    score = score_case(case.root, key)
    (case.root / "reports" / "scorecard.md").write_text(render_scorecard(score), encoding="utf-8")
    print(f"findings {made}; recall {score['metrics']['recall']}; honesty {score['metrics']['honesty']}")
    print(f"bundle_clean={ver['clean']} passed={score['passed']}")
    ix.db.close()
    return 0 if ver["clean"] and score["passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(run(Path(sys.argv[1])))
