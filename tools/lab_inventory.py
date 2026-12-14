"""Inventory of the seeded lab: cases, evidence, draft findings, coverage gaps."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cc", ROOT / "mcp/case/core.py")
cc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cc)

import os
os.environ["ARGUS_HOME"] = str(ROOT / "lab" / "data" / "cases")
base = ROOT / "lab" / "data" / "cases"
rows = []
tot = {"ev": 0, "f": 0, "g": 0}
for d in sorted(base.iterdir()):
    if not (d / "CASE.json").exists() or not d.name.startswith("LAB-"):
        continue
    c = cc.open_case(d.name)
    info = c.info()["counts"]
    findings = c.list_findings()
    cov_file = d / "coverage.json"
    gaps = []
    if cov_file.exists():
        gaps = [x for x in json.loads(cov_file.read_text(encoding="utf-8")).get("items", [])
                if not x.get("available")]
    rows.append((d.name, info["evidence"], len(findings), len(gaps)))
    tot["ev"] += info["evidence"]
    tot["f"] += len(findings)
    tot["g"] += len(gaps)

for name, ev, f, g in rows:
    print(f"{name:<26} evidence={ev:>2}  findings={f:>2}  gaps={g}")
print(f"\nTOTAL cases={len(rows)} evidence={tot['ev']} findings={tot['f']} (all DRAFT) gaps={tot['g']}")

