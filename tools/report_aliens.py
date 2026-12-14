"""Summarise an aliens_eye JSON report: Found/Maybe hits with confidence, and a markdown table."""

from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
pattern = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "lab/.tmp/aliens/*.json")
path = sorted(glob.glob(pattern))[-1]
data = json.loads(Path(path).read_text(encoding="utf-8"))
summary = data["scan_summary"]


def pct(v: float) -> float:
    """Confidence is stored as 0-100 in some builds and 0-1 in others."""
    return v if v > 1 else v * 100


rows = []
for uname, var in data["variations"].items():
    for site, rec in var["sites"].items():
        if rec.get("status") in ("Found", "Maybe"):
            rows.append((uname, site, rec))
found = [r for r in rows if r[2].get("status") == "Found"]
maybe = [r for r in rows if r[2].get("status") == "Maybe"]
rows.sort(key=lambda r: pct(r[2].get("confidence", 0)), reverse=True)

print(f"report: {Path(path).name}")
print(f"username: {summary['base_username']}  level: {summary['scan_level']}  "
      f"platforms: {summary['total_sites_scanned']}  found: {len(found)}  maybe: {len(maybe)}")

print(f"\n{'status':<6}{'conf':>6}  {'site':<26}url")
for uname, site, rec in found + maybe[:15]:
    print(f"{rec['status']:<6}{pct(rec.get('confidence', 0)):>5.0f}%  {site:<26}{rec.get('url','')[:72]}")

out = ROOT / "lab/.tmp/aliens/summary.md"
lines = [f"# OSINT username report - `{summary['base_username']}`", "",
         f"{summary['total_sites_scanned']} platforms checked · **{len(found)} found** · {len(maybe)} maybe", "",
         "## Found", "", "| confidence | site | url |", "|---|---|---|"]
for uname, site, rec in found:
    lines.append(f"| {pct(rec.get('confidence', 0)):.0f}% | {site} | {rec.get('url','')} |")
lines += ["", "## Maybe (verify manually)", "", "| confidence | site | url |", "|---|---|---|"]
for uname, site, rec in maybe[:40]:
    lines.append(f"| {pct(rec.get('confidence', 0)):.0f}% | {site} | {rec.get('url','')} |")
lines += ["", "_Leads to verify, not findings. A hit means the page looked like a profile; it does not "
          "prove the account belongs to the subject. Check the profile content before attributing._"]
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"\nmarkdown: {out}")
