"""Probe every registered external tool and print a status line each."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp" / "toolbox"))

import toolbox_core as tb  # noqa: E402

for row in tb.status():
    p = tb.probe(row["id"]) if row["installed"] else {"ok": False, "output": "not installed"}
    first = (p.get("output") or p.get("error") or "").splitlines()[0][:64]
    print(f"{row['id']:<12} installed={str(row['installed']):<5} ok={str(p['ok']):<5} {first}")
