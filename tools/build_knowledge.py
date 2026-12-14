"""Build the knowledge index: download MITRE ATT&CK enterprise STIX, then index its techniques."""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STIX = ROOT / "lab" / "data" / "datasets" / "attack" / "enterprise-attack.json"
URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
       "enterprise-attack/enterprise-attack.json")

spec = importlib.util.spec_from_file_location("kc", ROOT / "mcp" / "knowledge" / "knowledge_core.py")
kc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kc)


def fetch(path: Path) -> dict:
    if path.exists() and path.stat().st_size > 1_000_000:
        print(f"using cached {path} ({path.stat().st_size / 1e6:.1f} MB)")
        return json.loads(path.read_text(encoding="utf-8-sig"))
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"downloading {URL}")
    req = urllib.request.Request(URL, headers={"User-Agent": "argus-lab"})
    with urllib.request.urlopen(req, timeout=300) as r, path.open("wb") as fh:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            fh.write(chunk)
    print(f"saved {path} ({path.stat().st_size / 1e6:.1f} MB)")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main() -> int:
    stix = fetch(STIX)
    n = kc.build_attack(stix)
    print(f"indexed {n} ATT&CK techniques into {kc.DB}")
    print("status:", kc.status())
    for q in ("powershell encoded command", "kerberoasting service ticket", "log clearing"):
        hits = kc.search(q, limit=2)
        top = hits["results"][0] if hits["results"] else {"id": "-", "title": "-"}
        print(f"  {q!r} -> {top['id']} {top['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
