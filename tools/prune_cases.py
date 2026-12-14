"""
prune_cases - keep the most recent case directories per scenario and delete older reruns.

Reruns append a random suffix (INC-S06-...-1e4233) so evidence is never overwritten. That is correct for
custody, but it accumulates: a hundred lab reruns is tens of megabytes of duplicate bundles and a confusing
`argus list`. This tool prunes deterministically and refuses to touch anything it cannot classify.

usage:
  python tools/prune_cases.py                 # dry run (safe default)
  python tools/prune_cases.py --apply         # delete
  python tools/prune_cases.py --keep 3 --apply
  python tools/prune_cases.py --all --apply   # also prune the *_CANONICAL newest? no: --keep applies per group
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"
SUFFIX = re.compile(r"^(.+)-[0-9a-f]{6}$")


def group_of(name: str) -> str:
    m = SUFFIX.match(name)
    return m.group(1) if m else name


def dir_size(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(CASES))
    ap.add_argument("--keep", type=int, default=2, help="newest N directories to keep per scenario group")
    ap.add_argument("--apply", action="store_true", help="actually delete (default is a dry run)")
    args = ap.parse_args()

    root = Path(args.root)
    if not root.exists():
        print(f"no cases directory: {root}")
        return 2

    groups: dict[str, list[Path]] = defaultdict(list)
    for d in root.iterdir():
        if d.is_dir() and (d / "CASE.json").exists():
            groups[group_of(d.name)].append(d)

    total_dirs = sum(len(v) for v in groups.values())
    doomed: list[Path] = []
    for name, dirs in sorted(groups.items()):
        dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        keep, drop = dirs[: args.keep], dirs[args.keep:]
        print(f"{name:<34} {len(dirs):>3} dirs  keep {len(keep)}  prune {len(drop)}")
        doomed.extend(drop)

    freed = sum(dir_size(d) for d in doomed)
    print(f"\n{total_dirs} case dirs in {len(groups)} groups")
    print(f"{len(doomed)} to delete, {freed / 1e6:.1f} MB")

    if not doomed:
        return 0
    if not args.apply:
        print("\ndry run - pass --apply to delete")
        return 0

    deleted = 0
    for d in doomed:
        try:
            shutil.rmtree(d)
            deleted += 1
        except OSError as e:
            print(f"  could not delete {d.name}: {e}")
    remaining = [p for p in root.iterdir() if p.is_dir() and (p / "CASE.json").exists()]
    print(f"deleted {deleted}; {len(remaining)} case dirs remain")
    (ROOT / "evals" / "prune-log.json").write_text(json.dumps(
        {"deleted": [d.name for d in doomed][:500], "count": deleted,
         "freed_bytes": freed, "remaining": len(remaining)}, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
