"""Validate every ARGUS skill: frontmatter parses, required keys exist, name matches the directory."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"

try:
    import yaml
except Exception:  # noqa: BLE001
    sys.path.insert(0, str(ROOT / ".pylibs"))
    import yaml  # type: ignore


def main() -> int:
    problems, ok = [], 0
    for d in sorted(p for p in SKILLS.iterdir() if p.is_dir()):
        f = d / "SKILL.md"
        if not f.exists():
            problems.append(f"{d.name}: missing SKILL.md")
            continue
        text = f.read_text(encoding="utf-8")
        if not text.startswith("---"):
            problems.append(f"{d.name}: no frontmatter")
            continue
        _, fm, body = text.split("---", 2)
        try:
            data = yaml.safe_load(fm)
        except yaml.YAMLError as e:
            problems.append(f"{d.name}: frontmatter does not parse: {e}")
            continue
        for key in ("name", "description"):
            if not data.get(key):
                problems.append(f"{d.name}: missing {key}")
        if data.get("name") != d.name:
            problems.append(f"{d.name}: name '{data.get('name')}' != directory")
        if len(body.strip()) < 300:
            problems.append(f"{d.name}: body suspiciously short ({len(body.strip())} chars)")
        ok += 1
    print(f"{ok}/{len(list(SKILLS.iterdir()))} skills valid")
    for p in problems:
        print("  PROBLEM:", p)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
