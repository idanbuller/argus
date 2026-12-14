"""One-off: repair mojibake introduced by PowerShell text round-trips (UTF-8 read as ANSI).

Any file written with Get-Content/Set-Content in Windows PowerShell 5.1 had non-ASCII
punctuation replaced with CP1252-misread sequences. UTF-8 files written by the editor tool
are unaffected. This script normalises to ASCII punctuation so the content is stable
whatever tool touches it next.
"""

from pathlib import Path

MAP = {
    "\u05d2\u20ac\u201d": "-",   # em dash
    "\u05d2\u20ac\u201c": "-",   # en dash
    "\u05d2\u20ac\u00a6": "...",  # ellipsis
    "\u05d2\u2020\u2019": "->",   # right arrow
    "\u05d2\u2018\u00b7": "-",   # middle dot
    "\u05d2\u201a\u00ac": "'",   # apostrophe
    "\u05d2\u20ac\u0153": '"',
    "\u05d2\u20ac\ufffd": '"',
    "\u05b2\u00b7": "-",
    "\u2420\u00b7": "-",
}

ROOT = Path(__file__).resolve().parents[1]
changed = []
for p in list(ROOT.rglob("*.md")) + list(ROOT.rglob("*.py")):
    if any(part in {".pylibs", ".testwork", "cases", "corpora", "__pycache__"} for part in p.parts):
        continue
    original = p.read_text(encoding="utf-8", errors="replace")
    fixed = original
    for bad, good in MAP.items():
        fixed = fixed.replace(bad, good)
    # any remaining replacement chars / hebrew-artefacts in prose: collapse to ASCII dashes
    fixed = fixed.replace("\ufffd", "")
    if fixed != original:
        p.write_text(fixed, encoding="utf-8")
        changed.append(str(p.relative_to(ROOT)))

print(f"repaired {len(changed)} files")
for c in changed:
    print("  ", c)
