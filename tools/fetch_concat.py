"""
fetch_concat - download split raw evidence segments and concatenate them into one image.

NIST's CFReDS Hacking Case ships both an E01 (which needs libewf) and an 8-part raw DD split.
This wheel-based pytsk3 has no libewf, so we use the raw split and concatenate it. Each part
is downloaded, size-checked, appended, then deleted, so peak disk is image + one segment.

usage:
  python fetch_concat.py <base_url> <raw_dest> SCHARDT.001 ... SCHARDT.008
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_url  # noqa: E402


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    base, dest = sys.argv[1], Path(sys.argv[2])
    parts = sys.argv[3:]
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        print(f"removing existing {dest} ({fetch_url.human(dest.stat().st_size)})")
        dest.unlink()

    expected_total = 0
    t0 = time.time()
    for name in parts:
        url = base + name
        size = fetch_url.total_size(url)
        expected_total += size
        tmp = dest.with_suffix(dest.suffix + "." + name)
        print(f"\n== {name} ({fetch_url.human(size)}) -> appending to {dest.name}", file=sys.stderr, flush=True)
        rc = fetch_url.download(url, tmp)
        if rc != 0:
            print(f"FAILED downloading {name}", file=sys.stderr)
            return rc
        got = tmp.stat().st_size
        if size and got != size:
            print(f"SIZE MISMATCH {name}: got {got}, expected {size}", file=sys.stderr)
            return 1
        with dest.open("ab") as out, tmp.open("rb") as src:
            for b in iter(lambda: src.read(8 << 20), b""):
                out.write(b)
        total = dest.stat().st_size
        print(f"  appended; image now {fetch_url.human(total)}", file=sys.stderr, flush=True)
        tmp.unlink(missing_ok=True)

    total = dest.stat().st_size
    h = hashlib.sha256()
    md5 = hashlib.md5()
    with dest.open("rb") as f:
        for b in iter(lambda: f.read(8 << 20), b""):
            h.update(b)
            md5.update(b)
    print(f"\nimage: {dest}  {fetch_url.human(total)}")
    print(f"sha256 {h.hexdigest()}")
    print(f"md5    {md5.hexdigest()}   (compare with the official CFReDS MD5 in SCHARDT.LOG)")
    print(f"elapsed {time.time() - t0:.0f}s")
    (dest.with_suffix(dest.suffix + ".sha256")).write_text(f"{h.hexdigest()}  {dest.name}\n", encoding="utf-8")
    return 0 if total == expected_total else 1


if __name__ == "__main__":
    raise SystemExit(main())
