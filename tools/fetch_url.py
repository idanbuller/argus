"""
fetch_url - resumable, chunked, hash-recording downloader for evidence corpora.

Why: some archive hosts stall an open-ended GET or an open-ended Range request but answer
bounded ranges instantly. We therefore download in fixed-size ranges, verify each chunk's
byte count, retry with backoff, and hash the reassembled file.

usage:
  python fetch_url.py <url> <dest_path> [--expect-sha256 HEX] [--chunk-mb 8]
Exit codes: 0 ok, 1 failed, 2 hash mismatch.
"""

from __future__ import annotations

import hashlib
import sys
import time
import urllib.request
from pathlib import Path

UA = {"User-Agent": "argus-fetch/0.1 (forensic lab; python-urllib)"}
CHUNK = 8 * 1024 * 1024
RETRIES = 5


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.0f}B"


def _range(url: str, start: int, end: int) -> tuple[bytes, int]:
    req = urllib.request.Request(url, headers={**UA, "Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return r.read(), r.status


def total_size(url: str) -> int:
    req = urllib.request.Request(url, headers={**UA, "Range": "bytes=0-0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        cr = r.headers.get("Content-Range") or ""
        r.read()
        if "/" in cr:
            return int(cr.rsplit("/", 1)[1])
        cl = r.headers.get("Content-Length")
        return int(cl) if cl else 0


def download(url: str, dest: Path, expect: str | None = None, chunk_mb: int = 8) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    chunk = chunk_mb * 1024 * 1024
    total = total_size(url)
    have = dest.stat().st_size if dest.exists() else 0
    if total and have > total:
        have = 0
        dest.unlink(missing_ok=True)
    print(f"target {dest.name}: {human(total) if total else 'unknown size'}, resuming at {human(have)}", file=sys.stderr)

    t0 = time.time()
    base = have
    while not total or have < total:
        end = min(have + chunk - 1, total - 1) if total else have + chunk - 1
        ok = False
        for attempt in range(1, RETRIES + 1):
            try:
                data, status = _range(url, have, end)
                if status == 206 and len(data) == end - have + 1:
                    with dest.open("ab") as f:
                        f.write(data)
                    have += len(data)
                    ok = True
                    break
                if status == 200:  # server ignored Range and sent everything
                    dest.write_bytes(data)
                    have = len(data)
                    total = len(data)
                    ok = True
                    break
                raise IOError(f"unexpected status {status} len {len(data)} want {end - have + 1}")
            except Exception as e:  # noqa: BLE001
                wait = min(2 ** attempt, 30)
                print(f"  chunk at {human(have)} failed (attempt {attempt}/{RETRIES}): {e}; retry in {wait}s",
                      file=sys.stderr, flush=True)
                time.sleep(wait)
        if not ok:
            print("ERROR: chunk could not be downloaded after retries", file=sys.stderr)
            return 1
        rate = (have - base) / max(time.time() - t0, 0.001)
        pct = f"{100*have/total:5.1f}%" if total else "  ?  "
        print(f"  {pct} {human(have)} / {human(total) if total else '?'}  {human(rate)}/s", file=sys.stderr, flush=True)

    h = hashlib.sha256()
    with dest.open("rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    digest = h.hexdigest()
    print(f"sha256 {digest}  {dest}  ({human(have)})")
    dest.with_suffix(dest.suffix + ".sha256").write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
    if expect and expect.lower() != digest:
        print(f"HASH MISMATCH: expected {expect}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        raise SystemExit(2)
    expect = None
    chunk = 8
    if "--expect-sha256" in sys.argv:
        expect = sys.argv[sys.argv.index("--expect-sha256") + 1]
    if "--chunk-mb" in sys.argv:
        chunk = int(sys.argv[sys.argv.index("--chunk-mb") + 1])
    raise SystemExit(download(sys.argv[1], Path(sys.argv[2]), expect, chunk))
