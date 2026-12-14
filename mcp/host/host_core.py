"""
ARGUS host plane - read-only disk image and event log access.

Backends:
  * pytsk3 (Sleuth Kit) for filesystem images: E01/EWF, raw/dd, VHDX (if built with libvhdi)
  * python-evtx for Windows event logs

Everything here is read-only and bounded: no path writes into an image, no unbounded walks.
Absolute paths in results are always image-relative ('/Windows/System32/config/SOFTWARE').

Dependencies are installed into <argus>/.pylibs by tools/fetch_pkg.py; import them lazily so
the rest of the toolkit keeps working on a machine that has none of them.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ARGUS_ROOT = Path(__file__).resolve().parents[2]
PYLIBS = ARGUS_ROOT / ".pylibs"


class HostError(Exception):
    pass


def _bootstrap() -> None:
    if not PYLIBS.exists():
        return
    if str(PYLIBS) not in sys.path:
        sys.path.insert(0, str(PYLIBS))
    if os.name == "nt":
        try:
            os.add_dll_directory(str(PYLIBS))  # wheel DLLs sit beside the .pyd
        except (AttributeError, OSError):
            pass


def _pytsk3():
    _bootstrap()
    try:
        import pytsk3  # noqa: PLC0415
        return pytsk3
    except Exception as e:  # noqa: BLE001
        raise HostError(f"pytsk3 unavailable ({type(e).__name__}: {e}). "
                        f"Install with: python tools/fetch_pkg.py .pylibs pytsk3") from e


def _evtx():
    _bootstrap()
    try:
        import Evtx.Evtx as evtx  # noqa: PLC0415
        return evtx
    except Exception as e:  # noqa: BLE001
        raise HostError(f"python-evtx unavailable ({type(e).__name__}: {e}). "
                        f"Install with: python tools/fetch_pkg.py .pylibs python-evtx") from e


def _iso(epoch: int | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Image:
    """One open disk image. Use as a context manager."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser().resolve()
        if not self.path.exists():
            raise HostError(f"image not found: {self.path}")
        pytsk3 = _pytsk3()
        try:
            self.img = pytsk3.Img_Info(str(self.path))
        except Exception as e:  # noqa: BLE001
            raise HostError(f"cannot open image (EWF/dd support missing?): {type(e).__name__}: {e}") from e
        self.offset = 0
        self.volume = None
        try:
            self.fs = pytsk3.FS_Info(self.img)
        except Exception as first:  # noqa: BLE001
            # Not a bare filesystem: try the partition table and open the first usable partition.
            try:
                self.volume = pytsk3.Volume_Info(self.img)
            except Exception as e:  # noqa: BLE001
                raise HostError(
                    f"opened the container but found neither a filesystem at offset 0 nor a partition table "
                    f"({first}); is the image complete (all EWF segments present)?") from e
            last_err = None
            for part in self.volume:
                if getattr(part, "flags", 0) not in (0, 1, 2):  # allocated/empty/metadata
                    continue
                if part.len < 100:
                    continue
                try:
                    self.fs = pytsk3.FS_Info(self.img, offset=part.start * 512)
                    self.offset = part.start * 512
                    self._partition = part
                    break
                except Exception as e:  # noqa: BLE001
                    last_err = e
                    continue
            else:
                raise HostError(f"no usable partition found in the partition table ({last_err})")

    def close(self) -> None:
        try:
            self.img.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "Image":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------- info
    def info(self) -> dict:
        fs = self.fs.info
        return {
            "image": str(self.path),
            "size_bytes": self.img.get_size(),
            "fs_type": str(fs.ftype),
            "block_size": getattr(fs, "block_size", None),
            "block_count": getattr(fs, "block_count", None),
            "root_inode": getattr(fs, "root_inum", None),
        }

    def _open_dir(self, path: str):
        clean = "/" + path.strip("/")
        try:
            return self.fs.open_dir(clean)
        except Exception as e:  # noqa: BLE001
            raise HostError(f"cannot open directory {clean!r}: {e}") from e

    @staticmethod
    def _entry_row(e, parent: str) -> dict:
        """
        Normalise a TSK directory entry across pytsk3 versions.

        pytsk3 has shifted shape over releases: e.info may be a TSK_FS_FILE or a TSK_FS_NAME,
        and the metadata may hang off .meta directly. We probe for each rather than assume.
        """
        info = getattr(e, "info", e)
        meta = getattr(info, "meta", None) or getattr(e, "meta", None)

        name = getattr(info, "name", None)
        if not isinstance(name, (str, bytes)) and hasattr(name, "name"):
            name = name.name
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        elif not isinstance(name, str):
            name = str(name)
        if name in (".", ".."):
            return {"name": name, "path": parent, "type": "other", "size": 0, "inode": None,
                    "created": None, "modified": None, "accessed": None, "changed": None, "deleted": False}

        meta_type = getattr(meta, "type", None) if meta is not None else getattr(info, "meta_type", None)
        # TSK_FS_META_TYPE_REG=1, DIR=2, FIFO=4, CHR=8, BLK=16, LNK=32, SOCK=64
        kind = {1: "file", 2: "dir", 32: "link"}.get(meta_type, "other") if isinstance(meta_type, int) else "other"
        flags = getattr(meta, "flags", 0) if meta is not None else 0
        full = (parent.rstrip("/") + "/" + name) if parent != "/" else "/" + name
        return {
            "name": name,
            "path": full,
            "type": kind,
            "size": getattr(meta, "size", None) if meta is not None else None,
            "inode": getattr(meta, "addr", None) if meta is not None else None,
            "created": _iso(getattr(meta, "crtime", None)) if meta is not None else None,
            "modified": _iso(getattr(meta, "mtime", None)) if meta is not None else None,
            "accessed": _iso(getattr(meta, "atime", None)) if meta is not None else None,
            "changed": _iso(getattr(meta, "ctime", None)) if meta is not None else None,
            "deleted": bool(isinstance(flags, int) and flags & 0x02),
        }

    # ------------------------------------------------------------------- walk
    def list_dir(self, path: str = "/", limit: int = 500) -> list[dict]:
        d = self._open_dir(path)
        parent = "/" + path.strip("/") if path.strip("/") else "/"
        rows = []
        for e in d:
            if e.info.name in (b".", b"..", ".", ".."):
                continue
            rows.append(self._entry_row(e, parent))
            if len(rows) >= limit:
                break
        return rows

    def find(self, name_contains: str, start: str = "/", limit: int = 50, max_entries: int = 200000) -> dict:
        """Breadth-first search by name substring. Bounded by max_entries to stay honest about cost."""
        needle = name_contains.lower()
        queue = ["/" + start.strip("/")] if start.strip("/") else ["/"]
        hits: list[dict] = []
        seen = 0
        truncated = False
        while queue:
            cur = queue.pop(0)
            try:
                for row in self.list_dir(cur, limit=100000):
                    seen += 1
                    if seen > max_entries:
                        truncated = True
                        break
                    if needle in row["name"].lower():
                        hits.append(row)
                        if len(hits) >= limit:
                            truncated = True
                            break
                    if row["type"] == "dir":
                        queue.append(row["path"])
            except HostError:
                continue
            if truncated:
                break
        return {"matches": hits, "entries_scanned": seen, "truncated": truncated}

    # ---------------------------------------------------------------- extract
    def extract(self, path: str, dest_dir: str | Path, max_bytes: int = 256 * 1024 * 1024) -> dict:
        clean = "/" + path.strip("/")
        try:
            f = self.fs.open(clean)
        except Exception as e:  # noqa: BLE001
            raise HostError(f"cannot open file {clean!r}: {e}") from e
        size = f.info.meta.size if f.info.meta else 0
        if size > max_bytes:
            raise HostError(f"file is {size} bytes, above the {max_bytes} byte extraction cap")
        data = f.read_random(0, size) if size else b""
        dest = Path(dest_dir).expanduser()
        dest.mkdir(parents=True, exist_ok=True)
        out = dest / Path(clean).name
        out.write_bytes(data)
        return {"source": clean, "dest": str(out), "size": len(data), "sha256": sha256_bytes(data)}


# ----------------------------------------------------------------------- EVTX
def evtx_records(path: str | Path, limit: int = 500, contains: str = "") -> dict:
    evtx = _evtx()
    p = Path(path).expanduser()
    if not p.exists():
        raise HostError(f"no such evtx: {p}")
    rows: list[dict] = []
    total = 0
    capped = False
    with evtx.Evtx(str(p)) as log:
        for rec in log.records():
            total += 1
            try:
                xml = rec.xml()
            except Exception:  # noqa: BLE001 - corrupt record: skip, count it
                continue
            if contains and contains.lower() not in xml.lower():
                continue
            rows.append({
                "record_id": rec.record_num(),
                "timestamp": _iso(rec.timestamp()),
                "xml": xml[:4000],
            })
            if len(rows) >= limit:
                capped = True
                break
    return {"path": str(p), "scanned": total, "returned": len(rows), "capped": capped, "records": rows}


# ------------------------------------------------------------------------ EVT
# Windows XP/2003 legacy event logs (.evt) are a different format from .evtx and are NOT readable by
# python-evtx. They matter: every CFReDS-era image is XP, so without this parser the shutdown/startup
# questions (6005/6006/1074) stay unanswered.
EVT_MAGIC = 0x654C664C  # 'LfLe'
EVT_HEADER = 0x30


def _evt_strings(rec: bytes, offset: int, count: int) -> list[str]:
    out, p = [], offset
    for _ in range(max(0, min(count, 64))):
        if p + 1 >= len(rec):
            break
        end = p
        while end + 1 < len(rec) and rec[end:end + 2] != b"\x00\x00":
            end += 2
        out.append(rec[p:end].decode("utf-16-le", "ignore"))
        p = end + 2
    return out


def evt_records(path: str | Path, limit: int = 500, contains: str = "") -> dict:
    """Parse a legacy .evt file: header-less records, each beginning with 'LfLe'."""
    import struct

    p = Path(path).expanduser()
    if not p.exists():
        raise HostError(f"no such evt: {p}")
    blob = p.read_bytes()
    rows, off, scanned = [], 0, 0
    while off + EVT_HEADER <= len(blob):
        length = struct.unpack("<I", blob[off:off + 4])[0]
        if length < EVT_HEADER or off + length > len(blob):
            break
        rec = blob[off:off + length]
        if struct.unpack("<I", rec[4:8])[0] != EVT_MAGIC:
            break
        scanned += 1
        ts = struct.unpack("<i", rec[12:16])[0]
        etype, eid = struct.unpack("<H", rec[16:18])[0], struct.unpack("<H", rec[20:22])[0]
        nstrings = struct.unpack("<H", rec[26:28])[0]
        stroff = struct.unpack("<I", rec[36:40])[0]
        strings = _evt_strings(rec, stroff, nstrings)
        row = {"record": struct.unpack("<I", rec[8:12])[0], "timestamp": _iso(ts),
               "event_id": eid & 0xFFFF, "type": etype, "source": strings[0] if strings else "",
               "strings": strings[:8]}
        if contains and contains.lower() not in json.dumps(row).lower():
            off += length
            continue
        rows.append(row)
        off += length
        if len(rows) >= limit:
            break
    return {"path": str(p), "format": "evt", "scanned": scanned, "returned": len(rows),
            "capped": len(rows) >= limit, "records": rows}

