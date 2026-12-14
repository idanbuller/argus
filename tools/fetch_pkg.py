"""
fetch_pkg - install a PyPI package into a local directory without pip.

Why: pip needs tempfile.mkdtemp-style directories and a build environment that this
sandboxed Windows host does not reliably provide. A wheel is just a zip; downloading it
and extracting it into a target directory is enough for pure-Python packages and for
binary wheels that only depend on DLLs shipped inside the wheel.

usage:
  python fetch_pkg.py <target_dir> <package> [<package> ...]
  python fetch_pkg.py .pylibs python-evtx pytsk3

Exit code is non-zero if any package could not be installed.
"""

from __future__ import annotations

import json
import sys
import urllib.request
import zipfile
from pathlib import Path

UA = {"User-Agent": "argus-fetch/0.1 (python-urllib)"}


def pypi_json(name: str) -> dict:
    url = f"https://pypi.org/pypi/{name}/json"
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def pick_file(data: dict) -> tuple[str, str]:
    """Prefer a cp312 win_amd64 wheel, then any win wheel, then a py3-none-any wheel, then sdist."""
    urls = data.get("urls") or []
    if not urls:
        # fall back to the newest release's files
        version = data["info"]["version"]
        urls = data["releases"][version]

    def score(f: dict) -> tuple:
        name = f["filename"]
        wheel = name.endswith(".whl")
        if wheel:
            win = "win_amd64" in name
            cp312 = "cp312" in name
            anyw = "py3-none-any" in name or "py2.py3-none-any" in name
            return (0 if (cp312 and win) else 1 if win else 2 if anyw else 3, 0)
        return (5, 0)

    best = sorted(urls, key=score)[0]
    return best["url"], best["filename"]


def _move_children(src: Path, target: Path) -> None:
    """Move a package's top-level entries into the target, skipping packaging metadata."""
    import shutil
    for child in src.iterdir():
        if child.name in ("setup.py", "pyproject.toml", "PKG-INFO", "setup.cfg", "MANIFEST.in"):
            continue
        dest = target / child.name
        if dest.exists():
            if dest.is_dir():
                shutil.rmtree(dest)
            else:
                dest.unlink()
        shutil.move(str(child), str(dest))


def _relocate_data_dirs(target: Path) -> None:
    """
    Wheels built with 'delvеwheel' put DLLs under <name>.data/platlib. pip moves them next to
    the extension module; without that, importing the .pyd fails with 'DLL load failed'.
    """
    import shutil
    for data in list(target.glob("*.data")):
        for sub in ("platlib", "purelib"):
            d = data / sub
            if d.is_dir():
                for f in d.iterdir():
                    dest = target / f.name
                    if dest.exists():
                        dest.unlink()
                    shutil.move(str(f), str(dest))
        shutil.rmtree(data, ignore_errors=True)


def install(target: Path, package: str) -> bool:
    data = pypi_json(package)
    url, filename = pick_file(data)
    print(f"[{package}] {filename}")
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=300) as r:
        blob = r.read()
    tmp = target / "_download.tmp"
    tmp.write_bytes(blob)
    try:
        if filename.endswith(".whl"):
            with zipfile.ZipFile(tmp) as z:
                z.extractall(target)
                _relocate_data_dirs(target)
        elif filename.endswith(".zip"):
            # sdist as a zip: extract, then move the single top-level package dir into place
            stage = target / "_sdist_zip"
            with zipfile.ZipFile(tmp) as z:
                z.extractall(stage)
            _move_children(next(stage.iterdir()), target)
            import shutil
            shutil.rmtree(stage, ignore_errors=True)
        elif filename.endswith((".tar.gz", ".tgz")):
            import tarfile
            with tarfile.open(tmp) as t:
                # take the package directory inside the sdist
                members = [m for m in t.getmembers() if "/" in m.name]
                root = members[0].name.split("/")[0]
                t.extractall(target / "_sdist")
            src = target / "_sdist" / root
            import shutil
            for child in src.iterdir():
                if child.name in ("setup.py", "pyproject.toml", "PKG-INFO"):
                    continue
                dest = target / child.name
                if dest.exists():
                    shutil.rmtree(dest) if dest.is_dir() else dest.unlink()
                shutil.move(str(child), str(dest))
            shutil.rmtree(target / "_sdist", ignore_errors=True)
        else:
            print(f"  unsupported archive: {filename}")
            return False
    finally:
        tmp.unlink(missing_ok=True)
    print(f"  installed into {target}")
    return True


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    target = Path(sys.argv[1]).expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)
    ok = 0
    for pkg in sys.argv[2:]:
        try:
            ok += bool(install(target, pkg))
        except Exception as e:  # noqa: BLE001
            print(f"[{pkg}] FAILED: {type(e).__name__}: {e}")
    print(f"{ok}/{len(sys.argv) - 2} installed into {target}")
    return 0 if ok == len(sys.argv) - 2 else 1


if __name__ == "__main__":
    raise SystemExit(main())
