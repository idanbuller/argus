"""
toolbox_core - install, probe and run external tools from one registry.

Design rules that matter for an evidence-handling agent:

  * **No shell.** Every invocation is an argv list executed without a shell, so an argument can never
    become a second command. Arguments are length-capped and NUL-rejected.
  * **Registry is the allowlist.** A tool must be declared to be run; there is no "run any binary".
  * **Install is explicit and verified.** Downloads record a SHA-256 when the registry pins one, and the
    resolved executable is recorded so later runs cannot silently pick a different binary.
  * **Output is bounded.** stdout/stderr are truncated with an explicit marker, never returned whole.
  * **Every run is audited.** Optional case_id appends to that case's actions log.

Layout:
  tools/ext/<tool-id>/            extracted release
  tools/ext/installed.json        resolved binary paths + versions + hashes
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ARGUS = Path(__file__).resolve().parents[2]
EXT = ARGUS / "tools" / "ext"
REGISTRY = Path(__file__).resolve().parent / "registry.json"
INSTALLED = EXT / "installed.json"
AUDIT = ARGUS / "evals" / "tool-audit.jsonl"
MAX_ARG = 4096
MAX_OUTPUT = 200_000


class ToolError(Exception):
    pass


def load_registry() -> dict:
    data = json.loads(REGISTRY.read_text(encoding="utf-8-sig"))
    return {t["id"]: t for t in data["tools"]}


def installed_map() -> dict:
    if INSTALLED.exists():
        return json.loads(INSTALLED.read_text(encoding="utf-8-sig"))
    return {}


def _save_installed(m: dict) -> None:
    INSTALLED.parent.mkdir(parents=True, exist_ok=True)
    INSTALLED.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")


def _module_available(module: str) -> bool:
    """A python-module tool counts as installed when it imports from .pylibs."""
    import importlib.util
    lib = str(ARGUS / ".pylibs")
    added = lib not in sys.path
    if added:
        sys.path.insert(0, lib)
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False
    finally:
        if added:
            sys.path.remove(lib)


def _platform_ok(spec: dict) -> bool:
    """A tool is usable only on the platforms its entry declares (win32, darwin, linux)."""
    platforms = spec.get("platforms") or []
    return not platforms or any(sys.platform.startswith(p) for p in platforms)


RUNNABLE_KINDS = ("binary-release", "python-module")


def status() -> list[dict]:
    reg, inst = load_registry(), installed_map()
    out = []
    for tid, spec in reg.items():
        rec = inst.get(tid) or {}
        bin_path = rec.get("bin")
        kind = spec["kind"]
        supported = _platform_ok(spec)
        if kind == "python-module":
            installed = _module_available(spec.get("module", tid))
            shown_bin = rec.get("bin") or "(python -m %s)" % spec.get("module", tid)
        elif kind == "desktop-app":
            # GUI applications are installed by the operator, not by the toolbox.
            installed = False
            shown_bin = bin_path
        else:
            installed = bool(supported and bin_path and Path(bin_path).exists())
            shown_bin = bin_path
        out.append({
            "id": tid,
            "title": spec["title"],
            "purpose": spec["purpose"],
            "kind": kind,
            "safety": spec["safety"],
            "network_on_run": spec.get("network_on_run", False),
            "requires_confirmation": spec.get("requires_confirmation", False),
            "platforms": spec.get("platforms") or [],
            "platform_supported": supported,
            "runnable": kind in RUNNABLE_KINDS,
            "installed": installed,
            "bin": shown_bin,
            "version": rec.get("version") or spec.get("version"),
            "homepage": spec.get("homepage"),
        })
    return out


# --------------------------------------------------------------------- install
def _download(url: str, dest: Path) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "argus-toolbox/1.0"})
    h = hashlib.sha256()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(req, timeout=120) as r, dest.open("wb") as fh:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            fh.write(chunk)
    return h.hexdigest()


def _find_bin(root: Path, names: list[str]) -> Path | None:
    """Exact name first, then a pattern match: releases often ship versioned filenames
    (juntei-1.3.0-win-x64.exe), so an exact-only search silently fails."""
    for name in names:
        hits = list(root.rglob(name))
        if hits:
            return hits[0]
    for name in names:
        stem, suffix = Path(name).stem, Path(name).suffix
        for cand in root.rglob(f"{stem}*{suffix}"):
            if cand.is_file():
                return cand
    return None


def install(tool_id: str, url: str | None = None, sha256: str = "", version: str = "") -> dict:
    reg = load_registry()
    spec = reg.get(tool_id)
    if not spec:
        raise ToolError(f"unknown tool {tool_id!r}; known: {sorted(reg)}")
    if not _platform_ok(spec):
        raise ToolError(f"{tool_id} is declared for {spec.get('platforms')}; this host is {sys.platform}")
    if spec["kind"] == "desktop-app":
        raise ToolError(
            f"{tool_id} is a desktop application: install it from {spec.get('url')} and run it in its own UI. "
            f"ARGUS does not launch GUI tools; bring its exports in with index_ingest.")
    if spec["kind"] not in ("binary-release", "service"):
        raise ToolError(
            f"{tool_id} is a {spec['kind']}; install it with the package manager path documented in "
            f"docs/TOOLBOX.md (python -m pip install {spec.get('module', tool_id)} --target <argus>/.pylibs)")

    url = url or spec.get("url") or spec.get("release_url")
    if not url:
        raise ToolError(f"{tool_id}: no download URL in the registry")
    if url.rstrip("/").endswith("/latest"):
        raise ToolError(
            f"{tool_id}: '{url}' is a release page, not an asset. Pass the exact asset URL from that page "
            f"(releases/latest/download/<asset> works when the asset name is stable).")

    EXT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=EXT, prefix=f"dl-{tool_id}-") as td:
        archive = Path(td) / "download.bin"
        digest = _download(url, archive)
        if sha256 and sha256.lower() != digest:
            raise ToolError(f"{tool_id}: sha256 mismatch (expected {sha256}, got {digest})")
        target = EXT / tool_id
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True)
        bin_path: Path | None = None
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as z:
                z.extractall(target)
        elif tarfile.is_tarfile(archive):
            # Kangal ships a .tar.gz universal binary; filter="data" refuses absolute paths,
            # links and device nodes from the archive.
            with tarfile.open(archive) as t:
                try:
                    t.extractall(target, filter="data")
                except TypeError:  # Python < 3.12
                    t.extractall(target)
        else:
            # bare release binary (e.g. evtx_dump ships a single .exe, not a zip)
            name = (spec.get("bin_names") or [Path(url).name])[0]
            if os.name == "nt" and not name.lower().endswith(".exe"):
                name += ".exe"
            bin_path = target / name
            shutil.copy2(archive, bin_path)
        bin_path = bin_path or _find_bin(target, spec.get("bin_names", []))
        if not bin_path:
            raise ToolError(f"{tool_id}: no executable matching {spec.get('bin_names')} in the archive")
        if os.name != "nt":
            bin_path.chmod(0o755)

    rec = {"bin": str(bin_path), "sha256": digest, "url": url, "version": version or spec.get("version"),
           "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    m = installed_map()
    m[tool_id] = rec
    _save_installed(m)
    return {**rec, "id": tool_id}


# ----------------------------------------------------------------------- probe
def _resolve(tool_id: str) -> tuple[dict, Path]:
    reg = load_registry()
    spec = reg.get(tool_id)
    if not spec:
        raise ToolError(f"unknown tool {tool_id!r}; known: {sorted(reg)}")
    if not _platform_ok(spec):
        raise ToolError(f"{tool_id} is declared for {spec.get('platforms')}; this host is {sys.platform}")
    if spec["kind"] == "desktop-app":
        raise ToolError(
            f"{tool_id} is a desktop application: run it in its own UI (install from {spec.get('url')}); "
            f"ARGUS does not launch GUI tools. Bring its CSV/JSON/SQLite exports in with index_ingest.")
    rec = installed_map().get(tool_id) or {}
    path = rec.get("bin")
    if path and Path(path).exists():
        return spec, Path(path)
    if spec["kind"] == "python-module":
        return spec, Path(sys.executable)
    raise ToolError(f"{tool_id} is not installed. Run tool_install with its asset URL first.")


def _argv(spec: dict, bin_path: Path, args: list[str]) -> list[str]:
    if spec["kind"] == "python-module":
        return [str(bin_path), *spec.get("entry", []), *args]
    return [str(bin_path), *args]


def _check_args(args: list[str]) -> list[str]:
    clean = []
    for a in args:
        s = str(a)
        if "\x00" in s:
            raise ToolError("argument contains a NUL byte")
        if len(s) > MAX_ARG:
            raise ToolError(f"argument longer than {MAX_ARG} characters")
        clean.append(s)
    return clean


META_ARGS = {"--help", "-h", "--version", "-V", "help"}


def _is_meta(args: list[str]) -> bool:
    """Help/version calls touch nothing and never need a confirmation."""
    return bool(args) and all(a in META_ARGS for a in args)


def run(tool_id: str, args: list[str], timeout: int = 300, cwd: str | None = None,
        case_id: str = "", confirm: bool = False) -> dict:
    spec, bin_path = _resolve(tool_id)
    if spec.get("kind") == "service":
        raise ToolError(
            f"{tool_id} is a long-running local service: start it outside the toolbox (see tool_help), "
            f"then ingest its CSV/JSON/Markdown exports. tool_run is for one-shot commands only.")
    if spec.get("requires_confirmation") and not confirm and not _is_meta(args):
        raise ToolError(f"{tool_id} uses the network and needs confirm=true plus an explicit rationale")
    argv = _argv(spec, bin_path, _check_args(args))
    started = time.time()
    env = {**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
    # PyInstaller-frozen tools (capa, floss) cannot use the 8.3 short TEMP path this session inherits:
    # "Could not create temporary directory". Point TEMP/TMP at a plain workspace directory.
    tmp = ARGUS / "lab" / ".tmp" / "tool-temp"
    tmp.mkdir(parents=True, exist_ok=True)
    env["TMP"] = env["TEMP"] = str(tmp)
    # python-module tools live in .pylibs; the MCP host does not export that path to us
    env["PYTHONPATH"] = os.pathsep.join([str(ARGUS / ".pylibs"), str(ARGUS / ".pysite"),
                                         env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    try:
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, cwd=cwd or str(ARGUS), env=env)
    except subprocess.TimeoutExpired:
        raise ToolError(f"{tool_id} exceeded {timeout}s and was killed")
    except OSError as e:
        # covers FileNotFoundError, WinError 216 (not a valid executable) and permission failures
        raise ToolError(f"{tool_id}: could not execute {argv[0]} ({e})") from e

    def cap(s: str) -> tuple[str, bool]:
        return (s[:MAX_OUTPUT], False) if len(s) <= MAX_OUTPUT else (s[:MAX_OUTPUT], True)

    out, out_trunc = cap(p.stdout or "")
    err, err_trunc = cap(p.stderr or "")
    result = {"tool": tool_id, "argv": argv[1:], "returncode": p.returncode,
              "seconds": round(time.time() - started, 2), "stdout": out, "stderr": err,
              "stdout_truncated": out_trunc, "stderr_truncated": err_trunc}

    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool_id,
              "argv": argv[1:], "returncode": p.returncode, "seconds": result["seconds"],
              "case_id": case_id}
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    if case_id:
        try:
            sys.path.insert(0, str(ARGUS / "mcp" / "case"))
            import core as case_core
            case_core.open_case(case_id)._audit("tool_run", record)
        except Exception:  # noqa: BLE001 - auditing a case must never break the run
            pass
    return result


def probe(tool_id: str) -> dict:
    spec = load_registry().get(tool_id)
    if spec and spec.get("kind") == "service":
        if not _platform_ok(spec):
            raise ToolError(f"{tool_id} is declared for {spec.get('platforms')}; this host is {sys.platform}")
        rec = installed_map().get(tool_id) or {}
        path = rec.get("bin")
        if path and Path(path).exists():
            return {"tool": tool_id, "ok": True, "skipped": "service",
                    "output": "binary installed; start it manually (see tool_help) - it is a server, not a CLI",
                    "bin": str(path)}
        raise ToolError(f"{tool_id} is not installed. Run tool_install with its asset URL first.")
    spec, bin_path = _resolve(tool_id)
    argv = _argv(spec, bin_path, spec.get("probe", ["--version"]))
    env = {**os.environ, "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
    # PyInstaller-frozen tools (capa, floss) cannot use the 8.3 short TEMP path this session inherits:
    # "Could not create temporary directory". Point TEMP/TMP at a plain workspace directory.
    tmp = ARGUS / "lab" / ".tmp" / "tool-temp"
    tmp.mkdir(parents=True, exist_ok=True)
    env["TMP"] = env["TEMP"] = str(tmp)
    env["PYTHONPATH"] = os.pathsep.join([str(ARGUS / ".pylibs"), str(ARGUS / ".pysite"),
                                         env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    try:
        p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=60, cwd=str(ARGUS), env=env)
        return {"tool": tool_id, "ok": p.returncode == 0, "returncode": p.returncode,
                "output": (p.stdout or p.stderr or "").strip()[:500], "bin": str(bin_path)}
    except (OSError, subprocess.SubprocessError) as e:
        return {"tool": tool_id, "ok": False, "error": str(e), "bin": str(bin_path)}

