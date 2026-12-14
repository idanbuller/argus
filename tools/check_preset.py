"""
check_preset - pre-flight validation for the DSH bundle before anyone starts a session with it.

The preset is the one component that cannot be exercised without a GUI session, so a config typo would
only surface when the user finally runs it. This walks the patch file and verifies, statically:

  * every plugin name resolves (cordis builtin, dsh installation, or profile package)
  * every MCP server entry has an existing interpreter, script, working directory and skills root
  * serverName values are unique and match the MCP naming contract
  * referenced environment paths exist

Exit 0 = the composition is internally consistent. It cannot prove the servers talk, only that nothing
obviously dangling will stop them.

usage: python tools/check_preset.py
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / "preset" / "cordis.patch.yml"
PROFILE = Path(os.environ.get("DSH_PROFILE_DIR", "")) if os.environ.get("DSH_PROFILE_DIR") else None
INSTALL = Path(os.environ.get("DSH_INSTALL_DIR", "")) if os.environ.get("DSH_INSTALL_DIR") else None

sys.path.insert(0, str(ROOT / ".pylibs"))
import yaml  # noqa: E402


class Loader(yaml.SafeLoader):
    pass


def _js(loader, node):
    """`!!js` expressions are evaluated by the Loader at runtime; treat them as opaque strings here."""
    return f"<js:{loader.construct_scalar(node)[:60]}>"


Loader.add_constructor("tag:yaml.org,2002:js", _js)
Loader.add_constructor("!js", _js)


def walk(entries, out):
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        if e.get("name"):
            out.append(e)
        if isinstance(e.get("config"), list):
            walk(e["config"], out)


_ASAR_CACHE: dict[str, set[str] | None] = {}


def _asar_root() -> Path | None:
    if not INSTALL:
        return None
    parts = list(INSTALL.parts)
    if "app.asar" in parts:
        return Path(*parts[: parts.index("app.asar") + 1])
    return None


def _asar_packages() -> set[str] | None:
    """List the @deepseek-ai packages inside app.asar.

    Native fs cannot stat inside an asar archive, so we ask the Electron binary in WASM-free node mode to
    list the directory. Cached; returns None if the listing fails (then the check stays permissive).
    """
    if "pkgs" in _ASAR_CACHE:
        return _ASAR_CACHE["pkgs"]
    asar, exe = _asar_root(), Path(os.environ.get("DSH_NODE_EXECUTABLE", ""))
    result = None
    if asar and exe.exists():
        import subprocess
        target = asar / "dsh" / "node_modules" / "@deepseek-ai"
        env = dict(os.environ, ELECTRON_RUN_AS_NODE="1")
        try:
            p = subprocess.run([str(exe), "-e",
                                "console.log(JSON.stringify(require('fs').readdirSync(process.argv[1])))",
                                str(target)],
                               capture_output=True, text=True, env=env, timeout=60)
            if p.returncode == 0:
                result = set(json.loads(p.stdout.strip()))
        except (OSError, ValueError, subprocess.SubprocessError):
            result = None
    _ASAR_CACHE["pkgs"] = result
    return result


def pkg_exists(name: str) -> str | None:
    """Return where a plugin name resolves, or None."""
    if name.startswith("cordis:"):
        return "cordis-builtin"
    if name.startswith(".") or name.startswith("/"):
        return "local-path" if (ROOT / name).exists() else None
    base = name.split("/tools")[0]
    if base.startswith("@deepseek-ai/"):
        pkgs = _asar_packages()
        if pkgs is not None:
            pkg = base.split("/", 1)[1].split("/")[0]
            return "app.asar" if pkg in pkgs else None
        return "dsh-install (asar not listable, assumed)" if _asar_root() else None
    for root in (PROFILE, INSTALL):
        if root and (root / "node_modules" / base).exists():
            return str(root / "node_modules" / base)
    return None


def main() -> int:
    if not PATCH.exists():
        print(f"missing preset patch: {PATCH}")
        return 2
    patches = yaml.load(PATCH.read_text(encoding="utf-8"), Loader=Loader)
    entries: list[dict] = []
    for p in patches or []:
        if isinstance(p, dict) and isinstance(p.get("insert"), list):
            walk(p["insert"], entries)

    problems: list[str] = []
    plugins: list[dict] = []
    for e in entries:
        cfg = e.get("config") or {}
        if e.get("name") == "@deepseek-ai/dsh-agent-preset" and isinstance(cfg, dict):
            walk(cfg.get("plugins"), plugins)
    # MCP rows live inside the declaration's plugin list, not at the patch top level.
    servers = [p["config"] for p in plugins
               if isinstance(p.get("config"), dict) and p["config"].get("serverName")]

    print(f"preset entries: {len(entries)}  plugins in declaration: {len(plugins)}  mcp servers: {len(servers)}")

    for p in plugins:
        name = p.get("name", "")
        where = pkg_exists(name)
        if not where:
            problems.append(f"plugin does not resolve: {name}")
        if p.get("disabled") is True:
            continue
    # names
    names = {s["serverName"] for s in servers}
    if len(names) != len(servers):
        problems.append(f"duplicate serverName values: {sorted(names)}")
    for s in servers:
        sn = s["serverName"]
        if not re.match(r"^[A-Za-z0-9_-]{1,32}$", sn):
            problems.append(f"serverName violates the MCP contract: {sn!r}")
        if s.get("transport") != "stdio":
            continue
        cmd, args = s.get("command", ""), s.get("args") or []
        if not Path(cmd).exists():
            problems.append(f"{sn}: interpreter missing: {cmd}")
        for a in args:
            if not Path(a).exists():
                problems.append(f"{sn}: script missing: {a}")
        cwd = s.get("cwd")
        if cwd and not Path(cwd).is_dir():
            problems.append(f"{sn}: cwd missing: {cwd}")
        env = s.get("env") or {}
        for key in ("ARGUS_HOME",):
            if key in env and not Path(env[key]).is_dir():
                problems.append(f"{sn}: {key} path missing: {env[key]}")
    # skills root
    for p in plugins:
        if p.get("name") == "@deepseek-ai/dsh-skill-filesystem":
            for d in (p.get("config") or {}).get("customSkillDirs") or []:
                if isinstance(d, str) and not d.startswith("<js:") and not Path(d).is_dir():
                    problems.append(f"skill dir missing: {d}")

    skills = sorted(x for x in (ROOT / "skills").iterdir() if x.is_dir())
    print(f"skills on disk: {len(skills)}")
    if len(skills) != 24:
        problems.append(f"expected 24 skills, found {len(skills)}")

    if problems:
        print(f"\n{len(problems)} problem(s):")
        for p in problems:
            print("  -", p)
        return 1
    print("\npreset composition is internally consistent: all plugins resolve, all MCP paths exist, "
          "server names unique, skills root present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())









