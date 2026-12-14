"""
memory_core - Volatility 3 plugins executed inside the SIFT container.

Why inside SIFT: symbol tables, the plugin set and the Python environment are already correct there, and
the host stays clean. The image is mounted read-only; nothing is written into the evidence directory.

Honesty rules:
  * an unknown plugin is refused (no arbitrary command becomes a "plugin")
  * Docker unavailable is an explicit error, never an empty result
  * output is bounded and the exact command is returned for the report
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

SIFT_IMAGE = "ghcr.io/xboarder56/sift-workstation:latest"
SIFT_CONTAINER = "argus-sift"
MAX_OUTPUT = 200_000

# Volatility plugins worth having in an IR lab. Adding one is a deliberate act, not a free-for-all.
PLUGINS = {
    "windows.info": "image metadata, OS build, kernel base - run this first",
    "windows.pslist": "process list with PPID and offsets",
    "windows.pstree": "process tree - best first look for masquerading",
    "windows.cmdline": "command lines of every process",
    "windows.netscan": "network connections with owning process",
    "windows.dlllist": "loaded DLLs per process",
    "windows.malfind": "memory regions with injected/suspicious protections",
    "windows.svcscan": "services and their binaries",
    "windows.modules": "loaded kernel modules (rootkit check)",
    "windows.handles": "open handles per process (slow)",
    "windows.registry.hivelist": "registry hives in memory",
    "windows.filescan": "file objects in memory",
    "windows.envars": "process environment variables",
    "windows.getsids": "SIDs per process",
    "timeliner": "timeline of memory artefacts (very slow)",
}


class MemoryError_(Exception):
    pass


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        p = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                           capture_output=True, text=True, timeout=30)
        return p.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def status() -> dict:
    ok = _docker_ok()
    image_present = False
    if ok:
        try:
            p = subprocess.run(["docker", "image", "inspect", SIFT_IMAGE], capture_output=True, text=True,
                               timeout=30)
            image_present = p.returncode == 0
        except (OSError, subprocess.SubprocessError):
            image_present = False
    return {"docker": ok, "sift_image": image_present, "image": SIFT_IMAGE,
            "plugins": sorted(PLUGINS), "volatility": "3.x (inside SIFT)"}


def run_plugin(image: str, plugin: str, timeout: int = 1200, use_container: str = "") -> dict:
    if plugin not in PLUGINS:
        raise MemoryError_(f"unknown plugin {plugin!r}; allowed: {', '.join(sorted(PLUGINS))}")
    path = Path(image).expanduser()
    if not path.exists():
        raise MemoryError_(f"no such memory image: {path}")
    if not _docker_ok():
        raise MemoryError_("Docker is not reachable; the memory plane runs Volatility inside SIFT")

    mount_dir = str(path.parent.resolve())
    mount_file = f"/evidence/{path.name}"
    if use_container:
        cmd = ["docker", "exec", use_container, "vol", "-f", mount_file, plugin]
    else:
        cmd = ["docker", "run", "--rm", "-v", f"{mount_dir}:/evidence:ro", SIFT_IMAGE,
               "vol", "-f", mount_file, plugin]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        raise MemoryError_(f"{plugin} exceeded {timeout}s on {path.name}")
    except OSError as e:
        raise MemoryError_(f"could not run docker: {e}")

    out = (p.stdout or "")[:MAX_OUTPUT]
    err = (p.stderr or "")[:20000]
    return {"image": path.name, "plugin": plugin, "returncode": p.returncode,
            "command": " ".join(cmd), "stdout": out, "stderr": err,
            "truncated": len(p.stdout or "") > MAX_OUTPUT,
            "plugin_note": PLUGINS[plugin]}


def list_plugins() -> list[dict]:
    return [{"plugin": k, "purpose": v} for k, v in sorted(PLUGINS.items())]
