"""
identity_core - AD attack-path questions answered from the domain controller.

Runs samba-tool / ldbsearch inside the ad-dc container: the same data an analyst gets with domain
credentials on the DC, without adding an LDAP client dependency or a second network hop.

Answers the questions that matter in IR:
  * who is privileged, and through which nested group
  * which service accounts are kerberoastable (SPN present)
  * which accounts have no Kerberos pre-authentication (AS-REP roastable)
  * what computers and groups exist at all
"""

from __future__ import annotations

import re
import shutil
import subprocess

CONTAINER = "argus-ad-dc"
DB = "/var/lib/samba/private/sam.ldb"
BASE = "dc=corp,dc=lab"
PRIVILEGED_GROUPS = ["Domain Admins", "Enterprise Admins", "Administrators",
                     "Schema Admins", "Account Operators", "Backup Operators"]


class IdentityError(Exception):
    pass


def _exec(command: str, timeout: int = 60) -> str:
    if not shutil.which("docker"):
        raise IdentityError("docker not found; the identity plane queries the DC container")
    try:
        p = subprocess.run(["docker", "exec", CONTAINER, "bash", "-lc", command],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        raise IdentityError(f"command timed out after {timeout}s")
    except OSError as e:
        raise IdentityError(f"cannot exec into {CONTAINER}: {e}")
    if p.returncode != 0 and not (p.stdout or "").strip():
        raise IdentityError(f"command failed in {CONTAINER}: {p.stderr.strip()[:200]}")
    return p.stdout


def status() -> tuple[bool, str]:
    try:
        out = _exec("samba-tool domain info 127.0.0.1 2>/dev/null | head -8")
    except IdentityError as e:
        return False, str(e)
    if not out.strip():
        return False, "domain controller did not answer"
    return True, out.strip()


def users() -> list[str]:
    return sorted({u.strip() for u in _exec("samba-tool user list").splitlines() if u.strip()})


def groups() -> list[str]:
    return sorted({g.strip() for g in _exec("samba-tool group list").splitlines() if g.strip()})


def computers() -> list[str]:
    return sorted({c.strip() for c in _exec("samba-tool computer list").splitlines() if c.strip()})


def group_members(group: str) -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9 _-]{1,64}", group):
        raise IdentityError(f"refusing suspicious group name {group!r}")
    out = _exec(f"samba-tool group listmembers '{group}' 2>/dev/null || true")
    return sorted({m.strip() for m in out.splitlines() if m.strip()})


def _ldb(filter_expr: str, attrs: str) -> list[dict]:
    cmd = f"ldbsearch -H {DB} -b '{BASE}' '{filter_expr}' {attrs} 2>/dev/null"
    out = _exec(cmd)
    records: list[dict] = []
    current: dict[str, list[str]] = {}
    for line in out.splitlines():
        if not line.strip():
            if current:
                records.append({k: v for k, v in current.items()})
                current = {}
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9]*):\s*(.*)$", line)
        if m:
            key, value = m.group(1), m.group(2).strip()
            current.setdefault(key, []).append(value)
    if current:
        records.append(current)
    return records


def spns() -> list[dict]:
    rows = _ldb("(servicePrincipalName=*)", "sAMAccountName servicePrincipalName")
    out = []
    for r in rows:
        account = (r.get("sAMAccountName") or [""])[0]
        if not account or account.lower() == "krbtgt":
            continue
        out.append({"account": account, "spns": r.get("servicePrincipalName") or []})
    return out


def no_preauth() -> list[str]:
    rows = _ldb("(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
                "sAMAccountName")
    return sorted({(r.get("sAMAccountName") or [""])[0] for r in rows} - {""})


def privileged(max_depth: int = 3) -> dict:
    """Expand privileged groups through nested groups so a two-hop path is visible."""
    seen: set[str] = set()
    members: dict[str, list[str]] = {}

    def expand(group: str, depth: int) -> list[str]:
        if group in seen or depth < 0:
            return []
        seen.add(group)
        direct = group_members(group)
        members[group] = direct
        out = []
        for m in direct:
            out.append(m)
            if m in groups_all:                      # a group, expand recursively
                out.extend(expand(m, depth - 1))
        return out

    groups_all = set(groups())
    result: dict[str, list[str]] = {}
    for g in PRIVILEGED_GROUPS:
        if g in groups_all:
            result[g] = sorted(set(expand(g, max_depth)))
    return {"members_by_group": result, "groups_expanded": sorted(seen)}
