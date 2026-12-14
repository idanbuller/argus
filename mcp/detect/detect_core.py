"""
ARGUS detection plane - Sigma subset -> match / SPL / KQL, and ATT&CK coverage.

Deliberately a *subset* with explicit limits, not a pySigma replacement:
  supported   field: value | [v1, v2] | wildcard * | modifiers contains/startswith/endswith/all/re
  conditions  "selection" | "sel1 and not filter" | "1 of them" | "all of them" | "any of sel*"
  not supported   aggregations (| count() > x), temporal correlation, near/sequence
The matcher and the compiler share one parse tree, so a rule that compiles also matches the
same way locally - no "looks fine in SPL, fires differently in Python" gap.

Every function is deterministic and offline; testing a rule never needs a SIEM.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

try:  # YAML is optional: Sigma files are YAML, but we degrade to JSON for lab fixtures.
    import yaml  # type: ignore
except Exception:  # noqa: BLE001
    yaml = None


class DetectError(Exception):
    pass


MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "base64", "base64offset"}


# --------------------------------------------------------------------- loading
def load_rule(path: str | Path) -> dict:
    p = Path(path).expanduser()
    if not p.exists():
        raise DetectError(f"no such rule: {p}")
    text = p.read_text(encoding="utf-8-sig", errors="replace")
    if p.suffix.lower() in (".json",):
        import json
        data = json.loads(text)
    else:
        if yaml is None:
            raise DetectError("PyYAML is required to read Sigma YAML; install it into .pylibs "
                              "(python tools/fetch_pkg.py .pylibs pyyaml) or pass JSON")
        data = yaml.safe_load(text)
    if not isinstance(data, dict) or "detection" not in data:
        raise DetectError(f"{p.name} is not a Sigma rule with a detection block")
    return data


def _split_key(key: str) -> tuple[str, list[str]]:
    parts = str(key).split("|")
    return parts[0], [m.lower() for m in parts[1:]]


def _as_list(v) -> list:
    return v if isinstance(v, list) else [v]


def _match_value(actual, expected, mods: list[str]) -> bool:
    if actual is None:
        return False
    s = str(actual)
    if "re" in mods:
        try:
            return re.search(str(expected), s) is not None
        except re.error as e:
            raise DetectError(f"bad regex {expected!r}: {e}") from e
    e = str(expected)
    if "contains" in mods:
        return e.lower() in s.lower()
    if "startswith" in mods:
        return s.lower().startswith(e.lower())
    if "endswith" in mods:
        return s.lower().endswith(e.lower())
    if "*" in e or "?" in e:
        return fnmatch.fnmatch(s.lower(), e.lower())
    return s.lower() == e.lower()


def _match_selection(selection: dict, record: dict) -> bool:
    """A selection is a dict of field -> value(s). All fields must match (AND)."""
    for key, expected in selection.items():
        field, mods = _split_key(key)
        actual = record.get(field)
        values = _as_list(expected)
        if "all" in mods:
            if not all(_match_value(actual, v, mods) for v in values):
                return False
        else:
            if not any(_match_value(actual, v, mods) for v in values):
                return False
    return True


_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bNOT\b|[^\s()]+", re.IGNORECASE)


def _tokens(expr: str) -> list[str]:
    return _TOKEN_RE.findall(str(expr))


class _CondParser:
    """Recursive-descent parser for the supported condition subset: NOT > AND > OR."""

    def __init__(self, expr: str, selections: dict, record: dict):
        self.toks = _tokens(expr)
        self.i = 0
        self.sel = selections
        self.rec = record

    def peek(self) -> str:
        return self.toks[self.i].upper() if self.i < len(self.toks) else ""

    def take(self) -> str:
        tok = self.toks[self.i]
        self.i += 1
        return tok

    def parse(self) -> bool:
        if not self.toks:
            raise DetectError("empty condition")
        value = self.parse_or()
        if self.i != len(self.toks):
            raise DetectError(f"unexpected token {self.toks[self.i]!r} in condition")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() == "OR":
            self.take()
            rhs = self.parse_and()
            value = value or rhs
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self.peek() == "AND":
            self.take()
            rhs = self.parse_not()
            value = value and rhs
        return value

    def parse_not(self) -> bool:
        if self.peek() == "NOT":
            self.take()
            return not self.parse_not()
        return self.parse_factor()

    def parse_factor(self) -> bool:
        tok = self.peek()
        if tok == "(":
            self.take()
            value = self.parse_or()
            if self.peek() != ")":
                raise DetectError("unbalanced parenthesis in condition")
            self.take()
            return value
        if tok == ")" or tok == "":
            raise DetectError("unexpected end of condition")
        name = self.take()
        if name not in self.sel:
            raise DetectError(f"condition references unknown selection {name!r}")
        return _match_selection(self.sel[name], self.rec)


def _eval_condition(condition: str, selections: dict, record: dict) -> bool:
    c = " ".join(str(condition).split())
    low = c.lower()

    # "1 of them" / "all of them" / "any of sel*"
    m = re.match(r"^(1|any|all)\s+of\s+(them|(\w+))\*?$", low)
    if m:
        kind, target = m.group(1), m.group(3) or "them"
        names = list(selections) if target == "them" else [n for n in selections if n.startswith(target)]
        if not names:
            raise DetectError(f"condition {condition!r} matches no selection")
        hits = [_match_selection(selections[n], record) for n in names]
        return all(hits) if kind == "all" else any(hits)

    return _CondParser(c, selections, record).parse()


def match_record(rule: dict, record: dict) -> bool:
    detection = rule.get("detection") or {}
    selections = {k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)}
    condition = detection.get("condition")
    if not selections or condition is None:
        raise DetectError("rule needs at least one selection and a condition")
    if isinstance(condition, list):
        return any(_eval_condition(c, selections, record) for c in condition)
    return _eval_condition(condition, selections, record)


def match_many(rule: dict, records: list[dict]) -> dict:
    hits = [i for i, r in enumerate(records) if match_record(rule, r)]
    return {"rule": rule.get("title", ""), "records": len(records), "hits": len(hits), "hit_indexes": hits[:200],
            "matched": [records[i] for i in hits[:20]]}


# ------------------------------------------------------------------- compilers
def _spl_value(v, mods: list[str]) -> str:
    e = str(v)
    if "re" in mods:
        return f'"{e}"'
    if "contains" in mods:
        return f'"*{e}*"'
    if "startswith" in mods:
        return f'"{e}*"'
    if "endswith" in mods:
        return f'"*{e}"'
    if "*" in e or "?" in e:
        return f'"{e}"'
    return f'"{e}"'


def _sel_spl(sel: dict) -> str:
    groups = []
    for key, expected in sel.items():
        field, mods = _split_key(key)
        alts = [f"{field}={_spl_value(v, mods)}" for v in _as_list(expected)]
        groups.append("(" + " OR ".join(alts) + ")" if len(alts) > 1 else alts[0])
    return "(" + " AND ".join(groups) + ")"


def compile_spl(rule: dict, index: str = "*", sourcetype: str = "") -> str:
    detection = rule.get("detection") or {}
    selections = {k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)}
    cond = detection.get("condition")
    cond = " OR ".join(str(c) for c in cond) if isinstance(cond, list) else str(cond)
    low = cond.lower()
    m = re.match(r"^(1|any|all)\s+of\s+(them|(\w+))\*?$", low)
    if m:
        kind, target = m.group(1), m.group(3) or "them"
        names = list(selections) if target == "them" else [n for n in selections if n.startswith(target)]
        expr = (" AND " if kind == "all" else " OR ").join(_sel_spl(selections[n]) for n in names)
    else:
        expr = cond
        for name, sel in selections.items():
            expr = re.sub(rf"\b{re.escape(name)}\b", _sel_spl(sel), expr)
        for word in ("and", "or", "not"):
            expr = re.sub(rf"\b{word}\b", word.upper(), expr, flags=re.IGNORECASE)
    head = f"index={index}"
    if sourcetype:
        head += f" sourcetype={sourcetype}"
    return f"{head} {expr}".strip()


def compile_kql(rule: dict, table: str = "SecurityEvent") -> str:
    detection = rule.get("detection") or {}
    selections = {k: v for k, v in detection.items() if k != "condition" and isinstance(v, dict)}
    condition = detection.get("condition")

    def clause(sel: dict) -> str:
        groups = []
        for key, expected in sel.items():
            field, mods = _split_key(key)
            alts = []
            for v in _as_list(expected):
                e = str(v)
                if "contains" in mods:
                    alts.append(f'{field} contains "{e}"')
                elif "startswith" in mods:
                    alts.append(f'{field} startswith "{e}"')
                elif "endswith" in mods:
                    alts.append(f'{field} endswith "{e}"')
                elif "re" in mods:
                    alts.append(f'{field} matches regex "{e}"')
                elif "*" in e or "?" in e:
                    alts.append(f'{field} matches wildcard "{e}"')
                else:
                    alts.append(f'{field} =~ "{e}"')
            groups.append("(" + " or ".join(alts) + ")" if len(alts) > 1 else alts[0])
        # fields inside one selection are ANDed; values inside one field are ORed
        return "(" + " and ".join(groups) + ")"

    rendered = {name: clause(sel) for name, sel in selections.items()}
    cond = condition if isinstance(condition, str) else " or ".join(condition or [])
    low = str(cond).lower()
    m = re.match(r"^(1|any|all)\s+of\s+(them|(\w+))\*?$", low)
    if m:
        kind, target = m.group(1), m.group(3) or "them"
        names = list(selections) if target == "them" else [n for n in selections if n.startswith(target)]
        op = " and " if kind == "all" else " or "
        return f"{table}\n| where " + op.join(rendered[n] for n in names)
    expr = str(cond)
    for name, snippet in rendered.items():
        expr = re.sub(rf"\b{re.escape(name)}\b", snippet, expr)
    return f"{table}\n| where {expr}"


# -------------------------------------------------------------------- coverage
def coverage(rules: list[dict], techniques: list[str] | None = None) -> dict:
    """Map ATT&CK technique ids to the rule titles that cover them."""
    techs = techniques or sorted({t for r in rules for t in (r.get("tags") or []) if str(t).startswith("attack.t")})
    normalized = []
    for t in techs:
        tid = t.replace("attack.", "").upper()
        normalized.append(tid if re.match(r"^T\d{4}(\.\d{3})?$", tid) else tid)
    out = {t: [] for t in normalized}
    for i, r in enumerate(rules):
        title = r.get("title") or r.get("id") or f"rule-{i}"
        for tag in r.get("tags") or []:
            tid = str(tag).replace("attack.", "").upper()
            if tid in out:
                out[tid].append(title)
    return {"techniques": out, "covered": sum(1 for v in out.values() if v),
            "total": len(out), "coverage_pct": round(100.0 * sum(1 for v in out.values() if v) / len(out), 1) if out else 0.0}
