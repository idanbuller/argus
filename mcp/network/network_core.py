"""
network_core - analysis over Zeek logs, including a RITA-style beacon score.

RITA itself needs ClickHouse; the questions it answers do not. This module parses `conn.log` /
`dns.log` (Zeek TSV) and computes the two things analysts actually use RITA for:

  * beacon candidates: repeated connections to the same host:port with low interval jitter
  * traffic summary: talkers, destinations, services

The beacon score is deliberately explainable - count, mean interval, standard deviation, coefficient of
variation - so a finding can quote the arithmetic instead of a black-box number.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SEP = "\t"


class NetworkError(Exception):
    pass


def read_zeek(path: str | Path) -> list[dict]:
    """Parse a Zeek TSV log: '#fields' defines the columns, '#' lines are metadata."""
    p = Path(path).expanduser()
    if not p.exists():
        raise NetworkError(f"no such log: {p}")
    fields: list[str] = []
    rows: list[dict] = []
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split(SEP)[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if not fields:
                raise NetworkError(f"{p.name} has no #fields header")
            parts = line.rstrip("\n").split(SEP)
            rows.append(dict(zip(fields, parts)))
    return rows


def _port(service: str, port: str) -> str:
    return port if port and port != "-" else (service or "-")


def summary(logs_dir: str | Path) -> dict:
    d = Path(logs_dir).expanduser()
    conn_path = d / "conn.log"
    if not conn_path.exists():
        raise NetworkError(f"no conn.log in {d}")
    rows = read_zeek(conn_path)
    if not rows:
        return {"connections": 0, "talkers": [], "destinations": [], "services": []}

    talkers = Counter(r.get("id.orig_h", "-") for r in rows)
    dests = Counter(f"{r.get('id.resp_h', '-')}:{_port(r.get('service', ''), r.get('id.resp_p', ''))}"
                    for r in rows)
    services = Counter(r.get("service", "-") for r in rows)
    bytes_out = sum(int(r["orig_bytes"]) for r in rows if r.get("orig_bytes", "-").isdigit())
    bytes_in = sum(int(r["resp_bytes"]) for r in rows if r.get("resp_bytes", "-").isdigit())
    return {"connections": len(rows),
            "bytes_orig": bytes_out, "bytes_resp": bytes_in,
            "talkers": talkers.most_common(10),
            "destinations": dests.most_common(10),
            "services": services.most_common(10),
            "note": "counts only; a talker is not suspicious by volume alone"}


def _cv(intervals: list[float]) -> tuple[float, float]:
    if not intervals:
        return 0.0, 0.0
    mean = sum(intervals) / len(intervals)
    if mean == 0:
        return mean, 0.0
    var = sum((x - mean) ** 2 for x in intervals) / len(intervals)
    return mean, math.sqrt(var) / mean      # coefficient of variation


def beacons(logs_dir: str | Path, min_connections: int = 8, max_cv: float = 0.35,
            min_interval: float = 5.0) -> dict:
    """Flag regular connection patterns. High regularity + enough samples = beacon candidate."""
    d = Path(logs_dir).expanduser()
    conn_path = d / "conn.log"
    if not conn_path.exists():
        raise NetworkError(f"no conn.log in {d}")
    groups: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for r in read_zeek(conn_path):
        try:
            ts = float(r.get("ts", ""))
        except ValueError:
            continue
        key = (r.get("id.orig_h", "-"), r.get("id.resp_h", "-"),
               _port(r.get("service", ""), r.get("id.resp_p", "")))
        groups[key].append(ts)

    candidates = []
    for (src, dst, port), times in groups.items():
        if len(times) < min_connections:
            continue
        times.sort()
        intervals = [b - a for a, b in zip(times, times[1:]) if b - a >= min_interval]
        if len(intervals) < min_connections - 1:
            continue
        mean, cv = _cv(intervals)
        if cv <= max_cv:
            candidates.append({"src": src, "dst": dst, "port": port,
                               "connections": len(times), "mean_interval_s": round(mean, 2),
                               "cv": round(cv, 3),
                               "score": round((1.0 - min(cv, 1.0)) * min(len(times) / 50.0, 1.0), 3)})
    candidates.sort(key=lambda c: c["score"], reverse=True)
    return {"groups_examined": len(groups), "candidates": candidates[:20],
            "thresholds": {"min_connections": min_connections, "max_cv": max_cv,
                           "min_interval_s": min_interval},
            "note": ("Regularity is a signal, not proof: update checks and health probes look the same. "
                     "Correlate with the destination's reputation before writing a finding.")}


def dns_summary(logs_dir: str | Path, top: int = 10) -> dict:
    d = Path(logs_dir).expanduser()
    p = d / "dns.log"
    if not p.exists():
        raise NetworkError(f"no dns.log in {d}")
    rows = read_zeek(p)
    queries = Counter(r.get("query", "-") for r in rows)
    nx = Counter(r.get("rcode_name", "-") for r in rows)
    # long random-looking labels are a cheap DNS-tunnel smell
    suspicious = [q for q in queries if re.search(r"[a-z0-9]{20,}", q) or len(q) > 60]
    return {"queries": len(rows), "rcodes": nx.most_common(5),
            "top_queries": queries.most_common(top),
            "long_or_random_labels": suspicious[:10],
            "note": "length is a smell, not evidence; check the resolver's response size and volume"}
