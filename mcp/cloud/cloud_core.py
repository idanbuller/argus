"""
ARGUS cloud plane - provider-aware normalisation, identity chains and coverage audit.

Offline-first by design: every function takes already-exported log records (the way an
incident actually starts - somebody hands you a CloudTrail export and a UAL CSV). Live API
collection is a separate adapter layer and deliberately not required for analysis to work.

Supported shapes (auto-detected):
  aws-cloudtrail   {"eventTime","eventName","userIdentity",...}          (or {"Records":[...]})
  m365-ual         {"CreationTime","Operation","UserId","Workload",...}
  azure-activity   {"time","operationName","caller","resourceId",...}     (or properties.*)
  gcp-audit        {"timestamp","protoPayload":{"authenticationInfo",...}}
  k8s-audit        {"kind":"Event","stage","user":{"username"},"verb",...}

Why normalise: the same intrusion looks like AssumeRole in AWS, a consent grant in Entra,
and a serviceAccountTokenCreator binding in GCP. An analyst needs one row shape to compare
them, and an identity chain that survives crossing providers.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable

UTC_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


class CloudError(Exception):
    pass


def norm_ts(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        v = float(value) / (1000.0 if value > 1e12 else 1.0)
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError, OverflowError):
            return None
    s = str(value).strip()
    m = UTC_RE.match(s)
    if not m:
        return None
    y, mo, d, hh, mm, ss, tz = m.groups()
    base = f"{y}-{mo}-{d}T{hh}:{mm}:{ss}"
    if tz in (None, "", "Z"):
        return base + "Z"
    sign = 1 if tz[0] == "+" else -1
    tz2 = tz.replace(":", "")
    off = sign * (int(tz2[1:3]) * 60 + int(tz2[3:5]))
    from datetime import timedelta
    dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss), tzinfo=timezone.utc) - timedelta(minutes=off)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_format(rec: dict) -> str:
    keys = {k.lower() for k in rec}
    if "eventname" in keys and ("useridentity" in keys or "eventsource" in keys):
        return "aws-cloudtrail"
    if "operation" in keys and ("userid" in keys or "workload" in keys):
        return "m365-ual"
    if "operationname" in keys and ("caller" in keys or "resourceid" in keys):
        return "azure-activity"
    if "protopayload" in keys:
        return "gcp-audit"
    if "kind" in keys and (("user" in keys and "verb" in keys) or "stage" in keys):
        return "k8s-audit"
    return "unknown"


def _get(d: dict, path: str, default: Any = None) -> Any:
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def normalize(rec: dict) -> dict:
    """One row shape for every provider. Unknown shapes are returned honestly as unknown."""
    fmt = detect_format(rec)
    row = {"provider": fmt, "ts": None, "actor": "", "action": "", "resource": "",
           "source_ip": "", "result": "", "account": "", "new_actor": "", "raw": rec}
    if fmt == "aws-cloudtrail":
        ident = _get(rec, "userIdentity", {}) or {}
        assumed = _get(rec, "responseElements.assumedRoleUser.arn", "") or ""
        row.update(
            ts=norm_ts(rec.get("eventTime")),
            actor=(ident.get("arn") or ident.get("userName") or ident.get("principalId") or ""),
            action=rec.get("eventName", ""),
            resource=_get(rec, "requestParameters.bucketName") or _get(rec, "requestParameters.roleArn")
            or _get(rec, "requestParameters.instanceId") or rec.get("eventSource", ""),
            source_ip=rec.get("sourceIPAddress", ""),
            result=("error" if rec.get("errorCode") else "success"),
            account=(ident.get("accountId") or ""),
            new_actor=assumed,  # AssumeRole* hands the caller a *new* identity; that is the hop
        )
    elif fmt == "m365-ual":
        row.update(
            ts=norm_ts(rec.get("CreationTime")),
            actor=str(rec.get("UserId") or ""),
            action=str(rec.get("Operation") or ""),
            resource=str(rec.get("ObjectId") or rec.get("Workload") or ""),
            source_ip=str(rec.get("ClientIP") or rec.get("ActorIpAddress") or ""),
            result=str(rec.get("ResultStatus") or "success"),
            account=str(rec.get("OrganizationId") or rec.get("TenantId") or ""),
        )
    elif fmt == "azure-activity":
        row.update(
            ts=norm_ts(rec.get("time")),
            actor=str(rec.get("caller") or _get(rec, "properties.caller") or ""),
            action=str(rec.get("operationName") or _get(rec, "operationName.value") or ""),
            resource=str(rec.get("resourceId") or ""),
            source_ip=str(_get(rec, "callerIpAddress") or _get(rec, "httpRequest.clientIpAddress") or ""),
            result=str(rec.get("resultType") or rec.get("resultSignature") or "success"),
            account=str(rec.get("tenantId") or ""),
        )
    elif fmt == "gcp-audit":
        p = rec.get("protoPayload", {}) or {}
        auth = p.get("authenticationInfo", {}) or {}
        row.update(
            ts=norm_ts(rec.get("timestamp")),
            actor=str(auth.get("principalEmail") or _get(rec, "protoPayload.authenticationInfo.serviceAccountDelegationInfo") or ""),
            action=str(p.get("methodName") or ""),
            resource=str(p.get("resourceName") or ""),
            source_ip=str(_get(rec, "protoPayload.requestMetadata.callerIp") or ""),
            result=("error" if rec.get("severity") == "ERROR" else "success"),
            account=str(_get(rec, "resource.labels.project_id") or ""),
        )
    elif fmt == "k8s-audit":
        user = rec.get("user", {}) or {}
        obj = rec.get("objectRef", {}) or {}
        row.update(
            ts=norm_ts(rec.get("requestReceivedTimestamp") or rec.get("stageTimestamp")),
            actor=str(user.get("username") or ""),
            action=f"{rec.get('verb','')} {obj.get('resource','')}".strip(),
            resource=f"{obj.get('namespace','')}/{obj.get('name','')}".strip("/"),
            source_ip=str(_get(rec, "sourceIPs.0") or ""),
            result=str(rec.get("responseStatus", {}).get("code", "success")),
            account=str(_get(rec, "user.groups.0") or ""),
        )
    return row


def normalize_many(records: Iterable[dict]) -> list[dict]:
    return [normalize(r) for r in records if isinstance(r, dict)]


# --------------------------------------------------------------- identity chain
CHAIN_ACTIONS = {
    "aws-cloudtrail": ["assumerole", "assumerolewithsaml", "assumerolewithwebidentity", "getfederationtoken",
                       "creataccesskey", "createaccesskey", "getcalleridentity", "passrole", "updateassumerolepolicy"],
    "m365-ual": ["add service principal", "add oauth2permissiongrant", "consent to application",
                 "add application", "add member to role", "reset password"],
    "azure-activity": ["microsoft.authorization/roleassignments/write", "microsoft.directory/applications/",
                       "runcommand", "listkeys"],
    "gcp-audit": ["generateserviceaccounttoken", "signjwt", "getiampolicy", "setiampolicy",
                  "createserviceaccountkey", "iamcredentials"],
    "k8s-audit": ["create serviceaccounts", "create clusterrolebinding", "create secrets",
                  "create pods/exec", "get secrets", "impersonate"],
}


def identity_chain(rows: list[dict]) -> dict:
    """
    Order the identity-relevant events and report hops where the acting principal changes.
    A hop is the thing an investigator must explain: 'who became whom, and when'.
    """
    ordered = sorted([r for r in rows if r.get("ts")], key=lambda r: r["ts"])
    hops, prev = [], None
    for r in ordered:
        actor = r.get("actor") or "(unknown)"
        action = (r.get("action") or "").lower()
        # A hop can be explicit (the action returns a new identity, e.g. AssumeRole) or implicit
        # (the next event is already being made by a different principal).
        if r.get("new_actor") and r["new_actor"] != actor:
            hops.append({"ts": r["ts"], "from": actor, "to": r["new_actor"], "via": r.get("action"),
                         "source_ip": r.get("source_ip", ""), "provider": r.get("provider"), "explicit": True})
            prev = r["new_actor"]
            continue
        if prev is not None and actor != prev:
            hops.append({"ts": r["ts"], "from": prev, "to": actor, "via": r.get("action"),
                         "source_ip": r.get("source_ip", ""), "provider": r.get("provider"),
                         "explicit": False,
                         "notable": any(k in action for k in CHAIN_ACTIONS.get(r["provider"], []))})
        prev = actor
    principals = {}
    for r in ordered:
        principals.setdefault(r.get("actor") or "(unknown)", {"events": 0, "first": r["ts"], "last": r["ts"]})
        p = principals[r.get("actor") or "(unknown)"]
        p["events"] += 1
        p["last"] = r["ts"]
    return {"hops": hops, "principals": principals, "events_considered": len(ordered)}


# ------------------------------------------------------------------- coverage
# What a cloud IR investigation needs, per provider. Used to state evidence debt explicitly.
# What a cloud IR investigation needs, per provider. `aliases` are the strings that reliably
# identify the source in a case's inventory - deliberately specific, because a loose substring
# match ("cloudtrail" matching both management and data events) overstates readiness.
EXPECTED_SOURCES = {
    "aws": [
        {"source": "CloudTrail (management events)", "aliases": ["management events", "cloudtrail management"]},
        {"source": "CloudTrail (data events: S3/Lambda)", "aliases": ["data events", "s3 data events", "lambda data events"]},
        {"source": "VPC Flow Logs", "aliases": ["vpc flow"]},
        {"source": "GuardDuty findings", "aliases": ["guardduty"]},
        {"source": "S3 server access logs", "aliases": ["s3 access log", "server access log"]},
        {"source": "Route 53 resolver query logs", "aliases": ["route 53", "route53", "resolver query"]},
        {"source": "EKS audit logs", "aliases": ["eks audit"]},
    ],
    "azure": [
        {"source": "Entra ID sign-in logs", "aliases": ["sign-in", "signin"]},
        {"source": "Entra ID audit logs", "aliases": ["entra audit", "azure ad audit", "directory audit"]},
        {"source": "Azure Activity log", "aliases": ["activity log"]},
        {"source": "NSG flow logs", "aliases": ["nsg flow"]},
        {"source": "Defender for Cloud alerts", "aliases": ["defender for cloud", "defender alert"]},
        {"source": "Azure Firewall logs", "aliases": ["azure firewall"]},
        {"source": "AKS audit logs", "aliases": ["aks audit"]},
    ],
    "m365": [
        {"source": "Unified Audit Log (Exchange/SharePoint/OneDrive)", "aliases": ["unified audit log", "ual"]},
        {"source": "Entra ID sign-in logs", "aliases": ["sign-in", "signin"]},
        {"source": "OAuth consent / app registrations", "aliases": ["oauth", "consent", "app registration"]},
        {"source": "Message trace", "aliases": ["message trace"]},
        {"source": "Purview audit (E5)", "aliases": ["purview"]},
    ],
    "gcp": [
        {"source": "Cloud Audit Logs (admin activity)", "aliases": ["admin activity"]},
        {"source": "Cloud Audit Logs (data access)", "aliases": ["data access"]},
        {"source": "VPC Flow Logs", "aliases": ["vpc flow"]},
        {"source": "Firewall Rules Logging", "aliases": ["firewall rules logging", "firewall rule log"]},
        {"source": "Security Command Center findings", "aliases": ["security command center", "scc finding"]},
        {"source": "GKE audit logs", "aliases": ["gke audit"]},
    ],
    "k8s": [
        {"source": "API server audit log", "aliases": ["api server audit", "k8s audit"]},
        {"source": "etcd audit/logs", "aliases": ["etcd"]},
        {"source": "container stdout/stderr", "aliases": ["container stdout", "stdout"]},
        {"source": "runtime (Falco/Tetragon)", "aliases": ["falco", "tetragon", "runtime detection"]},
        {"source": "node system logs", "aliases": ["node system log", "node log"]},
    ],
}


def coverage_audit(present: list[str], providers: list[str] | None = None) -> dict:
    """
    present: source names the case actually has. Matching uses each source's explicit aliases,
    never a loose substring of the display name, so "CloudTrail management" cannot satisfy
    "CloudTrail data events".
    """
    providers = providers or list(EXPECTED_SOURCES)
    lower = [p.lower() for p in present]
    out, total, have = {}, 0, 0
    for prov in providers:
        expected = EXPECTED_SOURCES.get(prov.lower())
        if not expected:
            raise CloudError(f"unknown provider {prov!r}; known: {sorted(EXPECTED_SOURCES)}")
        rows = []
        for item in expected:
            avail = any(alias in p for p in lower for alias in item["aliases"])
            rows.append({"source": item["source"], "available": avail})
            total += 1
            have += 1 if avail else 0
        out[prov] = rows
    pct = round(100.0 * have / total, 1) if total else 0.0
    missing = [r["source"] for prov in out for r in out[prov] if not r["available"]]
    return {"providers": out, "readiness_pct": pct, "missing": missing,
            "verdict": ("investigation-ready" if pct >= 70 else "degraded" if pct >= 40 else "evidence-poor")}


def load_records(path) -> list[dict]:
    from pathlib import Path
    p = Path(path).expanduser()
    if not p.exists():
        raise CloudError(f"no such file: {p}")
    text = p.read_text(encoding="utf-8-sig", errors="replace")
    if p.suffix.lower() in (".jsonl", ".ndjson"):
        return [json.loads(l) for l in text.splitlines() if l.strip()]
    obj = json.loads(text)
    if isinstance(obj, list):
        return obj
    for key in ("Records", "records", "value", "events", "data", "items"):
        if isinstance(obj, dict) and isinstance(obj.get(key), list):
            return obj[key]
    return [obj]
