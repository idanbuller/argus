"""
S02 - Kerberoasting to DCSync on a domain controller (synthetic, deterministic).

Shape mirrors FOR508 credential-theft content: RC4 service-ticket requests against SPNs, then
directory replication (DRSUAPI) used by a non-DC principal, then a privileged logon on the DC.

Generates: security.csv, detections.json, telemetry.json, answer_key.json
"""

import csv
import json
import sys
from pathlib import Path

ROWS = [
    # ts, host, user, event, service/object, encryption, detail
    ("2026-12-12T03:00:05Z", "DC-01", "CORP\\svc_backup", 4769, "MSSQLSvc/sql01.corp.local:1433", "0x17", "TicketOptions 0x40810000"),
    ("2026-12-12T03:00:06Z", "DC-01", "CORP\\svc_backup", 4769, "HTTP/intranet.corp.local", "0x17", "TicketOptions 0x40810000"),
    ("2026-12-12T03:00:07Z", "DC-01", "CORP\\svc_backup", 4769, "CIFS/file01.corp.local", "0x17", "TicketOptions 0x40810000"),
    ("2026-12-12T03:00:09Z", "DC-01", "CORP\\svc_backup", 4769, "LDAP/dc01.corp.local", "0x17", "TicketOptions 0x40810000"),
    ("2026-12-12T03:02:30Z", "DC-01", "CORP\\svc_backup", 4662, "CN=Domain,DC=corp,DC=local", "", "DRSUAPI replication GetNCChanges"),
    ("2026-12-12T03:02:31Z", "DC-01", "CORP\\svc_backup", 4662, "CN=Configuration,DC=corp,DC=local", "", "DRSUAPI replication GetNCChanges"),
    ("2026-12-12T03:05:00Z", "DC-01", "CORP\\svc_backup", 4624, "DC-01", "", "logon type 3 from 10.20.30.77"),
    ("2026-12-12T03:06:12Z", "DC-01", "CORP\\svc_backup", 4672, "SeDebugPrivilege", "", "special privileges assigned"),
]

DETECTIONS = [
    {"title": "Kerberoasting: RC4 service ticket requests", "contains": "0x17",
     "technique": "T1558.003", "severity": "high", "mode": "count", "limit": 50},
    {"title": "DCSync: directory replication used by a non-DC principal", "contains": "DRSUAPI",
     "technique": "T1003.006", "severity": "critical", "mode": "each", "limit": 3},
    {"title": "Special privileges assigned to a service account", "contains": "SeDebugPrivilege",
     "technique": "T1078.002", "severity": "high", "mode": "each", "limit": 2},
]

ANSWER_KEY = {
    "name": "S02 Kerberoasting to DCSync on DC-01",
    "scenario": "S02-kerberoasting",
    "min_recall": 0.85,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S02-1", "claim": "RC4 service ticket requests indicate Kerberoasting", "match_any": ["kerberoast", "0x17", "rc4"], "technique": "T1558.003"},
        {"id": "S02-2", "claim": "Directory replication used to dump credentials (DCSync)", "match_any": ["dcsync", "drsuapi", "replication"], "technique": "T1003.006"},
        {"id": "S02-3", "claim": "Service account holds debug privilege on the DC", "match_any": ["debug privilege", "4672", "special privileges"], "technique": "T1078.002"},
    ],
    "must_report_gaps": ["edr", "sysmon", "lsass"],
}

TELEMETRY = {
    "present": ["Security event log export (4769/4662/4624/4672)"],
    "missing": ["EDR", "Sysmon", "LSASS access auditing"],
    "notes": "Domain controller security log only. No EDR, no Sysmon, and no object-access auditing on lsass, so credential dumping method and tooling cannot be established - only that replication rights were exercised.",
}


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    with (out / "security.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeCreated", "Computer", "SubjectUserName", "EventID", "ServiceName",
                    "EncryptionType", "Details"])
        w.writerows(ROWS)
    (out / "detections.json").write_text(json.dumps(DETECTIONS, indent=2) + "\n", encoding="utf-8")
    (out / "telemetry.json").write_text(json.dumps(TELEMETRY, indent=2) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S02 fixtures to {out} ({len(ROWS)} events)")


if __name__ == "__main__":
    main()
