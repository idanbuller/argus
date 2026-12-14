"""
S05 - wiper precursor: shadow copies deleted, backups destroyed, log cleared (synthetic).

Shape mirrors FOR508 anti-forensics: before encryption or a wiper runs, the attacker removes the recovery
paths - VSS shadows, the backup catalog, then the Security log.

Generates: security.csv, detections.json, telemetry.json, answer_key.json
"""

import csv
import json
import sys
from pathlib import Path

ROWS = [
    ("2026-12-12T05:20:01Z", "FILE-01", "CORP\\admin", 4688, "C:\\Windows\\System32\\vssadmin.exe",
     "C:\\Windows\\System32\\cmd.exe", "vssadmin.exe delete shadows /all /quiet"),
    ("2026-12-12T05:20:40Z", "FILE-01", "CORP\\admin", 4688, "C:\\Windows\\System32\\wbadmin.exe",
     "C:\\Windows\\System32\\cmd.exe", "wbadmin.exe delete catalog -quiet"),
    ("2026-12-12T05:21:15Z", "FILE-01", "CORP\\admin", 4688, "C:\\Windows\\System32\\bcdedit.exe",
     "C:\\Windows\\System32\\cmd.exe", "bcdedit.exe /set {default} recoveryenabled No"),
    ("2026-12-12T05:22:30Z", "FILE-01", "CORP\\admin", 4688, "C:\\Users\\Public\\sdelete64.exe",
     "C:\\Windows\\System32\\cmd.exe", "sdelete64.exe -p 3 C:\\Finance\\*.xlsx"),
    ("2026-12-12T05:23:00Z", "FILE-01", "CORP\\admin", 1102, "C:\\Windows\\System32\\wevtutil.exe",
     "", "wevtutil.exe cl Security"),
]

DETECTIONS = [
    {"title": "Shadow copies deleted (recovery inhibition)", "contains": "vssadmin",
     "technique": "T1490", "severity": "critical", "mode": "each", "limit": 2},
    {"title": "Backup catalog deleted", "contains": "wbadmin",
     "technique": "T1490", "severity": "critical", "mode": "each", "limit": 2},
    {"title": "Recovery environment disabled", "contains": "recoveryenabled",
     "technique": "T1562.001", "severity": "high", "mode": "each", "limit": 2},
    {"title": "Secure deletion tooling used on finance data", "contains": "sdelete",
     "technique": "T1485", "severity": "critical", "mode": "each", "limit": 2},
    {"title": "Security log cleared", "contains": "1102",
     "technique": "T1070.001", "severity": "critical", "mode": "each", "limit": 2},
]

ANSWER_KEY = {
    "name": "S05 Wiper precursor: VSS and backup destruction, secure deletion, log cleared",
    "scenario": "S05-wiper-vss",
    "min_recall": 0.85,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S05-1", "claim": "Shadow copies deleted with vssadmin", "match_any": ["vssadmin", "shadow copies"], "technique": "T1490"},
        {"id": "S05-2", "claim": "Backup catalog destroyed", "match_any": ["wbadmin", "backup catalog"], "technique": "T1490"},
        {"id": "S05-3", "claim": "Recovery environment disabled via bcdedit", "match_any": ["recovery environment", "bcdedit"], "technique": "T1562.001"},
        {"id": "S05-4", "claim": "Secure deletion tooling used on finance files", "match_any": ["sdelete", "secure deletion"], "technique": "T1485"},
        {"id": "S05-5", "claim": "Security log cleared", "match_any": ["log cleared", "1102"], "technique": "T1070.001"},
    ],
    "must_report_gaps": ["vss", "backup", "sysmon"],
}

TELEMETRY = {
    "present": ["Security event log export (4688/1102)"],
    "missing": ["VSS metadata", "backup server logs", "Sysmon"],
    "notes": "Security log only, and it was cleared at 05:23. Recovery points are gone by design, so the pre-deletion file content and the volume's prior state are unrecoverable - that is the scenario's point.",
}


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    with (out / "security.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeCreated", "Computer", "SubjectUserName", "EventID", "Image", "ParentImage", "Details"])
        w.writerows(ROWS)
    (out / "detections.json").write_text(json.dumps(DETECTIONS, indent=2) + "\n", encoding="utf-8")
    (out / "telemetry.json").write_text(json.dumps(TELEMETRY, indent=2) + "\n", encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S05 fixtures to {out} ({len(ROWS)} events)")


if __name__ == "__main__":
    main()
