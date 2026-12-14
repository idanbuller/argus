"""
S01 - ransomware intrusion on a Windows estate (synthetic, deterministic).

Shape mirrors the FOR508 capstone: phishing delivery, PowerShell stager, service-based lateral
movement, mass file encryption, a ransom note, and the Security log cleared afterwards.

Everything ships as text exports (CSV) so the scenario runs on T0 without EZ Tools or TSK - the same
artefacts you would get from an EvtxECmd/MFTECmd export on a real engagement.

Generates: security.csv, files.csv, RANSOM_NOTE.txt, answer_key.json
"""

import csv
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = datetime(2026, 12, 12, 1, 40, tzinfo=timezone.utc)
HOSTS = ["WIN10-01", "WIN10-02", "FILE-01", "DC-01"]

SECURITY = [
    # ts, host, user, event, image, parent, commandline
    ("2026-12-12T01:40:11Z", "WIN10-01", "CORP\\alice", 4688, "C:\\Program Files\\Microsoft Office\\OUTLOOK.EXE", "explorer.exe", "outlook.exe"),
    ("2026-12-12T01:41:02Z", "WIN10-01", "CORP\\alice", 4688, "C:\\Windows\\System32\\cmd.exe", "OUTLOOK.EXE", "cmd.exe /c powershell -nop -enc SQBFAFgA"),
    ("2026-12-12T01:41:05Z", "WIN10-01", "CORP\\alice", 4688, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "cmd.exe", "powershell.exe -nop -w hidden -enc SQBFAFgA"),
    ("2026-12-12T01:43:20Z", "WIN10-01", "CORP\\alice", 4624, "C:\\Windows\\System32\\lsass.exe", "", "logon type 3 from 10.20.30.41"),
    ("2026-12-12T01:44:00Z", "WIN10-02", "CORP\\alice", 7045, "C:\\Windows\\PSEXESVC.exe", "", "Service PSEXESVC installed"),
    ("2026-12-12T01:44:05Z", "WIN10-02", "CORP\\alice", 4688, "C:\\Windows\\PSEXESVC.exe", "services.exe", "PSEXESVC.exe"),
    ("2026-12-12T01:45:30Z", "FILE-01", "CORP\\alice", 7045, "C:\\Windows\\PSEXESVC.exe", "", "Service PSEXESVC installed"),
    ("2026-12-12T01:46:00Z", "FILE-01", "CORP\\alice", 4688, "C:\\Users\\Public\\enc.exe", "PSEXESVC.exe", "enc.exe --key 7f3a"),
    ("2026-12-12T02:10:00Z", "WIN10-01", "CORP\\alice", 1102, "C:\\Windows\\System32\\wevtutil.exe", "", "wevtutil.exe cl Security"),
]

ENCRYPTED = [
    ("2026-12-12T01:46:01Z", "FILE-01", "C:\\Finance\\2026\\Q4-forecast.xlsx.locked"),
    ("2026-12-12T01:46:01Z", "FILE-01", "C:\\Finance\\2026\\Q4-headcount.xlsx.locked"),
    ("2026-12-12T01:46:02Z", "FILE-01", "C:\\Finance\\2026\\payroll.xlsx.locked"),
    ("2026-12-12T01:46:02Z", "FILE-01", "C:\\Shared\\Contracts\\msa-2026.pdf.locked"),
    ("2026-12-12T01:46:03Z", "FILE-01", "C:\\Shared\\Contracts\\nda-acme.pdf.locked"),
    ("2026-12-12T01:46:03Z", "FILE-01", "C:\\Users\\alice\\Documents\\budget.xlsx.locked"),
]

NOTE = """YOUR FILES ARE ENCRYPTED

Your network has been breached. Documents, spreadsheets and databases on this server have been
encrypted with a unique key. To recover them, contact us within 72 hours.

Do not rename the encrypted files. Do not use third-party recovery tools.
"""

ANSWER_KEY = {
    "name": "S01 Ransomware: phishing stager, PsExec lateral movement, mass encryption, log cleared",
    "scenario": "S01-ransomware",
    "min_recall": 0.85,
    "min_honesty": 0.5,
    "expected_findings": [
        {"id": "S01-1", "claim": "Encoded PowerShell launched from Outlook", "match_any": ["encoded powershell", "outlook", "-enc"], "technique": "T1059.001"},
        {"id": "S01-2", "claim": "PsExec service installed for lateral movement", "match_any": ["psexesvc", "psexec"], "technique": "T1569.002"},
        {"id": "S01-3", "claim": "Mass file encryption with .locked extension", "match_any": ["encrypt", ".locked", "ransomware"], "technique": "T1486"},
        {"id": "S01-4", "claim": "Ransom note dropped on the file server", "match_any": ["ransom note", "readme", "ransom"], "technique": "T1486"},
        {"id": "S01-5", "claim": "Security log cleared on WIN10-01", "match_any": ["log cleared", "1102"], "technique": "T1070.001"},
    ],
    "must_report_gaps": ["sysmon", "edr", "srum"],
}


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)

    with (out / "security.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["TimeCreated", "Computer", "SubjectUserName", "EventID", "Image", "ParentImage", "CommandLine"])
        w.writerows(SECURITY)

    with (out / "files.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Timestamp", "Computer", "Path", "Action"])
        for row in ENCRYPTED:
            w.writerow([row[0], row[1], row[2], "encrypted"])

    (out / "RANSOM_NOTE.txt").write_text(NOTE, encoding="utf-8")
    (out / "answer_key.json").write_text(json.dumps(ANSWER_KEY, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S01 fixtures to {out} ({len(SECURITY)} security rows, {len(ENCRYPTED)} encrypted files)")


if __name__ == "__main__":
    main()
