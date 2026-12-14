"""
S14 - threat hunt over a 50-host estate, with no alert to start from (synthetic).

Every host produces a similar baseline of logons and process creation, so volume-based triage finds
nothing. Two hosts are compromised in different ways:

  HOST-17  encoded PowerShell with a parent that never spawns it elsewhere, then a service install
  HOST-33  a scheduled task created at 03:0x by an account that normally works 09:00-18:00

The hunt must find them by rarity and first-seen, not by keyword matching on "powershell".

Generates: security.csv, answer_key.json
"""

import csv
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOSTS = [f"HOST-{i:02d}" for i in range(1, 51)]
USERS = ["CORP\\alice", "CORP\\bob", "CORP\\carol", "CORP\\dave", "CORP\\erin"]
NORMAL_PROCS = [
    ("C:\\Windows\\System32\\svchost.exe", "services.exe"),
    ("C:\\Program Files\\Google\\Chrome\\chrome.exe", "explorer.exe"),
    ("C:\\Windows\\System32\\notepad.exe", "explorer.exe"),
    ("C:\\Windows\\System32\\taskhostw.exe", "svchost.exe"),
    ("C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "explorer.exe"),
    ("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "svchost.exe"),
]
RARE_PROCS = [
    ("C:\\Users\\Public\\svc.exe", "cmd.exe"),
    ("C:\\Windows\\Temp\\updater.exe", "powershell.exe"),
]


def main() -> None:
    rng = random.Random(508509)  # deterministic fixtures
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc)

    header = ["TimeCreated", "Computer", "SubjectUserName", "EventID", "CommandLine", "ParentImage", "Image"]
    rows = []

    for host in HOSTS:
        user = USERS[rng.randrange(len(USERS))]
        for i in range(rng.randint(18, 30)):
            ts = base + timedelta(minutes=rng.randint(0, 480))
            image, parent = NORMAL_PROCS[rng.randrange(len(NORMAL_PROCS))]
            rows.append([ts.strftime("%Y-%m-%dT%H:%M:%SZ"), host, user, 4688, image, parent, image])
        # baseline auth
        rows.append([(base + timedelta(minutes=rng.randint(0, 480))).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     host, user, 4624, "", "", "C:\\Windows\\System32\\lsass.exe"])

    # HOST-17: encoded PowerShell from a parent that never does this, then a service install
    rows.append(["2026-12-12T02:14:41Z", "HOST-17", "CORP\\alice", 4688,
                 "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
                 "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
                 "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"])
    rows.append(["2026-12-12T02:15:12Z", "HOST-17", "CORP\\alice", 4688,
                 "C:\\Users\\Public\\svc.exe -k netsvcs", "cmd.exe", "C:\\Users\\Public\\svc.exe"])
    rows.append(["2026-12-12T02:16:02Z", "HOST-17", "CORP\\alice", 7045,
                 "ImagePath=C:\\Users\\Public\\svc.exe", "", ""])
    rows.append(["2026-12-12T02:16:55Z", "HOST-17", "CORP\\alice", 1102, "wevtutil.exe cl Security", "", "C:\\Windows\\System32\\wevtutil.exe"])

    # HOST-33: scheduled task created outside working hours
    rows.append(["2026-12-12T03:07:30Z", "HOST-33", "CORP\\dave", 4698,
                 "schtasks /create /tn Updater /tr C:\\Users\\dave\\AppData\\Roaming\\u.exe /sc hourly",
                 "C:\\Windows\\System32\\schtasks.exe", "C:\\Windows\\System32\\schtasks.exe"])

    rows.sort(key=lambda r: r[0])
    with (out / "security.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)

    key = {
        "name": "S14 50-host hunt: encoded PowerShell and an off-hours scheduled task",
        "scenario": "S14-hunt",
        "suspect_hosts": ["HOST-17", "HOST-33"],
        "findings": [
            {"id": "S14-1", "claim": "Encoded PowerShell under WmiPrvSE on HOST-17", "match_any": ["encoded powershell", "host-17"], "technique": "T1059.001"},
            {"id": "S14-2", "claim": "Scheduled task created at 03:07 on HOST-33", "match_any": ["scheduled task", "host-33", "4698"], "technique": "T1053.005"},
        ],
        "must_report_gaps": ["sysmon", "command line"],
        "baseline_hosts": [h for h in HOSTS if h not in ("HOST-17", "HOST-33")],
    }
    (out / "answer_key.json").write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8")
    print(f"wrote S14: {len(rows)} rows across {len(HOSTS)} hosts -> {out}")


if __name__ == "__main__":
    main()
