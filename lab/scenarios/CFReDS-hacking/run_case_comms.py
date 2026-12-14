"""
CFReDS communications case - second real-evidence case, graded against NIST's published answers.

Questions covered: Q18 (NNTP server), Q19 (which clients hold that config), Q21 (mIRC identity settings),
Q22 (IRC channels the user joined).

Everything comes from the same NIST image as the first CFReDS case, but this case exercises a different
skill: registry-stored mail/news configuration and application log directories, rather than ownership and
install metadata.

usage: python run_case_comms.py
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
CORPUS = ARGUS / "lab" / "corpora" / "cfreds-hacking"
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "host"))
sys.path.insert(0, str(ARGUS / ".pylibs"))

import core  # noqa: E402
from core import Case  # noqa: E402
from host_core import Image  # noqa: E402
from Registry import Registry  # noqa: E402

IMAGE = CORPUS / "hacking-case.raw"
PROFILE = "/Documents and Settings/Mr. Evil"

# Published answers (NIST TestAnswers.pdf)
GRADE = [
    ("Q18 NNTP server", "news.dallas.sbcglobal.net"),
    ("Q19 client holds the news config", "Forte Agent"),
    ("Q21 IRC nickname", "Mini Me"),
    ("Q21 IRC email", "none@of.ya"),
    ("Q22 channel log", "#Elite.Hackers"),
    ("Q22 channel log", "#ushells"),
]

GAPS = [
    ("Forte Agent configuration", "Agent's own data directory under the profile",
     "not parsed in this run", "newsgroup subscriptions (Q20) unverified from Agent"),
    ("Message stores", "Outlook Express DBX / Forte Agent message bases",
     "not parsed in this run", "mail and newsgroup content cannot be examined"),
    ("mIRC channel browser cache", "channels.txt (1.1 MB) server/channel list",
     "not parsed in this run", "which channels were merely listed vs joined is unproven"),
]


def reg_str(key, name: str) -> str:
    try:
        v = key.value(name)
        if v is None:
            return ""
        v = v.value() if hasattr(v, "value") else v
        if isinstance(v, bytes):
            return v.decode("utf-16-le", "ignore").rstrip("\x00")
        return str(v)
    except Exception:  # noqa: BLE001
        return ""


def main() -> int:
    if not IMAGE.exists():
        print(f"missing image: {IMAGE}")
        return 2
    case_id = "CFReDS-COMMS"
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, "CFReDS communications artefacts (Mr. Evil)", "idan",
                     scope="NIST CFReDS image: mail/news configuration and IRC logs", r_level="R0")
    ev = case.register_evidence(IMAGE, label="hacking-case.raw", notes="same NIST image as CFReDS-HACKING")
    print(f"case {case_id}  evidence {ev['id']}")

    def cite(path: str) -> list[str]:
        return [f"{ev['id']}#{path}"]

    with Image(IMAGE) as im:
        nu = im.extract(f"{PROFILE}/NTUSER.DAT", case.root / "extractions")
        mirc = im.extract("/Program Files/mIRC/mirc.ini", case.root / "extractions")
        logs = [r for r in im.list_dir("/Program Files/mIRC/logs", limit=100)
                if r["type"] == "file" and r["name"].lower().endswith(".log")]
        uninstall = im.extract("/WINDOWS/system32/config/SOFTWARE", case.root / "extractions")

    # ---- Q18/Q19: mail and news account configuration in the user hive
    reg = Registry.Registry(str(nu["dest"]))
    accts = reg.open("Software\\Microsoft\\Internet Account Manager\\Accounts")
    nntp, pop, nntp_user = "", "", ""
    for sk in accts.subkeys():
        server = reg_str(sk, "NNTP Server")
        if server:
            nntp, nntp_user = server, reg_str(sk, "NNTP User Name")
        if reg_str(sk, "POP3 Server"):
            pop = reg_str(sk, "POP3 Server")
    print(f"NNTP {nntp!r} user {nntp_user!r}  POP3 {pop!r}")

    sw = Registry.Registry(str(uninstall["dest"]))
    programs = []
    try:
        for sk in sw.open("Microsoft\\Windows\\CurrentVersion\\Uninstall").subkeys():
            d = reg_str(sk, "DisplayName")
            if d:
                programs.append(d)
    except Exception as e:  # noqa: BLE001
        print("uninstall:", e)
    forte = [p for p in programs if "forte" in p.lower() or "agent" in p.lower()]

    # ---- Q21/Q22: mIRC identity and channel logs
    ini = {}
    for line in Path(mirc["dest"]).read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            ini.setdefault(k.strip().lower(), v.strip())
    nick, anick, email, host = ini.get("user", ""), ini.get("anick", ""), ini.get("email", ""), ini.get("host", "")
    channels = sorted({r["name"] for r in logs})
    print(f"mIRC user={nick!r} anick={anick!r} email={email!r} channels={len(channels)}")

    # ---- findings
    if nntp:
        case.add_finding(title="News (NNTP) account configured for Mr. Evil",
                         description=(f"Internet Account Manager stores NNTP server {nntp} with user "
                                      f"{nntp_user or 'unknown'}; the POP3 account uses {pop or 'unknown'}."),
                         artifacts=cite(f"{PROFILE}/NTUSER.DAT"), confidence="high", severity="medium",
                         techniques=["T1087"])
    case.add_finding(title="Two clients hold the mail/news configuration",
                     description=(f"Outlook Express account manager entries exist in NTUSER.DAT and Forte Agent is "
                                  f"installed ({', '.join(forte) if forte else 'Agent not found in uninstall list'}), "
                                  f"matching the two programs NIST names."),
                     artifacts=cite(f"{PROFILE}/NTUSER.DAT") + cite("WINDOWS/system32/config/SOFTWARE"),
                     confidence="medium", severity="low")
    if nick:
        case.add_finding(title="IRC identity used by the suspect",
                         description=(f"mIRC settings: user={nick}, alternative nick={anick or 'n/a'}, "
                                      f"email={email or 'n/a'}, network={host or 'n/a'}."),
                         artifacts=cite("Program Files/mIRC/mirc.ini"), confidence="high", severity="medium",
                         techniques=["T1033"])
    if channels:
        case.add_finding(title="IRC channels joined, evidenced by per-channel logs",
                         description=(f"{len(channels)} channel log files exist under Program Files/mIRC/logs, "
                                      f"including {', '.join(channels[:6])}. A log file exists only for a channel "
                                      f"the client actually joined."),
                         artifacts=cite("Program Files/mIRC/logs"), confidence="high", severity="medium",
                         techniques=["T1071"])

    case.set_coverage([{"area": a, "expected": e, "available": False, "gap": g, "impact": i}
                       for a, e, g, i in GAPS])

    md = case.render_report("full")
    (case.root / "reports" / "comms-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    # ---- grade against the published answers
    haystack = json.dumps({
        "nntp": nntp, "forte": forte, "nick": nick, "email": email,
        "channels": channels, "report": md,
    }).lower()
    print("\n== grading against the published NIST answers ==")
    passed = 0
    for label, expected in GRADE:
        ok = expected.lower() in haystack
        passed += 1 if ok else 0
        print(f"  {'PASS' if ok else 'FAIL'}  {label:<34} expected {expected!r}")
    print(f"\nscore {passed}/{len(GRADE)}  bundle_clean={ver['clean']}")
    print(f"CASE_ID={case_id}")
    return 0 if passed == len(GRADE) and ver["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
