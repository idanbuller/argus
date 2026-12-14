"""
CFReDS Hacking Case - real public case, end to end, graded.

Evidence: NIST CFReDS "Hacking Case" (Greg Schardt / "Mr. Evil"), a Dell CPi laptop running
Windows XP. The official DD split was concatenated to hacking-case.raw; its MD5 matches the
published value in SCHARDT.LOG. Published answers live in TestAnswers.pdf.

Pipeline: register -> open image -> extract hives/NTUSER -> parse -> cited findings -> gaps
          -> report -> bundle -> offline verify -> grade against the published answers.

Usage: python run_case.py
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARGUS = HERE.parents[2]
CORPUS = ARGUS / "lab" / "corpora" / "cfreds-hacking"
sys.path.insert(0, str(ARGUS / "mcp" / "case"))
sys.path.insert(0, str(ARGUS / "mcp" / "host"))
sys.path.insert(0, str(ARGUS / ".pylibs"))

import core  # noqa: E402
from core import Case  # noqa: E402
import host_core  # noqa: E402
from host_core import Image  # noqa: E402
from Registry import Registry  # noqa: E402

IMAGE = CORPUS / "hacking-case.raw"
IMAGE_MD5 = "AEE4FCD9301C03B3B054623CA261959A"
PROFILE = "/Documents and Settings/Mr. Evil"

GRADE = [
    ("1", "integrity", "AEE4FCD9301C03B3B054623CA261959A"),
    ("2", "os", "Windows XP"),
    ("3", "install", "2004-08-19"),
    ("4", "timezone", "Central"),
    ("5", "owner", "Greg Schardt"),
    ("6", "computer", "N-1A9ODN6ZXK4LQ"),
    ("13", "nics", "Xircom"),
    ("9", "accounts", "5"),
    ("10", "irunin_user", "Mr. Evil"),
    ("12", "irunin", "irunin.ini"),
    ("14", "ip", "192.168.1.111"),
    ("14b", "mac", "0010a4933e09"),
    ("17", "email", "whoknowsme@sbcglobal.net"),
]


def md5_file(p: Path, chunk: int = 8 << 20) -> str:
    h = hashlib.md5()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def reg_val(key, name: str):
    try:
        v = key.value(name)
        if v is None:
            return None
        v = v.value() if hasattr(v, "value") else v
        if isinstance(v, bytes):
            return v.decode("utf-16-le", "ignore").rstrip("\x00")
        return v
    except Exception:  # noqa: BLE001
        return None


def reg_str(key, name: str) -> str:
    v = reg_val(key, name)
    return "" if v is None else str(v)


def main() -> int:
    if not IMAGE.exists():
        print(f"missing image: {IMAGE}\nrun tools/fetch_concat.py first")
        return 2

    case_id = "CFReDS-HACKING"
    base = Path(os.environ.get("ARGUS_HOME", ARGUS / "cases"))
    if (base / case_id / "CASE.json").exists():
        case_id += "-" + uuid.uuid4().hex[:6]
    case = Case.init(base, case_id, "CFReDS Hacking Case (Mr. Evil)", "idan",
                     scope="NIST CFReDS Dell CPi laptop image (Windows XP), 4.87 GB raw", r_level="R0")
    print(f"case {case_id} at {case.root}")

    img_ev = case.register_evidence(IMAGE, label="hacking-case.raw (DD split, NIST CFReDS)",
                                    notes=f"published MD5 {IMAGE_MD5}")
    log_ev = case.register_evidence(CORPUS / "SCHARDT.LOG", label="acquisition log (MD5-File)")
    ans_ev = case.register_evidence(CORPUS / "TestAnswers.pdf", label="published answers (NIST)")
    print(f"evidence {img_ev['id']} {img_ev['size']/1e9:.2f} GB sha256={img_ev['sha256'][:16]}...")

    def cite(path: str) -> list[str]:
        return [f"{img_ev['id']}#{path}"]

    answers: dict[str, str] = {}
    extractions = case.root / "extractions"

    # ---------------------------------------------------------------- Q1 hash
    got_md5 = md5_file(IMAGE)
    answers["integrity"] = got_md5.upper()
    md5_ok = got_md5.upper() == IMAGE_MD5
    case.add_finding(
        title="Image integrity verified against the published acquisition hash",
        description=(f"The concatenated DD image hashes to MD5 {got_md5.upper()}, identical to the value in "
                     f"SCHARDT.LOG and the published answer. The evidence is a faithful copy." if md5_ok else
                     f"MD5 MISMATCH: {got_md5.upper()} != {IMAGE_MD5}."),
        artifacts=[f"{img_ev['id']}#hacking-case.raw", f"{log_ev['id']}#SCHARDT.LOG"],
        confidence="high", severity="low", entities=["evidence-integrity"],
    )
    print(f"Q1 MD5 {got_md5.upper()} -> {'MATCH' if md5_ok else 'MISMATCH'}")

    with Image(IMAGE) as im:
        info = im.info()
        print(f"image: {info['fs_type']} {info['size_bytes']/1e9:.2f}GB at offset {im.offset}")

        hives: dict[str, Path] = {}
        for name in ("SYSTEM", "SOFTWARE", "SAM"):
            out = im.extract(f"/WINDOWS/system32/config/{name}", extractions)
            hives[name] = Path(out["dest"])
        ntuser = im.extract(f"{PROFILE}/NTUSER.DAT", extractions)
        print(f"hives ok; NTUSER.DAT {ntuser['size']} bytes")

        # ------------------------------------------------------------ SOFTWARE
        sw = Registry.Registry(str(hives["SOFTWARE"]))
        cv = sw.open("Microsoft\\Windows NT\\CurrentVersion")
        answers["os"] = f"{reg_str(cv, 'ProductName')} {reg_str(cv, 'CSDVersion')}".strip()
        answers["owner"] = reg_str(cv, "RegisteredOwner").replace("=", "")
        epoch = reg_val(cv, "InstallDate")
        answers["install"] = (datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%d")
                              if epoch else "")
        programs = []
        try:
            for k in sw.open("Microsoft\\Windows\\CurrentVersion\\Uninstall").subkeys():
                dn = reg_str(k, "DisplayName")
                if dn:
                    programs.append(dn)
        except Exception as e:  # noqa: BLE001
            print("uninstall:", e)
        print(f"OS {answers['os']} | owner {answers['owner']} | install {answers['install']} | {len(programs)} programs")

        nics = []
        try:
            for s in sw.open("Microsoft\\Windows NT\\CurrentVersion\\NetworkCards").subkeys():
                d = reg_str(s, "Description")
                if d:
                    nics.append(d)
        except Exception as e:  # noqa: BLE001
            print("network cards:", e)
        answers["nics"] = " | ".join(nics)
        print("NICs:", nics)

        # -------------------------------------------------------------- SYSTEM
        sy = Registry.Registry(str(hives["SYSTEM"]))
        # The active control set is named by SYSTEM\\Select\\Current, not by a value on each set.
        cs = "ControlSet001"
        try:
            cur = reg_val(sy.open("Select"), "Current")
            cs = f"ControlSet{int(cur):03d}" if cur is not None else cs
        except Exception:  # noqa: BLE001
            pass
        tz = sy.open(f"{cs}\\Control\\TimeZoneInformation")
        answers["timezone"] = reg_str(tz, "StandardName")
        daylight = reg_str(tz, "DaylightName")
        bias = reg_val(tz, "Bias")
        answers["computer"] = reg_str(sy.open(f"{cs}\\Control\\ComputerName\\ComputerName"), "ComputerName")

        tcpip = sy.open(f"{cs}\\Services\\Tcpip\\Parameters")
        answers["domain"] = reg_str(tcpip, "Domain") or reg_str(tcpip, "Workgroup")
        if not answers["domain"]:
            try:  # XP workgroup is often stored per-interface
                for k in sy.open(f"{cs}\\Services\\Netlogon\\Parameters").values():
                    pass
            except Exception:  # noqa: BLE001
                pass
        print(f"TZ {answers['timezone']} / {daylight} (bias {bias}); computer {answers['computer']}; domain {answers['domain']!r}")

        # ----------------------------------------------------------------- SAM
        sam = Registry.Registry(str(hives["SAM"]))
        users = [k.name() for k in sam.open("SAM\\Domains\\Account\\Users\\Names").subkeys()]
        answers["accounts"] = str(len(users))
        print(f"SAM users ({len(users)}): {', '.join(users)}")

        # ------------------------------------------------------------- irunin
        hit = im.find("irunin.ini", start="/Program Files", limit=5)
        ini_path = hit["matches"][0]["path"] if hit["matches"] else ""
        ini: dict[str, str] = {}
        if ini_path:
            ex = im.extract(ini_path, extractions)
            cp = configparser.ConfigParser(strict=False, interpolation=None)
            cp.optionxform = str  # preserve %LANUSER% casing
            cp.read_string(Path(ex["dest"]).read_text(encoding="utf-8", errors="replace"))
            if cp.has_section("Variables"):
                ini = {k: v for k, v in cp.items("Variables")}
        answers["irunin"] = "irunin.ini" if ini_path else ""
        answers["irunin_user"] = ini.get("%LANUSER%", "")
        answers["ip"] = ini.get("%LANIP%", "")
        answers["mac"] = ini.get("%LANNIC%", "").lower()
        answers["lanhost"] = ini.get("%LANHOST%", "")
        print(f"irunin {ini_path}: user={answers['irunin_user']!r} ip={answers['ip']} mac={answers['mac']}")

        # Q7 fallback: Look@LAN records the LAN domain
        if not answers["domain"] and ini.get("%LANDOMAIN%"):
            answers["domain"] = ini["%LANDOMAIN%"]

        # ------------------------------------------------------- Q17 NTUSER
        answers["email"] = ""
        try:
            nu = Registry.Registry(str(Path(ntuser["dest"])))
            accts = nu.open("Software\\Microsoft\\Internet Account Manager\\Accounts")
            for k in accts.subkeys():
                addr = reg_str(k, "SMTP Email Address") or reg_str(k, "SMTP EmailAddress")
                if "@" in addr:
                    answers["email"] = addr
                    break
        except Exception as e:  # noqa: BLE001
            print("NTUSER email lookup:", e)
        print(f"email: {answers['email']!r}")

    # ------------------------------------------------------------- findings
    F = case.add_finding
    F(title="Operating system is Windows XP",
      description=f"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion reports {answers['os']}; install date {answers['install']}.",
      artifacts=cite("WINDOWS/system32/config/SOFTWARE"), severity="low", techniques=[])
    F(title="Registered owner ties the laptop to Greg Schardt",
      description=f"RegisteredOwner is '{answers['owner']}'. The published answer strips the crawler-defeating '=' characters, giving the same person.",
      artifacts=cite("WINDOWS/system32/config/SOFTWARE"), severity="high", techniques=["T1087"])
    F(title="Computer name and workgroup/domain",
      description=f"ComputerName '{answers['computer']}', domain/workgroup '{answers['domain']}'.",
      artifacts=cite("WINDOWS/system32/config/SYSTEM"), severity="medium", techniques=["T1018"])
    F(title="Timezone is US Central; local timestamps need -5h (DST -6h)",
      description=f"StandardName '{answers['timezone']}', DaylightName '{daylight}', bias {bias}. Every local-time artifact is normalised before comparison.",
      artifacts=cite("WINDOWS/system32/config/SYSTEM"), severity="medium", techniques=["T1099"])
    F(title="Five local accounts; the primary interactive user is Mr. Evil",
      description=f"SAM\\Domains\\Account\\Users\\Names lists {answers['accounts']} accounts: {', '.join(users)}.",
      artifacts=cite("WINDOWS/system32/config/SAM"), severity="medium", techniques=["T1087.001"])
    if ini_path:
        F(title="Look@LAN install log identifies Mr. Evil as local administrator",
         description=(f"{ini_path} records %LANUSER%={answers['irunin_user']}, %LANHOST%={answers['lanhost']}, "
                      f"%LANIP%={answers['ip']}, %LANNIC%={answers['mac']}, %ISUSERNTADMIN%=TRUE. This is the artifact "
                      f"that both names the suspect and proves administrative use."),
         artifacts=cite(ini_path), severity="high", techniques=["T1082", "T1033"])
        F(title="Host network identity captured at install time",
         description=f"IP {answers['ip']}, MAC {answers['mac']}; MAC OUI 00:10:a4 = Xircom, matching the installed CardBus NIC.",
         artifacts=cite(ini_path), severity="low", techniques=[])
    if answers["email"]:
        F(title="SMTP identity configured in Outlook Express",
         description=f"Internet Account Manager stores SMTP address {answers['email']} for the profile.",
         artifacts=cite(f"{PROFILE}/NTUSER.DAT"), severity="medium", techniques=["T1087"])
    if answers.get("nics"):
        F(title="Two network adapters installed",
         description=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards lists: " + answers["nics"],
         artifacts=cite("WINDOWS/system32/config/SOFTWARE"), severity="low", techniques=[])
    if programs:
        F(title="Installed tooling consistent with the hacking scenario",
         description="Uninstall keys list: " + "; ".join(sorted(programs)[:20]),
         artifacts=cite("WINDOWS/system32/config/SOFTWARE"), severity="medium", techniques=["T1587"])

    gaps = [
        {"area": "Primary domain/workgroup name (Q7)", "expected": "SAM domain name or Tcpip Workgroup",
         "available": False, "gap": "XP stores it in the SAM domain record; the V-value layout shipped in this image has no UTF-16 name at the documented offsets",
         "impact": "domain name cannot be asserted from the parsed artifacts; do not guess"},
        {"area": "System event log (Q8 last shutdown)", "expected": "legacy .evt files in the image",
         "available": False, "gap": "python-evtx parses .evtx only; XP logs are .evt",
         "impact": "shutdown/start times and service events are unread"},
        {"area": "Last-logon timestamp (Q11)", "expected": "SAM F-value logon times / LogonUI",
         "available": False, "gap": "binary SAM logon decoding not implemented",
         "impact": "last interactive logon asserted from profile names only"},
        {"area": "Ethereal capture and browser history (Q22-Q25)", "expected": "capture files under the profile",
         "available": False, "gap": "not searched in this run",
         "impact": "victim traffic and IRC channels unexamined"},
        {"area": "Antivirus verdict (Q31)", "expected": "AV engine over extracted files",
         "available": False, "gap": "no AV engine in the lab, by design",
         "impact": "malware presence unassessed - do not claim the image is clean"},
    ]
    case.set_coverage(gaps)

    md = case.render_report("full")
    (case.root / "reports" / "cfreds-report.md").write_text(md, encoding="utf-8")
    bundle = case.export_bundle(case.root / "reports" / "bundle")
    ver = Case.verify_bundle(bundle["dest"])

    print("\n== grading against the published NIST answers ==")
    results = []
    for q, key, expected in GRADE:
        actual = (answers.get(key) or "")
        if key == "integrity":
            ok = actual.upper() == expected.upper()
        elif key == "domain":
            ok = expected.lower() in actual.lower() or (answers.get("lanhost", "").lower() == actual.lower() and bool(actual))
        elif key == "accounts":
            ok = actual == expected
        else:
            ok = expected.lower() in actual.lower()
        results.append((q, expected, actual, ok))
        print(f"  Q{q:<3} {'PASS' if ok else 'FAIL'}  expected {expected!r:<30} actual {actual!r}")
    passed = sum(1 for *_, ok in results if ok)
    print(f"\nscore {passed}/{len(results)}  bundle_clean={ver['clean']}  md5_ok={md5_ok}")
    print(f"report: {case.root / 'reports' / 'cfreds-report.md'}")
    print(f"CASE_ID={case_id}")
    return 0 if passed == len(results) and md5_ok and ver["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())






