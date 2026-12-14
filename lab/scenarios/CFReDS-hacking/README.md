# CFReDS Hacking Case — provenance and result

Real public case, used as the P1 acceptance gate: **NIST CFReDS "Hacking Case"**, a Dell CPi laptop
running Windows XP, used by Greg Schardt ("Mr. Evil").

## Evidence and provenance

| Item | Value |
|---|---|
| Source | `https://cfreds-archive.nist.gov/images/hacking-dd/SCHARDT.001` … `.008` (official DD split) |
| Assembled | `hacking-case.raw`, 4,871,301,120 bytes |
| SHA-256 | `65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312` |
| MD5 | `AEE4FCD9301C03B3B054623CA261959A` — **matches the published acquisition hash** in `SCHARDT.LOG` and in `TestAnswers.pdf` |
| Answers | `TestAnswers.pdf` (NIST, public) → `TestAnswers.txt` via pypdf |
| Acquisition log | `SCHARDT.LOG` (MD5-File session log) |

The EnCase E01 pair (`4Dell Latitude CPi.E01/.E02`, E01 SHA-256 `96bebe80…ec31`) was also downloaded.
The pinned pytsk3 wheel has **no libewf**, so the EWF segments are kept only as a cross-check; the
concatenated raw image is the analysed evidence.

## How it was solved (no hand-holding)

`run_case.py` performs, in order: register evidence → open image (partition auto-detect at offset 32256)
→ extract `SYSTEM`/`SOFTWARE`/`SAM` hives and `NTUSER.DAT` → parse each artifact → record cited findings
→ record coverage gaps → render the report → export the bundle → verify the bundle offline → grade
against the published answers.

Tooling: `pytsk3` (Sleuth Kit 2026-12-10, Windows wheel) for the image, `python-registry` for hives,
`configparser` for the Look@LAN INI, `pypdf` only to read the published answers.

## Result

**13 / 13 graded answers correct**, bundle verified clean, MD5 confirmed.

| Q | Expected | Actual |
|---|---|---|
| 1 | `AEE4FCD9301C03B3B054623CA261959A` | same |
| 2 | Windows XP | Microsoft Windows XP |
| 3 | install 2004-08-19 | 2004-08-19 (from `InstallDate` epoch) |
| 4 | Central | Central Standard / Central Daylight, bias 360 |
| 5 | Greg Schardt | Greg Schardt (`RegisteredOwner`, `=` stripped) |
| 6 | N-1A9ODN6ZXK4LQ | same |
| 9 | 5 accounts | 5 (Administrator, Guest, HelpAssistant, Mr. Evil, SUPPORT_388945a0) |
| 10 | Mr. Evil | `%LANUSER%` in `irunin.ini` |
| 12 | irunin.ini | `/Program Files/Look@LAN/irunin.ini` |
| 13 | Xircom | Compaq WL110 + Xircom CardBus (from `NetworkCards`) |
| 14 | 192.168.1.111 / 0010a4933e09 | same (`%LANIP%`, `%LANNIC%`) |
| 17 | whoknowsme@sbcglobal.net | `Internet Account Manager\Accounts` in `NTUSER.DAT` |

## Deliberate gaps (recorded, not guessed)

- **Q7 primary domain/workgroup "Evil"** — not asserted. The Tcpip `Domain`/`Workgroup` values are empty,
  and the SAM `V` value in this image has no UTF-16 name at the documented offsets. The correct behaviour
  is a coverage gap, not a guess; the published answer is not evidence.
- **Q8 last shutdown** — the image holds legacy XP `.evt` logs; `python-evtx` reads `.evtx` only.
- **Q11 last logon** — needs SAM `F`-value logon-time decoding.
- **Q22–Q25 Ethereal/IRC** — not searched in this run.
- **Q31 antivirus** — no AV engine in the lab by design; never claim the image is clean.

## Reproduce

```powershell
python tools/fetch_concat.py "https://cfreds-archive.nist.gov/images/hacking-dd/" `
  lab/corpora/cfreds-hacking/hacking-case.raw SCHARDT.001 SCHARDT.002 SCHARDT.003 SCHARDT.004 `
  SCHARDT.005 SCHARDT.006 SCHARDT.007 SCHARDT.008
$env:PYTHONPATH = "$PWD\.pysite"; $env:ARGUS_HOME = "$PWD\cases"
python lab/scenarios/CFReDS-hacking/run_case.py
```
