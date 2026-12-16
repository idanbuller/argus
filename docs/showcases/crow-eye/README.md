# Showcase: Crow-Eye 0.15.2 — what was new on this machine, and where it came from

**Tool:** [Crow-Eye 0.15.2](https://github.com/Ghassan-elsman/Crow-Eye/releases/tag/0.15.2) (GPL-3.0, Windows forensics engine)
**ARGUS registry id:** `crow_eye` (kind `desktop-app`, `win32`) — `tool_help crow_eye` shows the entry and recipes
**Release date:** 2026-12-14 · [Start Here guide (PDF)](https://github.com/Ghassan-elsman/Crow-Eye/releases/download/0.15.2/Crow-Eye-Start-Here.pdf) · [User guide](https://crow-eye.com/user-guide)

This is a **reproducible showcase**, not a recorded run: Crow-Eye is a Windows desktop application with a
vendor-hosted, email-gated installer, so it is installed and driven in its own UI on an isolated test VM.
Everything ARGUS-side is runnable here and is named below.

## The question the showcase answers

> A harmless program was installed on this machine at a known time. **When was it first seen, where did it
> come from, and can I get from that answer back to the source records?**

That is the 0.15.2 feature set that matters in an investigation: not "is this bad?" but "what is new, and
what is the evidence for it". It is also exactly where an agent should be careful — "first seen" is a
judgement built from several artifacts, and "Origin" is a lead until the underlying rows are opened.

## What Crow-Eye 0.15.2 adds

| Feature | What it changes in the workflow |
|---|---|
| **Workday** and **Replay the day** (User Behavior) | A person's day as a working day: time in each app, the web, the files, and a replay on two lanes — **AI agent** and **Other** |
| **Correlation Engine → Signals** | One row per program first seen on the machine: Severity, Title, Program, **First seen**, **Origin**, Steps. A row opens down to the behaviour rows it rests on |
| **Origin** | Names where a new program came from: browser download host, mark of the web, mail attachment, archive extraction, installer, or `unknown` |
| **Files and programs** search / map | Every program that read or changed a file (proven links solid, time-only links dashed) |
| Evidence handling | E01 chunks checksummed as read; last-access times held; custody notes exceptions |

The **First seen** value is read only from birth-meaning timestamps — MFT `$FILE_NAME` creation and the USN
create record, a Prefetch file and its first kept run (when its run count shows no older run), service
install / task registration, the first SRUM hour. A program created after the last system-clock record says
its age cannot be measured from the clock. **Signers are not checked by the desktop parse** and the Signals
note says so.

## See the UI

The images below are the **Crow-Eye project's own screenshots** (GPL-3.0, © Ghassan Elsman), linked from
its repository — not screenshots from a run performed in this workshop. The 0.15.2 **Workday** and
**Signals** views do not have a published screenshot yet; the descriptions above and the UI steps below are
how to reach them.

**Prefetch table** — one row per `.pf`, with run count and every kept run time. This is the kind of
birth/run-time evidence the Signals "First seen" value reads.

<img src="https://github.com/user-attachments/assets/f400d4b3-e8f6-4c57-a59e-7f24107bc9e7" width="820" alt="Crow-Eye Prefetch table">

**Search Filter** — choose the artifact tables to search and an optional time window.

<img src="https://github.com/user-attachments/assets/bcdb9f14-6f13-45f4-a3d8-92871f73ab83" width="820" alt="Crow-Eye Search Filter dialog">

**Row Details** — a record opened from a table, with Copy to Clipboard and Export.

<img src="https://github.com/user-attachments/assets/b3f113f5-4cd8-482d-86dd-b0b18ff650a0" width="820" alt="Crow-Eye Row Details dialog">

**Timeline** — the case's events on one timeline (heat map, week and day views). Note the **AI Agents**
lane in the source switches.

<img src="https://raw.githubusercontent.com/Ghassan-elsman/Crow-Eye/main/docs/images/timeline-visualization.png" width="900" alt="Crow-Eye timeline">

**User Activity dashboard** — the dashboard view that 0.15.2's User Behavior builds on; 0.15.2 opens User
Behavior on the **Workday** and adds **Replay the day**.

<img src="https://raw.githubusercontent.com/Ghassan-elsman/Crow-Eye/main/docs/images/user-activity-dashboard.png" width="900" alt="Crow-Eye User Activity dashboard">

**AI Agents dashboard** — prompts, commands, file changes and programs an AI agent ran; this evidence feeds
the Workday's AI-agent lane.

<img src="https://raw.githubusercontent.com/Ghassan-elsman/Crow-Eye/main/docs/images/ai-agents-dashboard.png" width="900" alt="Crow-Eye AI Agents dashboard">

More: [Crow-Eye README → Screenshots](https://github.com/Ghassan-elsman/Crow-Eye#-screenshots) ·
[docs/images](https://github.com/Ghassan-elsman/Crow-Eye/tree/main/docs/images) ·
[demo video](https://youtu.be/hbvNlBhTfdQ) ·
[Correlation Engine walkthrough](https://youtu.be/NxuoFrZvVHE) ·
[Start Here PDF (8 pages)](https://github.com/Ghassan-elsman/Crow-Eye/releases/download/0.15.2/Crow-Eye-Start-Here.pdf)

## ARGUS integration

Crow-Eye is registered as a `desktop-app`, not a binary the toolbox launches:

```text
tool_status           -> crow_eye: kind desktop-app, platform_supported true on Windows, runnable false
tool_help crow_eye    -> registry entry + recipes (install, parse, Signals, export -> index_ingest)
tool_run  crow_eye    -> refused: run it in its own UI; bring its CSV/JSON/SQLite exports in with index_ingest
```

Crow-Eye's case exports are the interface to ARGUS. Its own Signals judgement is an interpretation; open the
row to its source records, export the artifact tables, and let ARGUS's citation gate hold the finding.

## The 15-minute experiment (isolated Windows VM, no organisation data)

Use a snapshot you can roll back. Do not use a corporate workstation, a real case, or a machine with
organisation data on it. Crow-Eye's live parsers need Administrator; offline parsing of a collected folder
or image does not.

### 0. Pick a harmless app and record the install window

Pick something small and benign from a trusted vendor (7-Zip, Notepad++, a browser, a simple utility) and
note whether its installer comes from a download or a local copy.

```powershell
# in a PowerShell window in this folder (docs\showcases\crow-eye)
powershell -ExecutionPolicy Bypass -File .\record-install.ps1 -Phase before -AppName "7-Zip 24.09"
# install the app now, at a time you can see on the clock
powershell -ExecutionPolicy Bypass -File .\record-install.ps1 -Phase after  -AppName "7-Zip 24.09" -InstallerPath "C:\Temp\7z2409-x64.exe"
```

`install-truth.json` now holds the UTC window, the host, the OS build and the installer's SHA-256. That is
your ground truth — not Crow-Eye's output.

### 1. Install and start Crow-Eye

Install the 0.15.2 MSI from <https://crow-eye.com/download> (the portable build there is the older 0.10.1
and has none of the 0.15.2 views). Launch Crow-Eye and leave the **Eye AI** backend unconfigured for this
run: the parsing, timeline, UBA and Correlation Engine do not need it, and an offline test should not send
case data anywhere.

### 2. Create a case and load evidence

- Top bar → **Create case**: name it (e.g. `LAB-CROW-EYE-01`) and pick a folder.
- Left sidebar → **Live analysis** → **Parse all Artifacts** (run elevated), or
  **Offline analysis** → **Offline Importer** → **SCAN → COLLECT → PARSE** for a collected folder.
- Parse the execution and persistence artifacts at minimum: **Prefetch**, **Amcache**, **ShimCache**,
  **Registry** (AutoRun/BAM/UserAssist), **Event Logs** and **MFT/USN**.
- The case data lands in the tables (Registry, Files Activity, Prefetch, LNK and JL, Logs, ShimCache,
  Amcache, MFT/USN, Recycle Bin, SRUM, Browsers).

### 3. Run correlation

- Side menu → **RUN CORRELATION**.
- Tabs 1 → 2 → 3: **Pipeline Manager** (engine, feathers, wings, output directory), **Execution**
  (tick the wings, optional time window/identity, **RUN**), **Results**.
- Results → **Signals** is beside **Behaviour Results** whenever the case holds signal alerts.

### 4. Read the day and the Signals row

- Top bar → **User Behavior** (Ctrl+Shift+B): the **Workday** view. Check the **AI agent** and **Other**
  lanes in **Replay the day**; note the time zone selector (UTC, the machine's zone, yours).
- **Correlation → Results → Signals**: find the program you installed. Record:
  - **First seen** — compare with the `install-truth.json` window. Is it inside, before, or after?
  - **Origin** — browser download host / mark of the web / mail attachment / archive / installer /
    `unknown`.
  - **Steps** — double-click the row and follow it down to the original artifact rows.
- Optional: **Files and programs** (Files & programs map) — solid links say their source; dashed links are
  "changed while it ran" only, never proof.
- On a clean VM with no AI coding agents installed, the **AI agent** lane is empty and every activity sits
  on **Other**; that is the correct result, not a failure.

### 5. Pass criteria

| Check | Pass condition |
|---|---|
| First-seen time | The program is listed, and **First seen** is explainable against the birth-meaning artifacts (MFT/USN create, Prefetch, service/task, SRUM) — say which one, not just the date |
| Ground truth | The recorded install window and Crow-Eye's First seen are compared and the difference (if any) is explained, e.g. installer ran before the program's first execution |
| Origin | The Origin matches what you did (e.g. "downloaded from vendor host" or "installer"), or says `unknown` — an `unknown` is an honest answer, not a failure |
| Traceability | Double-clicking the Signals row reaches the source artifact rows; you can name the table/row, and no screenshot is mistaken for the record |
| Scope | No organisation data, no cloud AI backend, no containment action; an isolated VM snapshot can be discarded |

### 6. Honest limits to write down

- "First seen" is **not** "installed at": it is the earliest birth-meaning timestamp the parsed artifacts
  support. A program whose install is not visible in those artifacts may be reported as older or newer than
  wall-clock reality.
- **Origin can be `unknown`** and a risky origin can raise severity but never raises an alert on its own.
- **Signers are not checked** by the desktop parse on this case; do not treat a path/name judgement as a
  signature verdict.
- A `First seen` row and a SIGMA detection answer different questions. Signals is a correlation result,
  not a proof of execution or maliciousness.

### 7. Bring the result into ARGUS

- Side menu → **Export**: pick the artifact tables behind the row, export **CSV** (or JSON, or both).
  - The Signals row itself is an interpretation. Record its values in your notes; the *evidence* is in the
    exported rows and the case databases.
- In an ARGUS session (preset **ARGUS**), on a case under the preset's `ARGUS_HOME`:

```text
Work case LAB-CROW-EYE-01. Evidence: the Crow-Eye export at <path> and install-truth.json at <path>.
Register both as evidence, ingest the CSV/JSON, and answer: when was 7-Zip first seen, what Origin does
its Signals row name, and which source records support both? Cite E-### for every claim, record what the
export cannot prove as a gap, and do not approve anything.
```

ARGUS-side calls the session makes: `evidence_register` on the export, `index_ingest` on the CSV/JSON (with
the `evidence_id` it just got), `finding_add` with the cited evidence id, `coverage_set` for the limits
(no signer check, `unknown` Origin, unexported tables). The install window in `install-truth.json` is the
control: a finding that cannot relate First seen to it is a hypothesis, not a conclusion.

## What was and was not run here

- **Done in the ARGUS repository:** registry entry, `tool_status`/`tool_help` behaviour, the
  `record-install.ps1` helper (run on this host with a dummy app name and removed afterwards), and the
  gate. See commit history.
- **Not run here:** the GUI steps above. The MSI is behind an email-verification form on the vendor site,
  live parsing needs Administrator on a Windows host, and ARGUS's build workspace is not an isolated test
  VM. Do not treat this page as a recorded Crow-Eye result — it is the procedure and the pass criteria.

## References

- Crow-Eye repository: <https://github.com/Ghassan-elsman/Crow-Eye>
- Release 0.15.2 notes: <https://github.com/Ghassan-elsman/Crow-Eye/releases/tag/0.15.2>
- Start Here PDF: <https://github.com/Ghassan-elsman/Crow-Eye/releases/download/0.15.2/Crow-Eye-Start-Here.pdf>
- ARGUS toolbox guide: [`../../TOOLBOX.md`](../../TOOLBOX.md) · skill: [`../../../skills/external-tooling/SKILL.md`](../../../skills/external-tooling/SKILL.md)
