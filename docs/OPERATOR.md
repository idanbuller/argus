# ARGUS operator manual

How to run an actual investigation, not a demo. Assumes the repo is at `<workspace>\argus` and Python
3.12 is on PATH.

## 0. One-time setup

```powershell
cd <workspace>\argus
python tools\fetch_pkg.py .pylibs pytsk3 python-evtx hexdump pyyaml python-registry pypdf zstandard
$env:PYTHONPATH = "$PWD\.pylibs;$PWD\.pysite"
$env:ARGUS_HOME  = "$PWD\cases"          # or <workspace>\argus\lab\data\cases once T1 is up
python run_all.py --skip-heavy            # expect 17/17
```

## 1. Open a case

Every case starts with an examiner name (it is embedded in finding ids and the audit trail) and an
autonomy level (R0 read-only is the default; see ײ²ֲ§6).

```powershell
python cli\argus.py list
python cli\argus.py new INC-2026-1214-001 "Ransomware on FILE-01" --as idan --scope "FILE-01 + WIN10-01, 12 Dec 00:00-06:00 UTC"
```

Write the scope down. A vague scope is how investigations grow without bound.

## 2. Register evidence before you touch it

```powershell
python -c "import sys; sys.path.insert(0,'mcp/case'); from core import open_case; open_case('INC-2026-1214-001').register_evidence(r'D:\cases\FILE-01.E01', label='FILE-01 disk image', copy_into_case=False)"
```

Rules that are enforced, not advisory:

- evidence is hashed at registration; `verify` recomputes and reports mismatches;
- nothing under `evidence/` is ever modified;
- if a hash fails, **stop and escalate** - never re-register to make it pass.

## 3. Work the case

Either drive it through the agent (preset session, `docs/AGENT-RUN.md`) or run the tools directly. The
tool names and parameters are the same either way; the agent is a client of the same MCP servers.

Typical sequence:

| Step | Tool | Why |
|---|---|---|
| open image | `disk_info` / `disk_list` | filesystem type, partition offset, root listing |
| locate artefacts | `disk_find` | bounded BFS; reports truncation honestly |
| extract hives | `disk_extract` | writes to `extractions/`, returns SHA-256 |
| parse registry | Python (`python-registry`) or your EZ Tools export | see `skills/windows-execution-artifacts` |
| parse event logs | `evtx_query` (evtx) or `index_ingest` (CSV/JSON export) | `.evt` (XP) is not supported - record it as a gap |
| index evidence | `index_ingest` | makes `index_search` / `index_aggregate` / `index_timeline` work |
| cloud logs | `cloud_normalize`, `cloud_chain`, `cloud_coverage`, `cloud_ingest` | one row shape across providers |
| detection work | `detect_compile`, `detect_test`, `detect_coverage` | prove a rule before shipping it |
| record findings | `finding_add` with `artifacts` | uncited findings are rejected by design |
| record gaps | `coverage_set` | feeds the report's limitations section |

## 4. Review as a human

Findings are `DRAFT` until you approve them. The agent cannot approve; the MCP server does not expose the
review operation at all.

```powershell
python cli\argus.py findings INC-2026-1214-001 --status DRAFT
python cli\argus.py review   INC-2026-1214-001 F-idan-003 --approve --as idan --note "corroborated in $UsnJrnl"
python cli\argus.py review   INC-2026-1214-001 F-idan-004 --reject  --as idan --note "benign admin tooling"
```

Rejecting is as important as approving: it is the signal that tunes the detection content later.

## 5. Report, export, hand over

```powershell
python cli\argus.py verify   INC-2026-1214-001
python cli\argus.py report   INC-2026-1214-001 --profile executive
python cli\argus.py export   INC-2026-1214-001 <workspace>\argus\lab\data\exports\INC-2026-1214-001-v1
python cli\argus.py verify-bundle <workspace>\argus\lab\data\exports\INC-2026-1214-001-v1
```

Give the recipient the bundle **and** the root hash, in separate channels if the material is sensitive.
They verify with the same command; they do not need your machine or your trust.

## 6. Autonomy levels

| Level | What is permitted | Who sets it |
|---|---|---|
| R0 | read, parse, query, draft findings | default |
| R1 | collect (snapshot, memory, KAPE-style triage) | examiner |
| R2 | modify a **lab** asset (isolate VM, disable a lab key) | examiner, in-session confirmation |
| R3 | production containment | named human + rationale + dual approval |

`cli\argus.py level <case> R2 --as <name>` writes the change to `CASE.json` and `approvals.jsonl`. The
prompt cannot raise its own level; mutating tools re-check the case file.

## 7. Housekeeping

Reruns create a new case directory with a random suffix so evidence is never overwritten. That is correct
for custody and it accumulates:

```powershell
python tools\prune_cases.py                 # dry run: what would go
python tools\prune_cases.py --keep 2 --apply
```

It groups by scenario prefix, keeps the newest N, and only touches directories that contain `CASE.json`.
Never run it against a case directory that holds real evidence unless you have exported the bundle first.

## 8. When things go wrong

| Symptom | Cause | Action |
|---|---|---|
| `mcp__argus_*` tools missing | server failed to start | check the session log for `[argus-case] ready`; run `python mcp\case\server.py` manually and pipe an `initialize` line |
| `pytsk3` import error | `.pylibs` not on PYTHONPATH, or missing DLL | `python tools\fetch_pkg.py .pylibs pytsk3`, and keep the wheel DLLs beside the `.pyd` |
| `Library not found: libewf` on `.E01` | this pytsk3 wheel has no EWF | use a raw/DD image, or run SIFT in T1 |
| bundle verify fails | a file changed after export | treat as evidence integrity incident; do not "fix" it |
| eval recall 0 | detections did not fire | check `detections.json` is where the runner looks - silent fallback to defaults is a known trap |

## 9. What this build does not do

No memory acquisition, no mobile, no macOS, no reverse engineering, no SIEM replacement, and no automatic
containment. Those are deliberate exclusions from the plan, not oversights.


