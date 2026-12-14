# ARGUS - handover

One page for whoever picks this up next (including future me). What exists, what is proven, what is not,
and the two commands that unblock the rest.

![architecture](argus-architecture-built.png)

## What this is

An IR / DFIR / detection-engineering / threat-hunting agent for DeepSeek Harness, plus the graded lab that
measures it. The agent is a preset (`argus`) composed of a doctrine, 15 skills and five MCP tool servers.
The lab is 16 exercises, each producing a case with cited findings and an offline-verifiable evidence
bundle.

## What is proven, and how

| Claim | Evidence | Reproduce |
|---|---|---|
| Case/custody spine enforces citations | 18 tests; uncited findings rejected by the tool | `python -m unittest discover -s mcp/case -p "test_*.py"` |
| Index works on SQLite **and** OpenSearch | 18 tests, the OpenSearch ones against a local stub | `... -s mcp/index ...` |
| Five-provider cloud normalisation + identity chain | 9 tests | `... -s mcp/cloud ...` |
| Sigma subset -> SPL/KQL, back-test, coverage | 11 tests | `... -s mcp/detect ...` |
| Evals gate on citation validity, recall, honesty | 16 tests | `... -s evals ...` |
| Real evidence, end to end | **5 NIST CFReDS cases: 13/13, 6/6, 2/2, 2/2, 1/1** | `python lab/scenarios/CFReDS-hacking/run_case*.py` |
| Host incidents from exports | S01, S02, S03, S05 all PASS | `python lab/run_scenario.py lab/scenarios/S01-ransomware` |
| Cloud incidents | S06-S11 all PASS | `python lab/run_scenario.py lab/scenarios/S08-aws-key-exfil` |
| Detection engineering loop | 4/4 rules, 1 TP / 0 FP each | `python lab/scenarios/S13-detections/run_detections.py` |
| Hunt without an alert | 2/2 caught, 0 FP across 48 benign hosts | `python lab/scenarios/S14-hunt/run_hunt.py` |
| Evidence debt is measurable | 50 pp closed by arming capture | `python lab/scenarios/S12-flight-recorder/run_s12.py` |
| Everything at once | **23/23 checks** | `python run_all.py` (add `--skip-heavy` to skip the 4.87 GB image hashing) |

## The two things not proven

### 1. The agent has never been executed

There is no headless path in this installation: `dsh` is not on PATH, `app.asar` ships no `bin`, and the
packages inside it are Cordis bundles rather than a CLI. A session composed with the `argus` preset is the
only route.

**To do it:** open a new session -> preset **ARGUS** -> confirm the five `mcp__argus_*` tool families and 15
skills appear -> paste the prompt in [AGENT-RUN.md](AGENT-RUN.md) -> score it twice:

```powershell
python evals\run_eval.py     <case-id> evals\keys\cfreds-hacking.json --write
python evals\agent_review.py "$env:DSH_HOME\sessions\<slug>\<session-id>" --json evals\agent-review.json
```

`run_eval` scores the artefact; `agent_review` scores the behaviour (skill loaded, citations present, no
approval attempt, MCP used). Both were built for exactly this moment and neither has been run against a
real ARGUS session.

### 2. T1 (WSL2 + Docker) has never started

`wsl -l -v` returns `Wsl/E_ACCESSDENIED`; Docker is absent. `lab/t1/docker-compose.yml` (SIFT, OpenSearch,
Timesketch, Velociraptor, Splunk) parses but has never been brought up.

**To do it:** `.\lab\host-prep\Enable-LabHost.ps1` elevated -> reboot -> `Check-LabHost.ps1` -> `docker compose
-f lab\t1\docker-compose.yml --profile analyst up -d`. Then re-run CFReDS inside SIFT to close the EWF gap
(the pinned pytsk3 wheel has no libewf, which is why the DD split is used today).

Also unverified: `lab/terraform/aws` (authored, never planned) and live M365/GCP collection.

## Scale - measured, not assumed

`tools/bench_index.py` generates a synthetic estate and times the queries the agent actually issues.

| Rows | Ingest | Substring search | Host aggregation | Database |
|---|---|---|---|---|
| 100,000 | 55,076 rows/s | 68 ms | 13 ms | 41.7 MB |
| 1,000,000 | 51,752 rows/s | 237 ms | 90 ms | 418 MB |

That is the honest operating envelope for the SQLite backend: single-digit millions of events, sub-second
searches. Beyond that, switch to OpenSearch (`ARGUS_INDEX_BACKEND=opensearch`) - the contract is the same,
only the backend changes. `evals/test_index_perf.py` fails the suite if ingest or search regresses by an
order of magnitude.

## How to run a case

See [OPERATOR.md](OPERATOR.md). Short version:

```powershell
$env:ARGUS_HOME = "$PWD\cases"
python cli\argus.py new INC-2026-1214-001 "Ransomware on FILE-01" --as idan --scope "FILE-01, 12 Dec"
python cli\argus.py verify INC-2026-1214-001
python cli\argus.py report INC-2026-1214-001 --profile executive
python cli\argus.py export INC-2026-1214-001 <workspace>\argus\lab\data\exports\INC-001-v1
```

## Map

```
argus/
  preset/            DSH bundle: persona, 5 MCP servers, skills root
  mcp/case/          custody, findings, timeline, coverage, bundle        (18 tests)
  mcp/index/         SQLite + OpenSearch backends, shared parser          (18 tests)
  mcp/host/          pytsk3 image access, EVTX query
  mcp/cloud/         5-provider normalisation, identity chain, coverage   (9 tests)
  mcp/detect/        Sigma subset, SPL/KQL, back-test, ATT&CK coverage   (11 tests)
  evals/             case scorecard, agent review, answer keys           (16 tests)
  cli/argus.py       human-only: approve, level, verify, export, report
  skills/            15 playbooks
  lab/scenarios/     S00-S14 + 3 CFReDS cases + generic host/cloud runners
  lab/t1/            compose stack (unrun)      lab/terraform/  AWS range (unapplied)
  docs/              operator, threat model, agent-run, decisions, progress
  run_all.py         the gate: 23 checks
```

## Reading order for a new owner

1. `docs/THREAT-MODEL.md` - why the citation gate exists, and what it does not protect against.
2. `docs/PROGRESS.md` - every design decision that changed under test, with the bug that forced it.
3. `docs/OPERATOR.md` - how to actually work a case.
4. `docs/AGENT-RUN.md` - the one unverified step, spelled out.

## What "done" means

The objective is complete when one ARGUS session produces a case that passes `run_eval` and an
`agent_review` with no doctrine violations. Everything needed for that exists today; the run itself is the
missing evidence.


