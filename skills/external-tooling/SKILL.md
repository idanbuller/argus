---
name: external-tooling
description: Install and drive external forensic tools through the ARGUS toolbox registry - argv only, hash-verified, audited - and know when each one is the right instrument.
whenToUse: A task needs a capability the built-in planes lack, or an installed tool would do it better/faster.
---

# External tooling

Third-party tools are used through `argus_toolbox`, never by ad-hoc shell commands. That is not
bureaucracy: an unregistered binary is an unverifiable step in an investigation.

## What is registered

| Tool | Use it for | Do not use it for |
|---|---|---|
| **juntei** 1.3.0 | 48 Windows artifacts from a collection **or natively from E01/VHDX without admin**; event-log carving (`carve-evtx`); persistence hunting; YARA | live triage of a running host |
| **evtx_dump** 0.17.0 | fast `.evtx` → JSONL, raw record structure | analysis - it converts, it does not judge |
| **aliens_eye** | OSINT username leads across platforms | proving identity; anything without authorisation |
| **capa** 10.0.0 / **yara_x** 1.25.0 / **floss** 3.2.0 | static capability detection, YARA scanning, obfuscated string extraction | executing a sample; treating a rule hit as proof without the artifact |
| **winpmem** 1.0-rc2 | physical memory acquisition (elevated, signed driver) | running it on a host you are not authorised to touch |
| **dfir_companion** 0.50.0 | post-detection triage: one timeline from SIEM/EDR/KAPE/Chainsaw/Hayabusa/Volatility output; CISA KEV context on Sigma matches | detection; proving a KEV CVE was exploited; enabling AI/org connectors on a first synthetic test |
| **crow_eye** 0.15.2 | Windows reconstruction: Prefetch, MFT/USN, Registry, EVTX, AmCache/ShimCache, SRUM, LNK/JumpLists, browser; Workday and Correlation Engine | querying a live host from ARGUS; trusting first-seen without checking the Origin row |
| **kangal** b96091 | macOS collection to gzip JSONL; `event_time_desc` shows the timestamp source | running on Windows; collecting from a Mac you are not authorised to examine |

## Procedure

1. `tool_status` — check installed state, platform support and `kind` before promising a capability.
2. `tool_help <id>` — the registry entry plus ready recipes. Read it; do not guess flags.
3. `tool_run` with an **argv list**. Paths are arguments, never shell text. A `service` or
   `desktop-app` entry refuses `tool_run` on purpose — use its own UI/service and bring the exports
   in with `index_ingest`.
4. Read `returncode` **and** the tool's own summary. `juntei` returns 1 when it completed with read
   problems: "Succeeded 34 / Failed 0" with rc 1 is a good result with a caveat, not a failure.
5. Ingest what it produced, then cite it like any other artifact: `index_ingest` the CSV/JSONL, and
   reference `E-###` plus the file name in findings.

## juntei specifics

- Whole collection: `auto-parse -d <evidence> -o <out> -C` (the `-C` matters: it refuses to overwrite).
- Image: `auto-parse -d <image.E01> -o <out> --e01 -C`. Split images: pass the **first** segment, keep the
  rest beside it under their original names.
- Single artifact: `parse-file prefetch -d <evidence> -o prefetch.csv`,
  `parse-registry <artifact> -d <hive> -o out.csv`, `parse-ntfs`, `parse-ese`, `parse-sqlite`.
- It reads with private temporary copies: allow GBs on the output filesystem, or set `--temp-dir`.
- Its CSVs are the input to findings; the `*-logs.txt` files record what it could not read, which belongs
  in the coverage section.

## Crow-Eye 0.15.2 (Windows GUI)

- Not a command-line tool: install the MSI from https://crow-eye.com/download and run it in its own UI
  (Administrator for live analysis; image/collection analysis is read-only).
- 0.15.2's **Workday** separates AI-agent activity from Other, and **Signals** marks every program first
  seen on the machine with its **Origin** (browser download host, mark of the web, mail attachment,
  archive, installer). Open a Signals row to reach the behaviour rows and the source record before
  treating it as evidence.
- The desktop parse does **not** check signers; say so if an Origin or path judgement depends on it.
- ARGUS receives Crow-Eye through exports: CSV/JSON/SQLite → `index_ingest` (or Import Evidence in a
  Crow-Eye case), then cite the evidence id as usual. Validate on an isolated VM with a harmless app
  installed at a known time; no org data.

## Kangal (macOS)

- macOS-only universal binary; some sources need root or Full Disk Access. `kangal list` shows modules,
  `kangal collect --modules chrome,vscode_extensions,launch_items --no-archive` writes JSONL (default
  output is `.json.gz`).
- `event_time_desc` says where a timestamp came from. Compare it before joining a Kangal time to a
  SIEM timestamp: two times can name different event kinds.
- ARGUS is Windows-first and cannot run this binary: copy the export, decompress, `index_ingest` the
  JSONL on the analysis host. Keep the output local; validate on a test Mac with dummy files created
  and modified at known times.

## DFIR-Companion 0.50.0 (localhost service)

- It is a browser-UI service, not a CLI: start `dfir-companion.exe` (or AppImage/Docker yourself) and
  open `http://127.0.0.1:4773/dashboard`. It binds localhost only.
- 0.50.0 adds CISA KEV context to matched Sigma rules: a KEV badge is triage context, **not proof the
  vulnerability was exploited**. Record that distinction in the finding.
- Keep AI providers and organisation connectors off for a first, synthetic run; export CSV/JSON/Markdown
  and `index_ingest` the parts you rely on. The service's own report is a lead, not an ARGUS finding.

## Rules

- **Never** treat a tool's output as ground truth. A parser read failure (LZNT1, corrupt record) is a
  coverage gap, and `juntei` reports them honestly - carry that into the report.
- Network tools (`aliens_eye`) require `confirm=true`. Their results are **leads with confidence**, never
  findings, and never proof of identity. Scoped authorisation first.
- Cite the tool, version and command in the report: `juntei 1.3.0 auto-parse --e01` is reproducible;
  "a parser" is not.
