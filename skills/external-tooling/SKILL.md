---
name: external-tooling
description: Install and drive external forensic tools through the ARGUS toolbox registry - argv only, hash-verified, audited - and know when each one is the right instrument.
whenToUse: A task needs a capability the built-in planes lack, or an installed tool would do it better/faster.
---

# External tooling

Third-party tools are used through `argus_toolbox`, never by ad-hoc shell commands. That is not
bureaucracy: an unregistered binary is an unverifiable step in an investigation.

## The three registered instruments

| Tool | Use it for | Do not use it for |
|---|---|---|
| **juntei** 1.3.0 | 48 Windows artifacts from a collection **or natively from E01/VHDX without admin**; event-log carving (`carve-evtx`); persistence hunting; YARA | live triage of a running host |
| **evtx_dump** 0.17.0 | fast `.evtx` → JSONL, raw record structure | analysis - it converts, it does not judge |
| **aliens_eye** | OSINT username leads across platforms | proving identity; anything without authorisation |

## Procedure

1. `tool_status` — check installed state before promising a capability.
2. `tool_help <id>` — the registry entry plus ready recipes. Read it; do not guess flags.
3. `tool_run` with an **argv list**. Paths are arguments, never shell text.
4. Read `returncode` **and** the tool's own summary. `juntei` returns 1 when it completed with read
   problems: "Succeeded 34 / Failed 0" with rc 1 is a good result with a caveat, not a failure.
5. Ingest what it produced, then cite it like any other artifact: `index_ingest` the CSV, and reference
   `E-###` plus the file name in findings.

## juntei specifics

- Whole collection: `auto-parse -d <evidence> -o <out> -C` (the `-C` matters: it refuses to overwrite).
- Image: `auto-parse -d <image.E01> -o <out> --e01 -C`. Split images: pass the **first** segment, keep the
  rest beside it under their original names.
- Single artifact: `parse-file prefetch -d <evidence> -o prefetch.csv`,
  `parse-registry <artifact> -d <hive> -o out.csv`, `parse-ntfs`, `parse-ese`, `parse-sqlite`.
- It reads with private temporary copies: allow GBs on the output filesystem, or set `--temp-dir`.
- Its CSVs are the input to findings; the `*-logs.txt` files record what it could not read, which belongs
  in the coverage section.

## Rules

- **Never** treat a tool's output as ground truth. A parser read failure (LZNT1, corrupt record) is a
  coverage gap, and `juntei` reports them honestly - carry that into the report.
- Network tools (`aliens_eye`) require `confirm=true`. Their results are **leads with confidence**, never
  findings, and never proof of identity. Scoped authorisation first.
- Cite the tool, version and command in the report: `juntei 1.3.0 auto-parse --e01` is reproducible;
  "a parser" is not.
