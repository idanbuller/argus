# TOOLBOX - external tools on demand

Third-party forensic tools are integrated through **one registry**, not per-tool code. The agent calls
`argus_toolbox`; it never shells out to a binary the registry does not know.

## What is registered

| Tool | Version | Kind | On this Windows host | Safety | Used for |
|---|---|---|---|---|---|
| **juntei** (Yamato-Security) | 1.3.0 | binary | installed | read-only | 48 Windows artifacts; **native E01/VHDX parsing without admin**; event-log carving; persistence hunting; YARA |
| **evtx_dump** (omerbenamram) | 0.17.0 | binary | installed | read-only | fast `.evtx` → JSONL |
| **aliens_eye** (arxhr007) | 2.12.0 | python | installed | **network-OSINT, needs `confirm=true`** | username enumeration leads |
| **capa** (mandiant) | 10.0.0 | binary | installed | read-only | static capability detection (PE/ELF), ATT&CK mapping |
| **yara_x** (VirusTotal) | 1.25.0 | binary | installed | read-only | YARA rule scanning |
| **floss** (mandiant) | 3.2.0 | binary | installed | read-only | obfuscated / stack-built string extraction |
| **winpmem** (Velocidex) | 1.0-rc2 | binary | installed | read-only (signed driver, elevated) | physical memory acquisition |
| **dfir_companion** (hasamba) | 0.50.0 | service | installed, **start manually** | read-only | post-detection triage: one timeline from SIEM/EDR/KAPE/Hayabusa/Chainsaw/Volatility imports; CISA KEV context on Sigma matches (0.50.0) |
| **crow_eye** (Ghassan-elsman) | 0.15.2 | desktop-app | **manual install** (Windows GUI) | read-only | Windows forensic reconstruction: Prefetch, MFT/USN, Registry, EVTX, AmCache/ShimCache, SRUM, LNK/JumpLists, browser; Workday + Correlation Engine |
| **kangal** (DataDog) | b96091 | binary | **not runnable here** (macOS only) | read-only | macOS collection → gzip JSONL; `event_time_desc` records the timestamp source |

Installed binary releases live under `tools/ext/<id>/`, with resolved binary paths, source URL and
SHA-256 in `tools/ext/installed.json`. `tools/ext/` is git-ignored: binaries are re-installable, not
committed. Entries are declared with `kind` and optional `platforms`; `tool_status` reports
`platform_supported` and `runnable` for each.

## The three new instruments

**Crow-Eye 0.15.2** — a Windows desktop application, not a CLI. Install the MSI from
[crow-eye.com/download](https://crow-eye.com/download) (the free GPL-3.0 engine; the old portable
build is 0.10.1). Live analysis needs Administrator; image/collection analysis is read-only. 0.15.2's
Workday view separates **AI agent** activity from Other, and the **Signals** tab marks programs first
seen on the machine and names each one's Origin (browser host, mark of the web, mail attachment,
archive, installer). Signers are not checked by the desktop parse — say so when relying on an Origin.
ARGUS does not launch GUI tools: run Crow-Eye in its own UI, then bring its case exports
(CSV/JSON/SQLite) into ARGUS with `index_ingest`. Full walkthrough and pass criteria:
[showcases/crow-eye](showcases/crow-eye/README.md).

*First validation (isolated Windows VM, no org data):* install a harmless app at a known time, parse
the host or collection, confirm it appears as first seen with the expected Origin, and open the
Signals row to the source record before trusting the alert.

**Kangal** — macOS only (universal Intel/Apple Silicon binary). `kangal list` shows modules;
`kangal collect --modules chrome,vscode_extensions,launch_items --no-archive` writes gzip JSONL (or
`.json.gz`) locally. Some sources need root or Full Disk Access. `event_time_desc` names where each
timestamp came from, so compare that field before joining two timestamps in a timeline. ARGUS cannot
run the binary on Windows: collect on the Mac, copy the export, decompress the JSONL and
`index_ingest` it on the analysis host.

*First validation (test Mac, dummy data):* create and modify a file at known times, collect, and check
that the output order matches the expected actions and that each row explains its timestamp source.
Keep the output local.

**DFIR-Companion 0.50.0** — a localhost server + dashboard (`http://127.0.0.1:4773/dashboard`) and a
browser capture extension, not a one-shot CLI. Start `dfir-companion.exe` yourself (the Windows zip is
72 MB; Linux AppImage and Docker exist). It ingests SIEM/EDR/KAPE/Chainsaw/Hayabusa/Volatility output,
builds a timeline with findings/IOCs/reports, and exports CSV/JSON/Markdown for ARGUS. 0.50.0 marks a
CVE from a matched Sigma rule as "on CISA KEV" — that is triage context, **not proof the vulnerability
was exploited**. Keep AI providers and org connectors off for the first test.

*First validation (synthetic case):* create a case with two synthetic alerts, one naming a KEV CVE and
one not, and check whether the badge helps you choose where to start.

## The capability that matters most

`juntei` parses **E01 natively on Windows without administrator rights** — the exact gap pytsk3 has
(its wheel has no libewf). Proven on the CFReDS image:

```
E01 images: 1
  ./4Dell Latitude CPi.E01: reading natively (1 NTFS volume)
    E01 segments: 2
Windows systems: 1   N-1A9ODN6ZXK4LQ: .\4Dell_Latitude_CPi
Timezone: UTC   Parser tasks: 50   Total filesize: 1.8 GiB
Results Summary: Succeeded: 34   Not collected / skipped: 16   Failed: 0
Results saved: lab/.tmp/juntei-out/ (86 files / 122.5 MiB)
Incomplete E01 input: 1 read problem(s). Readable results were retained.
```

26 seconds, 34 artifact parsers, one honest read failure (LZNT1-compressed `msxml.dll`) reported rather
than hidden.

**Exit codes:** `juntei` returns **1 when it completed with read problems**. Read its
`Succeeded / Failed` summary, not the return code alone. The toolbox passes the code through unchanged
and the audit log records it.

## Agent interface

```
tool_status                     what is installed, kind, platform support, safety class, network flag
tool_help <id>                  registry entry + ready recipes
tool_probe <id>                 version check (a service reports installed/skipped, it is not launched)
tool_run <id> [args...]         argv list, no shell, bounded output, audited (one-shot tools only)
tool_install <id> [url] [sha]   install a binary release (zip, tar.gz or bare exe)
```

`tool_run` arguments are an **argv array**, never a command string. Output is capped at 200 KB with an
explicit truncation flag, and every call appends to `evals/tool-audit.jsonl` (plus the case's
`actions.jsonl` when `case_id` is supplied). `desktop-app` and `service` entries refuse `tool_run` with
a message that says where to run them instead; their exports are the interface to ARGUS.

`tool_status` fields: `id`, `title`, `purpose`, `kind`, `safety`, `network_on_run`,
`requires_confirmation`, `platforms`, `platform_supported`, `runnable`, `installed`, `bin`, `version`,
`homepage`. The `run_all.py` tool-status check counts only runnable entries supported on this platform.

## Installing / upgrading

```powershell
python -c "import sys; sys.path.insert(0,'mcp/toolbox'); import toolbox_core as tb; print(tb.install('juntei'))"
```

Assets are pinned in `mcp/toolbox/registry.json` with SHA-256. To upgrade, change `version`, `url` and
`sha256` together, then re-install; a mismatch aborts before extraction.

For Python tools the toolbox does not run pip. `tools/fetch_py_tool.py aliens-eye` installs the wheel and
its required dependencies into `.pylibs` (a name-based resolver, two levels deep, no version solving).

For DFIR-Companion the installer extracts the Windows zip and records `dfir-companion.exe`; ARGUS
deliberately does not start it (a server would block `tool_run`). Crow-Eye's installer is vendor-hosted
and email-gated, so it is registered as a `desktop-app` and installed by the operator.

## Adding a tool

1. Add a registry entry: `id`, `title`, `purpose`, `kind` (`binary-release`, `python-module`, `service`
   or `desktop-app`), `platforms` (for example `["win32"]`, `["darwin"]`), `url`, `sha256`,
   `bin_names`, `probe`, `safety`, `network_on_run`, `requires_confirmation`.
2. Install it (if automatable), then `tool_probe` it. A desktop app or service needs no probe; write
   the manual start/export step into `notes` and the skill.
3. Write or extend a skill so the agent knows *when* to reach for it, not just that it exists.
4. If it is network-facing, keep `requires_confirmation: true`. That flag is the difference between a
   forensic tool and an unauthorised scan.

## Limits, stated

- `aliens_eye` results are **leads with confidence scores**, never proof of identity. It is gated behind
  `confirm=true` deliberately.
- `juntei` writes private temporary copies when parsing images: budget GBs on the output volume or pass
  `--temp-dir`.
- Windows-only binaries are pinned. Kangal is registered for `darwin` only and refuses to run on
  Windows; a macOS host can install it with `tool_install` and drive it with `tool_run`.
- Crow-Eye and DFIR-Companion are **GUI/service products**: their value reaches ARGUS through exported
  files (`index_ingest`), not through `tool_run`. Do not expect an argv recipe for them.
- A tool's own version check or badge is not evidence about a case. Record the tool, version and command
  in the finding, and carry every parser/service limitation into the coverage section.
