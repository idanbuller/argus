# TOOLBOX - external tools on demand

Third-party forensic tools are integrated through **one registry**, not per-tool code. The agent calls
`argus_toolbox`; it never shells out to a binary the registry does not know.

## What is installed

| Tool | Version | Kind | Safety | Used for |
|---|---|---|---|---|
| **juntei** (Yamato-Security) | 1.3.0 | binary | read-only | 48 Windows artifacts; **native E01/VHDX parsing without admin**; event-log carving; persistence hunting; YARA |
| **evtx_dump** (omerbenamram) | 0.17.0 | binary | read-only | fast `.evtx` → JSONL |
| **aliens_eye** (arxhr007) | 2.12.0 | python | **network-OSINT, needs `confirm=true`** | username enumeration leads |

Installed under `tools/ext/<id>/`, with resolved binary paths, source URL and SHA-256 in
`tools/ext/installed.json`. `tools/ext/` is git-ignored: binaries are re-installable, not committed.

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
tool_status                     what is installed, safety class, network flag
tool_help <id>                  registry entry + ready recipes
tool_probe <id>                 version check
tool_run <id> [args...]         argv list, no shell, bounded output, audited
tool_install <id> [url] [sha]   install a binary release (zip or bare exe)
```

`tool_run` arguments are an **argv array**, never a command string. Output is capped at 200 KB with an
explicit truncation flag, and every call appends to `evals/tool-audit.jsonl` (plus the case's
`actions.jsonl` when `case_id` is supplied).

## Installing / upgrading

```powershell
python -c "import sys; sys.path.insert(0,'mcp/toolbox'); import toolbox_core as tb; print(tb.install('juntei'))"
```

Assets are pinned in `mcp/toolbox/registry.json` with SHA-256. To upgrade, change `version`, `url` and
`sha256` together, then re-install; a mismatch aborts before extraction.

For Python tools the toolbox does not run pip. `tools/fetch_py_tool.py aliens-eye` installs the wheel and
its required dependencies into `.pylibs` (a name-based resolver, two levels deep, no version solving).

## Adding a tool

1. Add a registry entry: `id`, `title`, `purpose`, `kind` (`binary-release` or `python-module`),
   `url`, `sha256`, `bin_names`, `probe`, `safety`, `network_on_run`, `requires_confirmation`.
2. Install it, then `tool_probe` it.
3. Write or extend a skill so the agent knows *when* to reach for it, not just that it exists.
4. If it is network-facing, keep `requires_confirmation: true`. That flag is the difference between a
   forensic tool and an unauthorised scan.

## Limits, stated

- `aliens_eye` results are **leads with confidence scores**, never proof of identity. It is gated behind
  `confirm=true` deliberately.
- `juntei` writes private temporary copies when parsing images: budget GBs on the output volume or pass
  `--temp-dir`.
- Windows-only binaries are pinned. Linux/macOS assets exist for both projects; add a second registry
  entry per platform rather than guessing.
