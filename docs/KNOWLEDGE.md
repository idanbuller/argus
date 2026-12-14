# Knowledge index — ATT&CK with citations

`argus_knowledge` answers *"what is this behaviour called, and where is it documented?"* from a local index.
No model, no GPU, no network at query time.

```powershell
python tools\build_knowledge.py     # downloads ATT&CK STIX (55 MB) and indexes it
knowledge_status                     # 706 techniques
knowledge_search {"query": "service ticket cracked offline"}
```

## What is indexed

| Source | Documents | Where |
|---|---|---|
| MITRE ATT&CK enterprise techniques (STIX) | **706** | `evals/knowledge.sqlite` (FTS5) |
| local notes / playbooks | add via `add_documents()` | same table, `source` column |

Ranking is BM25 over an FTS5 index. Queries try **AND first** (a document mentioning every term) and fall
back to OR, which fixed the obvious failure where a rare third word outranked the real answer.

## Verified queries

```
"kerberoasting"                -> T1558.003 Kerberoasting
"clear windows event log"      -> T1685.005 Clear Windows Event Logs
"lsass credential dumping"     -> T1003.001 LSASS Memory
"powershell encoded command"   -> T1027.010 Command Obfuscation
```

Every hit returns `id`, `title`, `source`, `url` and a short `excerpt` — so a report can say
`T1558.003 (Kerberoasting — MITRE ATT&CK)` with a link, rather than a remembered guess.

## Deliberate limits

- **Lexical, not semantic.** Ask with the words a technique uses. Embeddings would need a model on the host;
  that trade was made on purpose.
- **ATT&CK is not evidence.** A citation explains the class of behaviour; only case evidence proves the
  behaviour happened. The skill says this explicitly.
- The 55 MB STIX file lives under `lab/data/datasets/` and the SQLite index under `evals/`; both are
  git-ignored and rebuilt by one command.

## Bug worth noting

A `…` character in the SQL snippet was mangled to `ג€¦` by a PowerShell `Set-Content` round-trip — the same
class of encoding damage this repo has hit before on Markdown. `tools/fix_encoding.py` repaired it, and the
lesson stands: edit Python and Markdown with the editor, not the shell.
