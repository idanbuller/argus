---
name: powershell-wmi-defense
description: Reconstruct PowerShell and WMI abuse from logs, transcripts and repository artefacts, and say what logging was missing.
whenToUse: The case involves encoded commands, WMI persistence, ScriptBlock logging, or "fileless" activity.
---

# PowerShell and WMI abuse

Both are legitimate admin surfaces. The evidence question is **what the arguments were**, and that is a
logging-configuration question before it is an analysis question.

## What each log gives you

| Source | Contains | Blind spot |
|---|---|---|
| 4688 with command line | the invocation | requires audit policy; arguments often truncated |
| 4104 ScriptBlock | the code actually executed, after de-obfuscation | needs ScriptBlock logging; 1 KB per block, split across events |
| 4103 ModuleLogging | pipeline execution per module | verbose, rarely enabled fleet-wide |
| Transcription | full console session | needs transcription policy + a writable share |
| WMI-Activity (5857/5860/5861) | provider operations, permanent subscription registration | noisy; correlation ids required |
| Sysmon 19/20/21 | WmiEvent filter/consumer/binding creation | needs Sysmon with WMI config |

## Procedure

1. **Establish which logging was on** before interpreting silence. A missing 4104 is a policy gap, not innocence.
2. Reassemble **4104 fragments** by `ScriptBlockId` + message number; the decoded payload is usually in the last fragment.
3. Deobfuscate separately from execution proof: a decoded script in a log proves the code ran, not that it succeeded.
4. For WMI persistence, the trio is filter + consumer + binding. `__EventFilter`, `CommandLineEventConsumer`,
   `ActiveScriptEventConsumer` in `root\subscription`. Artefacts live in `OBJECTS.DATA` (repository) — the file
   change time matters more than any single record.
5. Pivot on **parent and child**: `WmiPrvSE.exe` spawning `powershell.exe` is the canonical WMI execution chain;
   `wmiprvse.exe` spawning anything unusual is worth a finding.

## Traps

- Base64 alone is not malicious: `-enc` with a long blob and no legitimate parent is.
- ScriptBlock logging can be disabled by policy; the attacker does not need to defeat it, only to wait.
- The repository retains commands after the subscription is deleted. Do not conclude "cleaned up".

## Deliverable

Invocation chain (parent → child) · decoded command with its source event id · persistence mechanism with
repository artefact · explicit statement of which logging was absent.
