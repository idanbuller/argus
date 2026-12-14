---
name: windows-execution-artifacts
description: Reconstruct program execution on Windows from Prefetch, ShimCache, Amcache, SRUM, UserAssist, BAM/DAM and event logs, and reconcile the sources when they disagree.
whenToUse: A Windows host is in scope and you need to know what ran, when, as whom, and from where.
---

# Windows execution artifacts

No single artifact proves execution. Each has a different blind spot, and the conflict between them is often the most interesting evidence.

## Source matrix

| Source | Proves | Blind spots |
|---|---|---|
| Prefetch (`.pf`) | First/last run, run count, referenced files/volumes | Disabled on servers by default; 8-entry retention on Win10/11 can evict; deletions are the attacker's first move |
| ShimCache (AppCompatCache) | Path existed and was likely executed; last modified time | Not execution proof by itself; entries persist for files that never ran |
| Amcache | Inventory + first-seen; SHA-1 for many entries | Not execution-time reliable; inventory of dropped files |
| SRUM | Per-process network/CPU over time, user SID | Needs ESE parsing; 30–60 day retention |
| UserAssist | GUI launches, run count, last run (ROT13) | Explorer-launched only |
| BAM/DAM | Background/service execution times | Sparse, easy to clear |
| Security 4688 / Sysmon 1 | Full command line, parent, user, hash | Requires audit policy / Sysmon; often the only place with arguments |
| PowerShell 4104/4103 | Script blocks and transcripts | Only if logging enabled; truncation at 1 KB per block |

## Procedure

1. Establish the **host time base**: timezone, last boot, clock skew (compare a known event to a file timestamp). Every later timestamp is relative to this.
2. Enumerate accounts and sessions first — execution without an account is rare.
3. Pull each source into a table: `timestamp | source | image path | user | parent | hash | command line`.
4. **Reconcile.** For each executable of interest, state which sources agree, which are silent, and what that silence means. Silence in a source that should have recorded it is a lead (cleared log, disabled prefetch, deleted file).
5. Pivot on **hash and path**, not just name. `svchost.exe` in `C:\Temp` is a different animal.
6. Check the **directory** for the dropped binary: `$MFT`/`$UsnJrnl` creation time and the `Zone.Identifier` ADS (mark-of-the-web) are usually more decisive than any execution artifact.
7. Record findings with `finding_add`, citing the exact evidence id and, where possible, the record (`E-001#Amcache.hve`).

## Traps

- **Timestomping.** `$STANDARD_INFORMATION` is user-writable; `$FILE_NAME` is not. If SI is earlier than FN by more than a copy would explain, say so and check `$UsnJrnl`.
- **Prefetch deletion** is itself an event: check `$UsnJrnl` for `.pf` deletions and the `ReadyBoot`/`Prefetch` directory timestamps.
- **LOLBins** (`rundll32`, `regsvr32`, `mshta`, `wmic`, `certutil`) are legitimate. Judge the arguments, parent, and destination, not the binary name.
- **WMI persistence** leaves no executable path — check `OBJECTS.DATA`, `Repository` file times, and Sysmon 19/20/21.

## Self-check

Before you assert "X executed at T": can you name two independent sources, and did you explain why the other sources are silent? If not, downgrade the claim to a hypothesis and say what would settle it.
