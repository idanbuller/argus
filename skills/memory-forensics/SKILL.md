---
name: memory-forensics
description: Analyse a memory image for injected code, hidden processes and credentials, and state the acquisition limits honestly.
whenToUse: A memory image (raw, LiME, WinPmem, hiberfil, pagefile, crash dump) is in scope.
---

# Memory forensics

Memory answers questions disk cannot: what was running when it was captured, what code was never
written to disk, and which credentials were live. It also expires — treat every image as already stale.

## Order

1. **Provenance first.** Acquisition tool, method, time, and whether the image is raw, AFF4 or a
   hibernation file. Compute and register the hash before loading it.
2. **Baseline the OS.** `windows.info` / `banners`: version, build, timezone, uptime, capture time.
   Every later timestamp is interpreted against this.
3. **Processes, then modules.** `pstree` for ancestry anomalies (a `svchost.exe` whose parent is not
   `services.exe`), then `cmdline`, `envars`, `dlllist` (unsigned or path-less DLLs).
4. **Injection.** `malfind` for RWX regions with MZ headers; dump and hash suspicious regions, and
   describe *why* the region is anomalous, not just that it exists.
5. **Network and credentials.** `netscan` (C2 sockets), `hashdump`, `lsadump` — but only report
   credential material as an artefact, never paste secrets into the report.
6. **Volatility 3 handles symbols**; MemProcFS is better for browsing. Use whichever the case needs and
   record the version: plugin output differs across releases.

## Rules

- **Absence of a process is not evidence of absence** if the image came from a live, busy system: processes
  can exit between pages.
- Compare against a **baseline image** from the same build when possible; "unusual" needs a reference.
- Hibernation files are compressed: convert them, and record both hashes (original and converted).
- Dumped code is evidence, not a sample to run. Never execute it.

## Deliverable

Process tree with anomalies highlighted · injected regions with hashes and a reason · network sockets
with peer attribution · credential exposure statement · explicit statement of what memory could not show
(e.g. a process that exited before capture).
