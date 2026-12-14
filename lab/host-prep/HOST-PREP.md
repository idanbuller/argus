# P0 · Lab host preparation (T1)

**Goal:** turn this workstation into an analyst box that can run SIFT, OpenSearch, Timesketch and Velociraptor in containers, with evidence stored on `E:`.

**Time:** ~20 minutes + one reboot + WSL Ubuntu first-run (5 min).

## What you run, in order

1. **Elevated PowerShell** (Win+X → *Terminal (Admin)*), then:

   ```powershell
   cd <workspace>\argus\lab\host-prep
   .\Enable-LabHost.ps1 -DryRun      # read-only sanity check first
   .\Enable-LabHost.ps1              # the real thing
   ```

   The script enables `Microsoft-Windows-Subsystem-Linux` and `VirtualMachinePlatform`, updates the WSL kernel, sets WSL2 as default, installs Ubuntu (no launch), installs Docker Desktop via winget unless `-SkipDockerDesktop`, creates `E:\ArgusLab\{cases,evidence,datasets,images,stacks,exports}`, and writes `E:\ArgusLab\host-readiness.json`.

2. **Reboot.**

3. Launch **Ubuntu** once from the Start menu; create the UNIX user. Then back in a normal PowerShell:

   ```powershell
   .\Check-LabHost.ps1
   ```

   Expect `WSL2: ok`, `docker: ok`, `compose: ok`, and ≥150 GB free on `E:`.

4. In Docker Desktop → Settings → Resources: give it **at least 8 GB RAM / 4 CPUs**, and set the disk image location to `E:\ArgusLab\images` so `C:` does not fill up.

## Why not just containers on Windows?

SIFT, Timesketch and the Zeek/Malcolm stack are Linux-native. Running them under WSL2 keeps one kernel and one Docker engine, and lets `argus-index` speak the same API whether it talks to OpenSearch in Docker or to the SQLite fallback.

## Fallback if WSL2 is blocked by policy

The agent stays fully usable at **T0**: `argus-index` uses SQLite + Parquet, `argus-host` uses native Windows binaries (EZ Tools, Hayabusa, Chainsaw, Volatility), and `argus-cloud` is pure API. Only Velociraptor-at-scale, Timesketch and OpenSearch are lost. Nothing in the preset changes; only the backend URL does.

## Disk plan (E: has ~700 GB)

| Path | Purpose | Budget |
|---|---|---|
| `E:\ArgusLab\cases` | live case directories (`ARGUS_HOME`) | 50 GB |
| `E:\ArgusLab\evidence` | registered originals, read-only | 200 GB |
| `E:\ArgusLab\datasets` | CFReDS / Digital Corpora / MemLabs / DFIR-Metric | 250 GB |
| `E:\ArgusLab\images` | Docker/WSL virtual disks | 100 GB |
| `E:\ArgusLab\stacks` | compose files for SIFT/OpenSearch/Timesketch/Splunk | small |
| `E:\ArgusLab\exports` | evidence bundles for verification | 50 GB |

## Verification that matters

A host is "ready" only when **all** of these are true:

- [ ] `wsl -l -v` shows Ubuntu on **VERSION 2**
- [ ] `docker run --rm hello-world` succeeds
- [ ] `docker compose version` succeeds
- [ ] `E:` has ≥150 GB free and Docker's disk image lives there
- [ ] `ARGUS_HOME` is set (User scope) and `E:\ArgusLab\cases` exists
- [ ] `Get-MpPreference | Select ExclusionPath` includes `E:\ArgusLab` (defender scanning 200 GB of evidence images makes everything slow — add the exclusion deliberately, and only for this tree)

The last item is a real decision, not a checkbox: excluding the evidence tree from AV is normal for a forensic workstation, but it means you must treat anything you extract as untrusted. The agent never executes evidence; `argus-host` only parses it.
