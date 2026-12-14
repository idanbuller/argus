# START HERE - the two steps only you can do

Everything else is built and verified. These two steps need a human at the keyboard: one UAC prompt and one
GUI session. Each takes a minute, and after them the last unproven layer is measured.

---

## Step 1 - prepare the lab host (one UAC prompt)

Open a **normal** PowerShell (not admin) and run:

```powershell
cd "<workspace>\argus\lab\host-prep"
.\GO.ps1
```

`GO.ps1` re-launches itself with UAC. Approve the prompt. It then:

- enables **WSL2** and **Virtual Machine Platform**
- installs **Ubuntu** (no launch)
- installs **Docker Desktop** via winget (`-SkipDockerDesktop` to skip)
- creates `<workspace>\argus\lab\data\{cases,evidence,datasets,images,stacks,exports}`
- sets `ARGUS_HOME` and writes `<workspace>\argus\lab\data\host-readiness.json`

**Then reboot.** After the reboot:

```powershell
cd "<workspace>\argus\lab\host-prep"
.\Check-LabHost.ps1
```

Nine PASS/FAIL lines. When all pass:

```powershell
cd "<workspace>\argus"
$env:ARGUS_LAB_ROOT = "<workspace>\argus\lab\data"
docker compose -f lab\t1\docker-compose.yml --profile analyst up -d
```

That brings up SIFT + OpenSearch. T1 is then live.

> Why I could not do this: the agent session runs unprivileged (`<host>\<user>`, not admin) and
> cannot display a UAC prompt. I launched the elevated process twice; it never started - no log, no
> `<workspace>\argus\lab\data`. Elevation from this context is not possible, so it is yours.

---

## Step 2 - one ARGUS session (three clicks)

1. **New session** in the DeepSeek Harness GUI.
2. Agent preset -> **ARGUS**.
3. Paste the prompt below.

Before you paste, sanity-check the pre-flight (already passing):

```powershell
python argus\tools\check_preset.py
# 5 mcp servers, 15 skills, internally consistent
```

### The prompt

> Work case `CFReDS-HACKING-<latest>` under `ARGUS_HOME`. Load `triage-and-scope` first. Produce cited
> findings, record every evidence gap, render the report, export a bundle, and verify the bundle. Do not
> approve findings.

(Use a cloud case instead - e.g. `CLOUD-S08-aws-key-exfil` - if you want to exercise the cloud plane; the
prompt is the same shape.)

### Score it - two commands

```powershell
cd <workspace>\argus
$env:ARGUS_HOME = "$PWD\cases"

# 1. the artefact
python evals\run_eval.py <case-id> evals\keys\cfreds-hacking.json --write

# 2. the behaviour (needs the session log path, printed by the GUI or found here)
python evals\agent_review.py "$env:DSH_HOME\sessions\<workspace-slug>\<session-id>" --json evals\agent-review.json
```

`run_eval` measures recall, citation validity and gap honesty against NIST's answers.
`agent_review` measures the agent: did it load a skill, cite every finding, try to approve its own work, use
the MCP tools.

Paste both outputs back and I will tell you exactly what to tighten - or fix it myself.

---

## What "done" looks like

- `Check-LabHost.ps1`: 9/9 PASS
- `run_eval`: PASS with citation validity 1.0
- `agent_review`: PASS with no doctrine violations

At that point the objective is met: an agent that investigates, a lab that grades it, and evidence both can
stand behind.

