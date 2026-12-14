# READY - can I use ARGUS now?

Run this any time:

```powershell
cd <workspace>\argus
$env:PYTHONPATH = "$PWD\.pysite"
python tools\readiness.py
```

It prints every area with OK / TODO. Current output, and what each line means:

| Area | State | Meaning |
|---|---|---|
| MCP planes | OK | 9 servers, 50 tools wired into the preset |
| skills | OK | 19 playbooks valid |
| external tools | OK | juntei, evtx_dump, aliens_eye installed and probing |
| intel providers | OK | 7/10 live; URLScan and abuse.ch await keys |
| gate | OK | 25/25 checks |
| Docker daemon | TODO | installed, not running - needs the reboot |
| reboot pending | TODO | WSL2 features enabled, waited on a restart |
| lab root | TODO | `<workspace>\argus\lab\data` created by `GO.ps1` |

---

## What already works - start here

The **agent and all nine planes work today**, without Docker, without admin:

- case management with the citation gate and human approval
- evidence custody: SHA-256, append-only logs, verifiable bundles
- host forensics on real images (`pytsk3`, `.evtx`/`.evt`, hives)
- juntei over E01/VHDX, evtx_dump, aliens_eye
- cloud IR over exports (5 providers, identity chain, coverage audit)
- detection engineering (Sigma -> SPL/KQL, back-test, ATT&CK coverage)
- intel enrichment (7 live sources), email/phishing triage, HTML reports
- Splunk search + HEC (against a real instance, once one exists)

**First session:** new chat -> preset **ARGUS** -> the prompt in `docs/AGENT-RUN.md`. That is the only step for T0.

---

## The three host steps (in order)

### 1. Reboot

WSL2's features are enabled but not active. Nothing Docker-related works until this happens.

### 2. Finish host prep

```powershell
cd <workspace>\argus\lab\host-prep
.\GO.ps1                 # idempotent: lab tree, ARGUS_HOME, WSL user if needed
.\Check-LabHost.ps1      # expect 9 PASS
```

If Docker Desktop is already installed (it is, 4.102.0), `GO.ps1` skips it. If `Check-LabHost` reports
Docker not responding, start Docker Desktop once from the Start menu.

### 3. Bring up the stack

```powershell
cd <workspace>\argus
docker compose -f lab\t1\docker-compose.yml --profile analyst up -d   # SIFT + OpenSearch + Dashboards
```

Add later, one at a time:

```powershell
... --profile full up -d      # + Timesketch, Redis, Postgres, Velociraptor   (~18-20 GB RAM)
... --profile splunk up -d    # + Splunk Free                                 (needs 48 GB+ RAM total)
```

RAM guidance: `analyst` fits this machine; `full` is borderline with other apps open; **Splunk belongs on a
separate box** at 32 GB.

---

## Known gaps, stated rather than hidden

1. **The compose stack has never been started.** Velociraptor needs `velociraptor config generate` first -
   its service will fail on the first `up` until that exists. Timesketch needs DB migrations on first boot.
2. **OpenSearch backend is tested against a stub**, not a real cluster. Expect to fix a mapping detail.
3. **URLScan** key pending (account too new) and **abuse.ch** key pending - those sources report
   `UNAVAILABLE`, which is the correct behaviour and should be listed as a coverage gap.
4. **Splunk Free** is 500 MB/day; the detection loop must respect that.
5. **The agent itself is unmeasured.** Every plane is tested; the model-in-the-loop is not. `evals/run_eval.py`
   and `evals/agent_review.py` are the instruments, and they need one real session to score.

---

## Definition of "usable as a whole"

- [x] 9 planes, 50 tools, 19 skills, 25/25 gate
- [x] real evidence answered (NIST CFReDS: 13/13, 6/6, 2/2, 2/2, 1/1)
- [x] intel + email + reporting live
- [ ] one ARGUS session scored by `run_eval` and `agent_review`  ג† your 3 clicks
- [ ] Docker reboot + `Check-LabHost` 9/9
- [ ] `analyst` profile up; SIFT parses the `.E01`

Two of the three unchecked items are a reboot; the third is starting a chat.

