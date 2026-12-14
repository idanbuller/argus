# T1 - analyst workstation stack

**Status: authored, never run.** This host has no Docker and WSL2 is blocked by policy
(`wsl -l -v` -> `Wsl/E_ACCESSDENIED`). Everything here is written to be ready the moment
`lab/host-prep/Enable-LabHost.ps1` has been run once and Docker Desktop is up.

## What T1 unlocks

| Capability | Why it needs T1 |
|---|---|
| SIFT container | EZ Tools, Plaso, TSK with libewf (the pinned pytsk3 wheel has no EWF) |
| OpenSearch / Dashboards | `argus-index` swaps SQLite for a real search backend behind the same tool contract |
| Timesketch | supertimeline review at scale, the FOR508 timeline section |
| Velociraptor | collection and hunting across hosts, VQL |
| Splunk Free | the detection-as-code target (500 MB/day ingest cap) |

T0 remains fully usable without any of this: the spine, host CSV runner, cloud plane, detection plane and
all 12 graded exercises pass today.

## Order of operations

```powershell
# 1. host prep (elevated, once)
.\lab\host-prep\Enable-LabHost.ps1
# 2. reboot, then
.\lab\host-prep\Check-LabHost.ps1

# 3. bring up the analyst profile only
$env:ARGUS_LAB_ROOT = "E:\ArgusLab"
docker compose -f lab\t1\docker-compose.yml --profile analyst up -d
docker compose -f lab\t1\docker-compose.yml ps

# 4. point the index at OpenSearch (same tools, different backend)
$env:ARGUS_INDEX_BACKEND = "opensearch"
$env:ARGUS_OPENSEARCH_URL = "http://127.0.0.1:9200"
```

The OpenSearch backend exists (`mcp/index/backends.py`, selected by `ARGUS_INDEX_BACKEND=opensearch`).
SQLite stays the default, and an unreachable cluster raises a clear error instead of silently changing
where evidence is written.

## Guardrails

- Every port binds to `127.0.0.1`. This stack is not to be exposed to a LAN, let alone the internet.
- `DISABLE_SECURITY_PLUGIN=true` is acceptable only because of localhost binding. If you ever expose it,
  reverse that first.
- Volumes live under `E:\ArgusLab` so the system disk does not fill; 150 GB is the practical minimum.
- `docker compose down` is not enough after a golden-image experiment: also remove the named volumes.

## Memory

| Profile | Services | Floor |
|---|---|---|
| analyst | SIFT, OpenSearch, Dashboards | 16 GB |
| full | + Timesketch, Redis, Postgres, Velociraptor | 32 GB |
| splunk | + Splunk Free | 8 GB on top |

The SIFT image expects `/dev/shm`; it is mounted, and Docker Desktop's WSL2 backend needs at least 8 GB
assigned in Settings -> Resources.

## Verification checklist for the day it runs

- [ ] `docker compose --profile analyst ps` shows sift and opensearch healthy
- [ ] `docker exec -it argus-sift tsk_version` returns a version (proves TSK inside the container)
- [ ] `curl http://127.0.0.1:9200/_cluster/health` returns `green` or `yellow`
- [ ] `run_all.py` still passes with `ARGUS_INDEX_BACKEND` unset (the backend swap must not break T0)
- [ ] the CFReDS case re-runs inside SIFT with `ewfinfo` on the `.E01` pair, closing the EWF gap

