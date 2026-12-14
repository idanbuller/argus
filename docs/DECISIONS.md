# ARGUS — decision log

**Status:** approved 12 Dec 2026 · supersedes nothing · append-only; change by adding a dated entry.

## D-001 · Host topology — *approved*
Enable **WSL2 + Docker** on the workstation and ascend to lab tier **T1**. T0 (Windows-native) still ships first because it needs no admin and proves the spine.

- Owner action: run `lab/host-prep/Enable-LabHost.ps1` in an **elevated** PowerShell once, reboot, then run `lab/host-prep/Check-LabHost.ps1`.
- Consequence: SIFT container, OpenSearch, Timesketch and Velociraptor become reachable from P2 onward. `argus-index` keeps its SQLite/Parquet fallback so the agent never depends on Docker being up.

## D-002 · Cloud range — *approved*
Provision: **AWS** sandbox + **M365 Developer tenant (E5 sandbox)** + **GCP free tier**. Azure is deferred (no tenant chosen); the Azure adapter is still written, and exercised against recorded/synthetic logs.

- Budget: default cap **$50/month** with budget alarms, SCP/service quotas on expensive services, and `terraform destroy` as a mandatory step in every pack's teardown.
- M365 E5 developer tenant is $0 and is the only place the UAL/Graph playbooks are exercised live.

## D-003 · Detection stack — *approved*
**Splunk-first.** Sigma is the authoring format; Sigma→SPL is the primary translation, Sigma→EQL/Lucene secondary.

- Splunk Free (500 MB/day) is the lab target; HEC ingest from the telemetry fabric.
- Splunk ESCU (Apache-2.0) is the content reference; we do not redistribute Elastic rules (Elastic Licence 2.0).

## D-004 · Autonomy — *approved*
Default **R0 (read) + R1 (collect)**. **R2 (modify)** is permitted **only** on lab assets, with an in-session confirmation. **R3 (production containment)** requires a named human, a recorded rationale, and dual approval through the human-only CLI.

- Enforcement: the R-level lives in `CASE.yaml`, is written by `argus` CLI, and every mutating tool re-checks it server-side. The prompt cannot raise its own level.

## D-005 · Start scope — *approved*
Begin **P0 + P1**: host-prep runbook, repo skeleton, `argus-case` + `argus-index` spine, the DSH preset, four skills, and one public CFReDS case solved end-to-end with citations and a re-verifiable bundle.

## Open (not blocking P1)
- O-1 · Azure tenant: none. Revisit after P3.
- O-2 · Naming: `ARGUS` is a working codename; rename before any public commit.
- O-3 · Model route for deep analysis: currently `deepseek-flash` at low reasoning effort. Revisit at P2 when memory/timeline reasoning is exercised.
