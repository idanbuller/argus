# ARGUS — An IR / DFIR / Detection Engineering / Threat Hunting Agent + Lab
### Master build plan v1.0 — for Idan Buller
**Date:** 12 December 2026 · **Status:** plan only, no build started · **Ask:** approve, correct, or cut

> *Argus Panoptes: the hundred-eyed watchman. Working codename only — alternatives at §11.*

---

## 0. TL;DR

**What I want to build:** one agent, three planes, one lab.

- **The agent** — `ARGUS` — a DeepSeek Harness agent preset with a evidence-first doctrine, ~8 MCP tool servers, ~15 SANS-shaped playbooks (skills), 6 specialist subagents, and a human approval gate that the model cannot bypass. It runs in this GUI, on this Windows machine, from day one.
- **The three planes** — (1) **Host & memory** (FOR508 territory: Windows artifacts, memory, timelines, anti-forensics); (2) **Cloud** (FOR509 territory: M365/Graph, Azure, AWS, GCP, Kubernetes, Google Workspace — this is the plane every existing open-source agent lacks); (3) **Detection & Hunt** (Sigma/SPL/KQL as code, ATT&CK coverage, hypothesis-driven hunts, purple-team loop).
- **The lab** — a reproducible, *graded* range: telemetry fabric + adversary emulation + 14 scenario packs with ground-truth answer keys + public evidence corpora + a free-tier multi-cloud range. It exists to **score the agent**, not just to demo it.

**The single most important finding from the research:** SANS FOR508 now teaches an open-source agentic DFIR platform — **Valhuntir** (AppliedIR) — whose architecture is published as a "definitive reference". It solves the SIFT-side problem well: case directory, findings state machine (`DRAFT → APPROVED/REJECTED`, human-only via CLI), MCP gateway, denylist-protected tool exec, forensic RAG, OpenSearch indexing. **We should not reinvent that.** We should adopt its invariants, reuse its components where they run, and build the three things it does not do: **cloud evidence, detection engineering, and a scoring lab.**

**Why this matters for you specifically:** you already hold GCFA and GCFR (both with the class Challenge Coin), you run detection-as-code in Splunk ES at Playtika, and you write public IR breakdowns. You are not the beginner this tool needs to teach — it needs to *keep up with you*, cover the cloud gap your own FOR509 brief identifies, and be defensible enough to put in front of counsel.

**Effort:** 12 weeks part-time (≈15 h/week) or 6 weeks full-time. **Cash:** $0–60/month with guardrails (plus optional cloud range).

---

## 1. What I actually read (and what it changes)

| Source | What it gave us | Design consequence |
|---|---|---|
| [SANS FOR508](https://www.sans.org/cyber-security-courses/advanced-incident-response-threat-hunting-training) — 6 days, 35 labs, GCFA (82 q / 180 min / 71%) | Six sections: IR & hunting · intrusion analysis · memory · timeline · enterprise/anti-forensics · APT capstone (30+ systems). Named tools: KAPE, Velociraptor, Volatility, MemProcFS, Plaso, MFTECmd, Timesketch, Arsenal Image Mounter, `vshadowmount`, Elastic, **REMnux MCP**, **Valhuntir**, HITL review of AI findings | The lab must reproduce all six sections, including the anti-forensics/NTFS depth most home labs skip. The agent must be *taught* to distrust timestamps. |
| [SANS FOR509](https://www.sans.org/cyber-security-courses/enterprise-cloud-forensics-incident-response) — 6 days, 23 labs, GCFR (82 q / 180 min / 64%) | M365 UAL + Graph · Azure (RBAC, managed identity, Run Command abuse, snapshots, flow logs, KQL) · AWS (Organizations, CloudTrail/Lake, GuardDuty, EBS snapshots, VPC flow, S3 access logs, Lambda/Step Functions event-driven IR) · Kubernetes (audit, etcd, escape) + Google Workspace (UAL, OAuth, Vault, Investigation Tool) · GCP (org/folder/project IAM, data-access logs, service-account impersonation) · multi-cloud capstone | The cloud plane is **six distinct evidence models**, not one. Tools must be per-provider adapters behind one query interface. |
| Your FOR509 books + workbook (local, full text) | 23 lab titles verbatim (Lab 1.1 SOF-ELK → Lab 5.4 beacons/VPC flow), lab-by-lab attack narratives, the "Iron Fist" capstone, SOF-ELK as the analysis platform, RITA for beacons, `jq`-heavy CLI workflow | Scenario packs should mirror these lab *shapes* (rogue VM, S3 exfil, K8s container compromise, Workspace BEC/OAuth/exfil, beaconing) because they are the canonical cloud cases. |
| [Valhuntir architecture](https://github.com/AppliedIR/sift-mcp/blob/main/ARCHITECTURE.md) (AppliedIR, open source, taught in FOR508) | Gateway on SIFT :4508; stdio backends; case dir with `findings.json`/`timeline.json`/`evidence_access.jsonl`; `F-{examiner}-NNN` IDs; DRAFT→APPROVED only via human CLI; OpenSearch MCP with 15 parsers; RAG over Sigma/ATT&CK/Atomic/KAPE/Velociraptor/LOLBAS/GTFOBins; wintools-mcp on Windows :4624 | **This is our reference architecture.** Copy the invariants (structure, custody log, approval gate, denylist) rather than inventing a private format. |
| [DFIR-Metric](https://github.com/DFIR-Metric) (arXiv 2505.19973, 2025) | Benchmark: 500 disk/memory cases from NIST CFTT + 150 CTF-style multi-step tasks + theory questions | We get an **external, citable benchmark** for the agent. Any claim of "best" must survive it. |
| Your public profile — [LinkedIn](https://www.linkedin.com/in/idan-buller/) | GCFA (FOR508, Jess Garcia, Challenge Coin) · GCFR (FOR509, Challenge Coin) · Detection Engineer Team Leader, Playtika · "Detection-as-Code: CI/CD on Splunk ES" talk · Medium *Incident Response Games* series (Emotet/Squiblydoo; PythonStealer — Mshta + WMI event-subscription persistence) · INE Certified Incident Response Responder · HIT | The agent should speak your dialect: **Sigma→SPL** as first-class, detection CI, WMI/PowerShell/LOLBin fluency. Reports must be publishable (your blog standard). |
| Your *Flight Recorder* brief (local) | The thesis: cloud forensics fails on capture, custody, coverage; containers explicitly out of scope in FOR509; "evidence debt" as a number | The agent gets a **"capture-first" mode**: what evidence *would* have existed, and what to arm before the next incident. Scenario S12 tests exactly this. |
| Open-source tooling scan | Velociraptor+its [MCP server](https://github.com/socfortress/velociraptor-mcp-server), Hayabusa, Chainsaw, KAPE/EZ tools, Volatility3, MemProcFS, Plaso/Timesketch, Zeek/Arkime/Malcolm, [Sigma + its QA pipeline](https://blog.sigmahq.io/sigmahq-quality-assurance-pipeline-d99eaba1760e), [Splunk Attack Range v5](https://www.splunk.com/en_us/blog/security/splunk-attack-range-v5-security-lab-guide.html), Atomic Red Team, CALDERA, [Stratus Red Team](https://github.com/DataDog/stratus-red-team), CloudGoat, [SIFT container](https://hub.docker.com/r/xboarder56/sift-workstation), [REMnux MCP](https://github.com/REMnux/remnux-mcp-server), [NIST CFReDS](https://cfreds.nist.gov/), Digital Corpora, MemLabs | We compose; we only build the glue and the gaps. Everything below is a named, licenced, maintained project. |

### 1.1 Licence and version corrections (these changed the build)

A second pass over every tool's licence and current release produced five corrections worth stating up front, because each one would have bitten us mid-build:

- **KAPE is no longer free for commercial use** (withdrawn 1 Jan 2026). We therefore build the host plane on **Eric Zimmerman's tools (MIT)** plus the **KapeFiles target definitions (MIT)** driven by our own collector, and treat KAPE as a personal/lab-only convenience. This is a better design anyway: direct CLI calls are scriptable and version-pinnable.
- **TheHive 5 is no longer open source** (freemium, read-only without a licence). If we ever need a case-management UI beyond our own portal, it is **DFIR-IRIS (LGPL)**.
- **Elastic's detection rules are Elastic Licence 2.0, not OSI.** Fine for lab use, but we don't redistribute them into a product; Sigma stays the portable format, and **Splunk ESCU (Apache-2.0)** is the reference for SPL content.
- **`sigmac` is dead; pySigma / sigma-cli 4.1 is the path.** Also: Volatility 3 is at **2.28.2** (this machine has 2.8.0 — upgrade before P2), and Volatility's VSL licence means we call the CLI rather than vendor the code.
- **Google's `cloud-forensics-utils` and AWS's `aws-incident-response` are dormant** (last release Dec 2024). That is the strongest possible confirmation of the gap your FOR509 brief describes: the cloud collection layer has no maintained open-source home, so the `argus-cloud` adapters are genuinely ours to write.

Two pieces of prior art also entered the plan: **TRUDI** and **mulder-dfir** are early autonomous SIFT agents that call every tool through MCP and publish per-run scores — close cousins of what we're building, and worth reading before P1 so we don't rediscover their mistakes. And the ACM 2026 study *Unplugged from the Cloud* found open-weight local agents materially lag hosted models on the DARPA OpTC evidence — which is why §3.7 routes analysis to a strong model and keeps the deterministic work in code.

Adoptable rather than buildable, per the same scan: `sigma-mcp-server`, `misp-mcp`, `opencti-mcp`, and the Velociraptor MCP servers. Our intel and detect planes should be thin wrappers over these, not new implementations.

**One integrity note up front:** the FOR509 text in this workspace is copyrighted SANS courseware. The plan treats it as *your* personal study reference to derive an **artifact/TTP ontology and lab shapes** — not as text to embed in a shipped product. Facts aren't copyrightable; paragraphs are. I'll keep derived knowledge in our own words with our own structure.

---

## 2. What "best" means — eight design laws

Any tool can run Volatility. The differentiators, in priority order:

1. **Citation or silence.** Every finding carries `artifact → file + offset/record + SHA-256 + query that produced it`. No resolvable pointer, no claim. This is the only defence against a confident-sounding fabrication in a report that may end up in litigation.
2. **The graph owns the truth; the model writes prose.** Entities (identity → host → process → network → artifact) live in a deterministic store. The LLM narrates. It cannot invent an edge that wasn't inserted by a tool.
3. **Human approval is structural, not prompt-based.** Findings stage as `DRAFT`. Approval is a filesystem action performed by a separate CLI a model cannot call (Valhuntir's invariant #6). We keep it.
4. **Evidence is hostile input.** A malware sample, a phishing email, or a CloudTrail `userAgent` can contain "ignore previous instructions". All evidence text enters the agent as *quoted, delimited data*, never as instructions. This is a hard rule in the persona and in every parser.
5. **Read-only by default.** Autonomy is a ladder (R0–R3, §3.5), not a toggle. Containment (isolate host, disable key, revoke session) requires R3 + a named human approval + a recorded rationale.
6. **Coverage is a number.** Every case reports what was *not* available: log gaps, retention windows, uncollected hosts. The agent must say "I cannot answer this" as fluently as it answers.
7. **Deterministic where possible, generative only where necessary.** Parsing, hashing, timeline construction, IOC extraction, Sigma evaluation = code. Hypothesis, narrative, prioritisation, report prose = model.
8. **Everything is scored.** A lab without an answer key is a demo. A claim of "best" without DFIR-Metric + our own rubric is marketing.

---

## 3. The agent — `ARGUS`

### 3.1 Anatomy

```
                    ┌──────────────────────── DeepSeek Harness GUI ────────────────────────┐
                    │  preset "argus"  ── persona/doctrine ── skills ── subagents ── workflows │
                    └───────────────┬──────────────────────────────────────────────────────┘
                                    │ MCP (streamable HTTP or stdio)
        ┌───────────────┬───────────┼────────────┬───────────────┬──────────────┬─────────────┐
        ▼               ▼           ▼            ▼               ▼              ▼             ▼
   argus-case      argus-host   argus-memory  argus-cloud    argus-detect   argus-intel   argus-index
   (case, custody, (Windows     (Vol3,        (AWS/Azure/    (Sigma/SPL/    (OpenCTI,     (OpenSearch
    findings,       artifacts,   MemProcFS,    GCP/M365/K8s   KQL authoring,  MISP, ATT&CK,  or SQLite/
    report,         KAPE, EZ,    Plaso,        adapters,      rule tests,     RE knowledge,  Parquet
    approval gate)  Hayabusa)    Timesketch)   graph)         ATT&CK matrix)  RAG)          fallback)
        │                                                                                        │
        └────────────── case directory (immutable evidence/ + append-only audit) ───────────────┘
```

**Why a gateway rather than 8 direct connections:** one endpoint, one auth surface, one tool catalogue to audit, and DSH's MCP client bundle only has to point at it. We follow Valhuntir's `sift-gateway` pattern (Streamable HTTP MCP in, stdio subprocesses out). For Tier 0 on this machine, the gateway is a single Python process exposing stdio — no Docker, no admin.

### 3.2 The tool planes

| Plane | Server | Tools (bounded, ~40 total) | Built on |
|---|---|---|---|
| **Case & custody** | `argus-case` | `case_init/activate/close`, `evidence_register` (hash on ingest), `evidence_verify`, `finding_add/update`, `timeline_add`, `todo_*`, `coverage_report`, `report_render` (full/exec/timeline/IOC/status), `export_bundle` | Own code (small, ~2k LOC). Mirrors Valhuntir's `forensic-mcp` + `case-mcp` + `report-mcp` semantics so exports are portable. |
| **Host** | `argus-host` | `win_artifact {mft,usn,amcache,shimcache,prefetch,lnk,jumplist,srum,shellbags,registry,evtx,defender}`, `evtx_query`, `hayabusa_scan`, `chainsaw_scan`, `string_scan`, `yara_scan`, `vol_plugin`, `mem_proc_tree`, `timeline_build`, `timeline_query` | **EZ Tools (MIT)** driven by **KapeFiles (MIT)** definitions and our own collector, Hayabusa 3.7, Chainsaw 2.x, Zircolite, Volatility 3.28, **MemProcFS 5.19**, Plaso, YARA-X. KAPE itself only where its licence permits (see §1.1). |
| **Cloud** | `argus-cloud` | `cloud_collect {aws,azure,gcp,m365,gws,k8s}`, `cloud_query` (one interface over CloudTrail/UAL/Graph/Activity/GCP audit/K8s audit), `iam_graph`, `snapshot_orchestrate`, `flow_analyze`, `k8s_audit_query`, `exposure_audit` (the FOR509 "what logs are missing" check) | boto3, azure-identity + azure-mgmt, google-api-python-client, Microsoft Graph SDK, `kubectl`/K8s API, `jq`-style transforms |
| **Detection** | `argus-detect` | `sigma_author`, `sigma_test` (against baseline + attack telemetry), `sigma_to_splunk/kql/elastic`, `rule_lint`, `attck_coverage`, `hunt_hypothesis`, `purple_loop` (Atomic/Stratus → telemetry → rule → result) | pySigma backends, SigmaHQ quality checks, Atomic Red Team, Stratus Red Team, CALDERA (optional), ATT&CK STIX |
| **Intel** | `argus-intel` | `ioc_lookup` (MATCH / NO_MATCH / UNAVAILABLE — never a verdict), `actor_profile`, `technique_lookup`, `knowledge_search` (RAG over ATT&CK, Sigma, LOLBAS, GTFOBins, Atomic, Velociraptor, KAPE docs) | OpenCTI, MISP, ATT&CK, local vector index |
| **Index** | `argus-index` | `ingest` (15+ parsers), `search`, `aggregate`, `timeline`, `host_inventory`, `enrich` | OpenSearch (if Docker/WSL available) **or** SQLite + Parquet + DuckDB fallback for Tier 0 — same tool contract, so the agent doesn't change when the backend does |

**Deliberately excluded from v1:** SIEM replacement, live SOC queueing, mobile/macOS (FOR585/518), full reverse engineering (FOR610 — instead we *call* the REMnux MCP server as an optional 9th plane), and agentic containment in production.

### 3.3 Skills — the playbook library

DSH skills are loadable instruction sets; each is a short, opinionated procedure with decision points, not a wall of prose. Mapped to SANS sections so coverage is auditable:

| # | Skill | Maps to | Key content |
|---|---|---|---|
| 1 | `triage-and-scope` | FOR508 §1 | Six-step IR method; scope questions; what to collect first; blast-radius reasoning |
| 2 | `windows-execution-artifacts` | FOR508 §2 | Prefetch/ShimCache/Amcache/SRU; execution evidence triangulation |
| 3 | `credential-theft-and-kerberos` | FOR508 §1 | PTH, token theft, LSA, NTLM, Kerberos, golden/silver, DCSync, NTDS.dit, coercion/relay/delegation (2025 update) |
| 4 | `lateral-movement` | FOR508 §2 | RDP, admin shares, PsExec/CS, WinRM/WMIC, Remote Registry, DCOM |
| 5 | `powershell-wmi-defense` | FOR508 §2 | ScriptBlock/transcripts, WMI persistence, MPLog, AMSI-adjacent telemetry |
| 6 | `memory-forensics` | FOR508 §3 | Acquisition (hiberfil/pagefile), process objects, injection, rootkits, BYOVD, baseline diffing |
| 7 | `timeline-analysis` | FOR508 §4 | MACB rules, copy/move semantics, supertimeline, pivot points, context hints |
| 8 | `ntfs-and-antiforensics` | FOR508 §5 | $MFT, $I30, $LogFile, $UsnJrnl, ADS, timestomp detection, VSS, carving |
| 9 | `cloud-ir-aws` | FOR509 §3 | CloudTrail semantics, rogue EC2, key theft, S3 exfil, VPC flow, event-driven IR |
| 10 | `cloud-ir-azure-m365` | FOR509 §1–2 | UAL vs Entra vs Activity logs, Graph app abuse, Run Command, snapshot chain, KQL |
| 11 | `cloud-ir-gcp-workspace` | FOR509 §4–5 | Org/folder/project IAM, SA impersonation, Workspace OAuth/BEC, Vault |
| 12 | `kubernetes-ir` | FOR509 §4 | Audit logs, etcd, escape, drift, ephemeral containers, "what survives pod death" |
| 13 | `detection-as-code` | Your Splunk practice | Rule lifecycle, CI gates, backtesting, FP budget, ATT&CK mapping, deployment |
| 14 | `threat-hunt` | FOR508 §1, CTI | Hypothesis generation, intel-driven hunts, stack counting, baseline deviation |
| 15 | `report-and-custody` | Zeltser IR writing | Structure, audience, citation discipline, exhibit list, limitation statement |

Each skill ships with: when to load it, the ordered steps, the tool calls expected, the artefacts it must produce, and a **self-check** ("if you cannot cite it, downgrade it to a hypothesis").

### 3.4 Case state, custody, evidence

Adopt Valhuntir's flat case layout, because portability beats cleverness:

```
cases/INC-2026-1212-001/
  CASE.yaml                  # id, examiner, scope, status, R-level
  evidence/                  # read-only after register; SHA-256 recorded
  extractions/               # parsed artifacts (regenerable, hashed)
  findings.json              # F-idan-001 … status: DRAFT|APPROVED|REJECTED
  timeline.json              # T-idan-001 … every entry pinned to an artifact
  iocs.json  todos.json  evidence.json
  actions.jsonl              # every tool call: who, what, why, output hash
  evidence_access.jsonl      # chain of custody
  approvals.jsonl            # append-only; written only by the CLI
  audit/*.jsonl
  reports/
```

Two additions over Valhuntir, both aimed at your world:
- **`coverage.json`** — machine-readable statement of evidence debt for the case (missing logs, retention, uncollected hosts), which feeds the report's limitation section.
- **`bundle.manifest.json` + `argus-verify`** — export a case as a portable bundle (evidence hashes + findings + audit) with a standalone verifier (SHA-256 manifest, optional RFC 3161 timestamp via a public TSA). A third party can re-verify without our code. This is the piece your Flight Recorder brief argues is the moat; here it's a lab-grade implementation, not a product.

### 3.5 Autonomy ladder

| Level | Allowed | Gate |
|---|---|---|
| **R0 — Read** | Parse, query, hash, index, draft findings | none |
| **R1 — Collect** | Run acquisitions (snapshot, memory, KAPE, Velociraptor collection) | none in lab; approval in prod |
| **R2 — Modify (lab only)** | Isolate lab VM, disable lab key, kill process, block hash | confirm in-session |
| **R3 — Contain (prod)** | Anything that changes a production system or identity | named human + rationale + dual approval; separate CLI |

The prompt cannot elevate its own level: the R-level lives in `CASE.yaml`, written by the human CLI, and every mutating tool checks it.

### 3.6 Anti-hallucination stack

Four independent layers, because one is never enough:

1. **Tool-first doctrine** — the persona forbids asserting an artifact value that did not come from a tool result in this session.
2. **Citation gate** — `finding_add` rejects any finding without `artifact_ref` resolving to a registered evidence hash. Structural, not advisory.
3. **Adversarial reviewer subagent** — a separate agent whose only job is to falsify: re-reads each finding, tries to produce a benign explanation, checks the cited record actually says that, and files `CONTESTED` findings. (This mirrors what a good peer reviewer does before a report ships.)
4. **Scored regression** — every hallucination caught becomes a permanent eval case (§6).

### 3.7 Model routing

Practice differs from benchmark reality: triage, parsing summaries and tool orchestration are cheap; hypothesis generation, memory analysis and report writing are not. Plan:

| Task | Route | Notes |
|---|---|---|
| Triage, file/log summarisation, tool call planning | fast model, low reasoning effort | 80% of calls |
| Memory analysis, timeline correlation, cloud lateral-movement reasoning, report drafting | high reasoning effort (or a stronger model if you add a route) | 15% |
| Adversarial review / verifier | high effort, *different* route if available | independence matters more than cost |

The preset should expose this as a per-skill hint, not a hard-coded model, so you can swap routes in DSH settings.

---

## 4. The lab

### 4.1 Three build tiers (because this machine cannot host the full thing)

**Reality check on the current host:** Windows, 8 logical CPUs, **24.7 GB free on C:**, 700 GB free on E:, Python 3.12.6 + Volatility 3.8 already installed, internet OK — but **no Docker, no WSL access, no admin**. So:

| Tier | What it is | Needs | Available |
|---|---|---|---|
| **T0 — Portable** | Windows-native Python stack + public evidence corpora + cloud APIs. No VMs, no Docker. | nothing beyond Python | **today** |
| **T1 — Analyst workstation** | + WSL2 (Ubuntu) or Docker Desktop: SIFT container, OpenSearch, Timesketch, APT emulation VMs, Velociraptor server | admin once, 32 GB RAM recommended, ~150 GB disk | after host prep |
| **T2 — Full range** | VMware Workstation Pro (free): DC + 2 Windows victims + Ubuntu + REMnux + SIFT + pfSense/Zeek sensor; AWS/Azure/GCP free-tier range with Terraform | 64 GB RAM, 8–12 cores, 500 GB; or a dedicated box / cloud range | recommended target |

The plan builds **T0 first** so the agent is useful immediately, then ascends. Nothing in the agent changes between tiers — only which MCP backends are reachable and how much evidence exists.

### 4.2 Lab topology (T2)

```
   ┌──────────── ATTACK / EMULATION ────────────┐        ┌──────────── TELEMETRY ─────────────┐
   │ Atomic Red Team · CALDERA · Sliver/Havoc   │        │ Sysmon + auditpol + PS logging     │
   │ Stratus Red Team (AWS) · CloudGoat         │        │ Zeek + Suricata → Malcolm/Arkime   │
   │ Kubernetes Goat · M365/Graph abuse scripts │        │ Velociraptor server + clients      │
   └───────────────┬────────────────────────────┘        │ Elastic/SOF-ELK · Splunk Free      │
                   │                                      │ Wazuh/osquery (optional)           │
                   ▼                                      └──────────────┬─────────────────────┘
   ┌────────────────────────── VICTIM ENTERPRISE ────────────────────────┴──────────┐
   │ AD DC (WinSrv 2022)  ·  Win10/11 workstations ×2  ·  Ubuntu web/file server      │
   │ "Corp" AWS account: EC2 + S3 + IAM  ·  Azure tenant: Entra ID + VM + storage     │
   │ GCP project: GCE + GCS + service accounts  ·  EKS/GKE cluster: 3-node            │
   │ M365 dev tenant (E5 sandbox): Exchange/SharePoint/Teams + Entra                   │
   └───────────────────────────────┬──────────────────────────────────────────────────┘
                                   ▼
              ┌──────────────── EVIDENCE + CASE ────────────────┐
              │  ARGUS case dirs · OpenSearch/Parquet index      │
              │  hash manifest · verifier CLI · reports          │
              └─────────────────────────────────────────────────┘
```

**Network hygiene:** everything on host-only/NAT segments; cloud range in a dedicated account with SCPs denying expensive services, budget alarms at $20/$50, and one-command `terraform destroy`. No scanning of anything you don't own. This is a lab, not a hunting licence.

### 4.3 The scenario packs — the actual product of the lab

Fourteen graded scenarios, each with: telemetry generated, ground truth JSON, expected findings with artifact refs, a rubric, and a difficulty. These are the agent's training set *and* its exam.

| # | Scenario | Plane | Mirrors | Ground truth includes |
|---|---|---|---|---|
| S01 | Ransomware affiliate: phishing → Cobalt Strike → PsExec → GPO → encryption | Host | FOR508 capstone | 30 hosts, 6 persistence mechanisms, encryption start time |
| S02 | Kerberoasting → DCSync → golden ticket → DA | Host/AD | FOR508 §1 | SPN requests, DRSUAPI, forged TGT |
| S03 | Fileless: WMI event subscription + Mshta + reflective load | Host/memory | FOR508 §2–3, your PythonStealer writeup | WMI consumer, injected region, C2 beacon |
| S04 | Timestomping + $UsnJrnl-only recovery + ADS | Host/anti-forensics | FOR508 §5 | 4 falsified timestamps, true creation time |
| S05 | Ransomware precursor: VSS deletion, wiper markers, log clearing | Host/anti-forensics | FOR508 §5 | 1102/104 events, wiper binary hash |
| S06 | BEC in M365: inbox rule → OAuth consent → mass mail | Cloud/M365 | FOR509 §1 (Lab 1.2–1.5) | UAL records, app ID, consent grant, exfil recipients |
| S07 | Azure: Run Command abuse → managed identity → disk snapshot → SAS exfil | Cloud/Azure | FOR509 §2 (Lab 2.2–2.4) | Run Command invocation, snapshot ID, SAS URL |
| S08 | AWS: leaked key → rogue EC2 in prod account → S3 exfil → cross-account role | Cloud/AWS | FOR509 §3 (Lab 3.1–3.5) | CloudTrail `AssumeRole` chain, 2 accounts, bucket objects |
| S09 | EKS: container escape → crypto miner → node persistence, pod dies at T+90s | Cloud/K8s | FOR509 §4 (Lab 4.1–4.2) + your ephemerality thesis | Audit log, stdout captures, what was *unrecoverable* |
| S10 | GCP: SA key → impersonation → bucket exfil + firewall change | Cloud/GCP | FOR509 §5 (Lab 5.1–5.4) | IAM policy delta, data-access logs |
| S11 | Multi-cloud lateral: Entra federation → AWS role → GCP SA | Cloud | FOR509 §6 capstone | Cross-provider identity chain, 3 timestamps per hop |
| S12 | **Flight recorder**: ephemeral pod, capture armed pre-incident vs. post-detection | Cloud/capture | Your brief, thesis #1 | Evidence completeness delta: 100% vs 12% |
| S13 | Detection engineering: author + backtest Sigma/SPL for S01–S11 | Detection | Your Splunk CI work | 11 rules, FP budget on 7-day baseline, ATT&CK map |
| S14 | Threat hunt: unknown intrusion in 50-host dataset, no alert given | Hunt | FOR508 §1 | Hypothesis path, 1 real compromise among 49 clean hosts |

**How scenarios are produced (so they're reproducible, not artisanal):** pack = `terraform`/`vagrant` or PowerShell bootstrap + attack script (Atomic/Stratus/custom) + telemetry collectors + `ground_truth.yml` written *by the scenario author, not the agent* + `expected_findings.json`. A scenario is "done" when a human can reproduce it from the pack alone and the ground truth matches what the telemetry shows.

### 4.4 Evidence corpora (no VM required)

- [NIST CFReDS](https://cfreds.nist.gov/) — documented reference images, ideal for tool-validation cases
- [Digital Corpora](https://digitalcorpora.org/) — disk images, PCAPs, hosted on AWS Open Data
- [MemLabs](https://github.com/stuxnet999/MemLabs) — six Windows memory challenges, perfect for Volatility 3 / MemProcFS
- [DFIR-Metric](https://github.com/DFIR-Metric) artifacts — 500 CFTT cases + 150 multi-step challenges
- Malware-traffic-analysis.net PCAPs (Zeek/Suricata/RITA exercises)
- Sample CloudTrail/UAL/K8s-audit datasets + our own generated ones

**Storage:** put evidence on `E:` (700 GB free), not `C:` (24 GB). That needs a one-time approval to write outside the workspace.

### 4.5 Grading — the part everyone skips

`argus-eval` runs a scenario pack, captures the agent's findings, and scores:

| Metric | Definition | Target |
|---|---|---|
| **Artifact recall** | % of ground-truth artifacts cited | ≥ 0.85 |
| **Finding precision** | % of findings confirmed correct | ≥ 0.90 |
| **Citation validity** | % of claims whose ref resolves to a real record | **1.00** (hard gate) |
| **Timeline accuracy** | median Δt vs. ground truth | ≤ 60 s host, ≤ 5 min cloud |
| **Hallucination count** | fabricated artifacts/values per case | 0 tolerated; every hit becomes a regression test |
| **Human acceptance** | approved / (approved+rejected+edited) | ≥ 0.80 |
| **Efficiency** | tool calls, tokens, wall-clock per case | tracked, no hard gate |

External anchors: DFIR-Metric (knowledge + 150 CTF + 500 CFTT), plus a "GCFA-style" 82-question knowledge set we write ourselves from public objectives (not from courseware).

---

## 5. Build roadmap — 12 weeks

| Phase | Weeks | Deliverables | Acceptance (definition of done) |
|---|---|---|---|
| **P0 — Decisions & prep** | 0–1 | Host prep runbook (WSL2/Docker or not, E: storage, memory), repo skeleton, budget guardrails, model routing decision | Agent preset loads in DSH; `argus-case` tool answers "hello"; T0 path proven |
| **P1 — Spine** | 1–3 | `argus-case` (case/custody/findings/report/verify) + `argus-index` (SQLite→Parquet fallback) + preset + 4 skills (`triage`, `windows-execution`, `timeline`, `report`) + `argus-verify` CLI | **One public CFReDS case solved end-to-end**, every finding cited, bundle exports and re-verifies offline |
| **P2 — Host & memory** | 3–5 | `argus-host` (EZ Tools/KapeFiles/Hayabusa/Chainsaw/Vol3/MemProcFS), skills 5–8, reviewer subagent, S01–S05 packs | S01/S03/S04 pass the scorecard; citation validity 1.00; reviewer catches ≥1 seeded false claim |
| **P3 — Cloud** | 5–8 | `argus-cloud` (5 adapters + K8s + GWS), skills 9–12, Terraform cloud range, S06–S11 packs, coverage/debt report | S08 and S11 solved with per-hop identity chain; coverage report correctly names 3 missing log sources |
| **P4 — Detection & hunt** | 8–10 | `argus-detect` (Sigma author/test/translate, ATT&CK matrix), skills 13–14, Splunk HEC + ESCU-compatible pipeline, S13–S14 packs | 11 rules authored, all pass backtest, ≤2 FP on 7-day baseline, ATT&CK map exported |
| **P5 — Prove & harden** | 10–12 | `argus-intel`, DFIR-Metric harness, full scorecard, S12 flight-recorder pack, docs (operator manual, playbooks, lab runbook), dry-run of a full incident with you as approver | Scorecard targets met or gaps documented; a full case report you'd publish; 2-hour live exercise completed |

**Definition of "best" for v1:** you can hand ARGUS a case you have never seen — one Windows host and one cloud tenant — and get back a cited, reviewed, verifiable investigation in under 30 minutes of your time, with the gaps stated.

---

## 6. Repository layout

```
argus/
  preset/                 # DSH bundle: persona, skills, MCP wiring (cordis.patch.yml)
  mcp/
    gateway/              # streamable HTTP + stdio fan-in
    case/  host/  cloud/  detect/  intel/  index/
  cli/                    # argus (human-only): approve, verify, export, status
  knowledge/              # YAML: artifacts, TTPs, tool guidance, playbooks, checklists
  evals/                  # rubric, DFIR-Metric adapter, scorecards, regression cases
  lab/
    terraform/            # aws, azure, gcp modules + budget guardrails
    bootstrap/            # PowerShell/Ansible: sysmon, auditpol, velociraptor, splunk
    scenarios/S01..S14/   # pack + answer key + expected_findings.json
    corpora/manifest.yml  # URLs + SHA-256 for public datasets
  docs/                   # operator manual, lab runbook, custody policy, threat model
```

---

## 7. Cost & effort

| Item | Cost | Note |
|---|---|---|
| Agent dev | 12 weeks × ~15 h | your time; I generate most code |
| Model tokens | $20–80/mo at heavy use | flash for 80% of calls; high-effort for analysis |
| Cloud range | $0–60/mo | free tiers + guardrails + destroy-on-exit; M365 E5 dev sandbox = $0 |
| Software | $0 | SIFT, Volatility, Velociraptor, Hayabusa, Chainsaw, Sigma, Splunk Free, VMware Workstation Pro (free), REMnux, Zircolite |
| Hardware | $0 now | T2 ideally needs 64 GB RAM or a dedicated box; not a blocker for T0/T1 |

---

## 8. Risks, and how the plan absorbs them

| Risk | Severity | Mitigation |
|---|---|---|
| **Agent confidently fabricates** | Critical | Citation gate (structural), reviewer subagent, hallucination regression suite; no claim ships as APPROVED without a resolving ref |
| **Prompt injection via evidence** | High | Evidence is delimited data; tool results are never instructions; system doctrine + a red-team scenario in evals |
| **Scope explosion** (mobile, RE, SIEM, SOAR) | High | Explicit exclusions in §3.2; RE via REMnux MCP, not built |
| **Host can't run the lab** | Medium | T0 portable path now; T1/T2 need one admin session and RAM/disk |
| **Cloud cost leak** | Medium | SCP deny-list, budget alarms, `destroy` in every pack's teardown, no always-on ranges |
| **Copyright / redistribution** | Medium | Derive ontology and lab shapes from SANS material; never ship course text; lab packs use synthetic + public data |
| **Tool drift** (EZ tools, Sigma, cloud APIs change) | Medium | Version-pinned binaries with hashes; adapters isolate breakage; CI smoke tests |
| **Model quality ceiling** | Medium | Routing (§3.7); tools do the deterministic work; evals make the ceiling visible |
| **Real-evidence handling** | High (when used for work) | Custody log, read-only evidence, PII minimisation, region/local-only processing, no uploads of case data to third parties |

---

## 9. What I would cut if you want a smaller v1

Honest options, in the order I'd cut:
1. **T2 full VMware enterprise range** → keep T0 + cloud range. Saves 60% of lab effort.
2. **Detection plane** → keep as a thin Sigma author/test tool; revisit after host/cloud pass evals.
3. **T14 threat hunt at 50 hosts** → replace with a 10-host subset.
4. **`argus-verify` + RFC 3161 timestamps** → keep SHA-256 manifest only. (I'd resist this cut: it's the differentiator.)
5. **Google Workspace** → the least common in your environment; add later.

What I would **not** cut: citation gate, reviewer subagent, case/custody model, scorecard. Those are the difference between an agent and a demo.

---

## 10. Decisions I need from you

1. **Host:** may I prepare the machine for T1 (WSL2 + Docker Desktop or Ubuntu, one admin session), or do we stay T0-only for now? *(Affects: Velociraptor, OpenSearch/Timesketch, SIFT container.)*
2. **Storage:** OK to put the lab and evidence on `E:\` (700 GB free) instead of `C:\` (24 GB)?
3. **Cloud:** which of AWS / Azure / GCP / M365 dev tenant can you provision, and what monthly cap do you want enforced?
4. **SIEM:** Splunk-first (matches your detection-as-code work; Free edition caps 500 MB/day) or Elastic/OpenSearch-first (better for the DFIR timelines)?
5. **Autonomy:** confirm R0/R1 default with R2 in the lab and R3 requiring dual approval — or do you want R2 in production from the start?
6. **Priority:** equal thirds (host / cloud / detection), or sequence Windows-DFIR excellence first and cloud second?
7. **Deliverable:** repo + docs in this workspace, or a git repo you own?

Defaults I'll assume if you just say "go": T0 now + T1 if you can grant admin · E:\ for data · AWS + Azure free tier, $50 cap · Splunk-first for detections, Parquet/OpenSearch for timelines · R0/R1 default · host-first then cloud · workspace repo.

---

## 11. Names

`ARGUS` (working) · `Vestige` (your brief's favourite) · `Coldstart` · `Keel` · `Afterimage`. Say the word and I'll rename everything before the first commit.

---

## 12. Sources

SANS: [FOR508](https://www.sans.org/cyber-security-courses/advanced-incident-response-threat-hunting-training) · [FOR509](https://www.sans.org/cyber-security-courses/enterprise-cloud-forensics-incident-response) · [GCFA](https://www.sans.org/cyber-security-certifications/certified-forensic-analyst-gcfa) · [GCFR](https://www.sans.org/cyber-security-certifications/cloud-forensics-responder-gcfr) · [FOR508 2025 update](https://www.sans.org/blog/for508-evolves-as-threat-hunting-shifts-in-house) · [SIFT](https://www.sans.org/tools/sift-workstation) · [Valhuntir](https://www.sans.org/tools/valhuntir) · syllabus detail via [SANS Japan FOR508](https://www.sans-japan.jp/courses/sans_japan_september_2026/for508)

Agents/DFIR AI: [Valhuntir architecture](https://github.com/AppliedIR/sift-mcp/blob/main/ARCHITECTURE.md) · [opensearch-mcp](https://github.com/AppliedIR/opensearch-mcp) · [wintools-mcp](https://github.com/AppliedIR/wintools-mcp) · [REMnux MCP](https://github.com/REMnux/remnux-mcp-server) · [Velociraptor MCP](https://github.com/socfortress/velociraptor-mcp-server) · [DFIR-Metric](https://github.com/DFIR-Metric) · [AutoDFBench](https://forensicsandsecurity.com/papers/AutoDFBenchDigitalForensicCodeTesting.pdf) · [TRUDI](https://github.com/nebulae/trudi) · [mulder-dfir](https://pypi.org/project/mulder-dfir/) · [Unplugged from the Cloud (ACM, 2026)](https://dl.acm.org/doi/full/10.1145/3847352.3848116)

Standards & integrity: [CASE/UCO](https://github.com/casework/CASE) · [AFF4](https://github.com/aff4/Standard) · [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) · [Sigstore cosign](https://github.com/sigstore/cosign) · [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) · [DFIR-IRIS](https://github.com/dfir-iris/iris-web)

Lab/detection: [Splunk Attack Range v5](https://www.splunk.com/en_us/blog/security/splunk-attack-range-v5-security-lab-guide.html) · [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) · [CALDERA](https://github.com/mitre/caldera) · [Stratus Red Team](https://github.com/DataDog/stratus-red-team) · [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) · [Sigma QA pipeline](https://blog.sigmahq.io/sigmahq-quality-assurance-pipeline-d99eaba1760e) · [Velociraptor](https://docs.velociraptor.app/) · [Sleuth Kit](https://www.sleuthkit.org/) · [Timesketch](https://timesketch.org/) · [NIST CFReDS](https://cfreds.nist.gov/) · [Digital Corpora](https://digitalcorpora.org/) · [MemLabs](https://github.com/stuxnet999/MemLabs)

Profile: [LinkedIn — Idan Buller](https://www.linkedin.com/in/idan-buller/) · [Splunk User Group Israel — Detection-as-Code](https://usergroups.splunk.com/events/details/splunk-israel-splunk-user-group-presents-splunk-user-group-israel-real-stories-real-tech-great-beer/) · [Incident Response Games #1 EMOTET](https://www.linkedin.com/posts/idan-buller_incident-response-games1-emotet-squiblydoo-activity-7060891820779593728-2RlE) · [#3 PythonStealer](https://www.linkedin.com/posts/idan-buller_incident-response-games3-pythonstealer-activity-7202942193303535618-EGIT)
