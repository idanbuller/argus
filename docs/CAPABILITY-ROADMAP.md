# ARGUS — capability roadmap to a complete cyber defender

Written while the host is being prepared. Ranked by **value ÷ effort**, with dependencies stated.
T0 = works today (no Docker, no admin). T1 = needs the WSL2/Docker stack. T2 = needs credentials or a
second machine.

## What "complete" means

The defender loop is **detect → triage → investigate → contain → report → improve**. ARGUS today owns
*triage, investigate, report* deeply, *detect* partially, and *improve* barely. Containment is deliberately
absent. A "complete" agent closes all six, with humans owning the irreversible actions.

Missing in one line each:

| Loop stage | What's missing | Which pack fixes it |
|---|---|---|
| Detect | no live telemetry, no SIEM connector, no scheduled hunts | Live triage, SIEM, Hunts |
| Triage | no email/phishing, no malware triage, no intel enrichment | Email, Malware, Intel |
| Investigate | no memory, no network capture, no AD identity graph | Memory, Network, Identity |
| Contain | no EDR/cloud containment behind approval | Containment (R3) |
| Report | DOCX/PDF output, no legal exhibit formatting | Report pack |
| Improve | detections aren't generated from findings automatically | Detection feedback loop |

---

## Pack 1 — Intel enrichment (T0, ~1 week) **highest value per hour**

Read-only lookups with provenance, so a finding can say *"VT: 61/72 malicious, first seen 2024-11"* with a
link and a timestamp.

- **VirusTotal** (hash/domain/IP/URL, API v3), **urlscan.io** (phishing page screenshot + DOM),
  **AbuseIPDB**, **Shodan InternetDB** (free, no key), **GreyNoise** (is this IP mass-scanning?),
  **HIBP** (email exposure), **MISP / OpenCTI** (self-hosted, already contemplated in the plan).
- Design constraint: each lookup returns `MATCH / NO_MATCH / UNAVAILABLE` with the platform's own words,
  never a synthesised verdict — and the key comes from `.env`, never the transcript.
- Why first: it multiplies every existing plane, needs no Docker, and the failure modes are known.

## Pack 2 — Email & phishing triage (T0, ~1 week)

The most common real incident and the one ARGUS cannot touch today.

- Parse `.eml`/`.msg`: headers, SPF/DKIM/DMARC results, Received chain, attachments, URLs.
- Tools: `oletools` (macro analysis), `msoffcrypto-tool`, `mail-parser`, `dnspython` (DMARC), `urlscan`.
- Output: a phishing verdict with the *evidence chain* (Received hop → auth result → URL → screenshot).
- Ties into Pack 1 for URL/IP reputation.

## Pack 3 — Malware triage (T0, ~1 week)

Not reverse engineering — **triage**, which is what IR actually needs.

- `capa` (capability detection), `YARA-X`, `FLOSS` (obfuscated strings), `pefile`, `oletools`, `diec`.
- Hash → family guess → capabilities → ATT&CK techniques, all cited to the rule that matched.
- **Never execute.** The lab already has this rule; enforcement is in the skill.
- Optional later: REMnux MCP server (already public) as a 9th plane for deeper RE.

## Pack 4 — RAG knowledge base (T0, ~1 week)

The agent reasons from memory; grounding it changes quality more than a bigger model.

- Corpus: MITRE ATT&CK (STIX), SigmaHQ rules, LOLBAS, GTFOBins, Atomic Red Team, KAPE docs,
  Velociraptor artifacts, Hayabusa rules, your own 16 skills.
- Local embeddings + SQLite/FAISS; `knowledge_search` tool returning **citations** to corpus IDs.
- Why: turns "I think this is T1059" into "Sigma rule X and ATT&CK T1059.001 describe this exact behaviour".

## Pack 5 — Live triage & fleet (T1, ~2 weeks)

- **Velociraptor** (already in compose): VQL hunts, artifact collection, fleet view.
- **osquery** for SQL-over-hosts, **Wazuh** for HIDS/logs if you want an agent fleet.
- The agent's job: choose the artifact, scope the hunt, read results, cite them — not hand-write VQL from scratch.

## Pack 6 — Network forensics (T1, ~2 weeks)

- **Zeek** + **Arkime/Malcolm** for full packet capture and session search; **RITA** for beacon scoring;
  **tshark** for targeted extraction; **Suricata** for IDS alerts.
- Capabilities: beacon detection, DNS-tunnel suspicion, exfil volume, lateral SMB/RDP flows.
- This is the plane where "we have PCAPs but no answer" usually lives.

## Pack 7 — Memory forensics (T1, ~1 week)

- **WinPmem / AVML** acquisition (lab), **Volatility 3** and **MemProcFS** analysis.
- Already scoped in the plan (S03 mentions memory as a gap); this closes it.
- Requires T1 for symbols and RAM headroom (a 16 GB image needs ~20 GB free).

## Pack 8 — Identity & AD (T1 + creds, ~2 weeks)

- **BloodHound** (attack-path graph, read-only collection), **ROADtools** (Entra ID), **ldap3** queries,
  **PingCastle**-style hygiene scoring.
- The question this answers: *"what could this stolen account reach?"* — blast radius, not just activity.
- Cloud identity already partly covered (identity chain); this adds on-prem AD.

## Pack 9 — SIEM & SOC connectors (T1/T2, ~2 weeks)

- **Splunk** (HEC ingest + ES notable events + SPL execution), **Elastic**, **Microsoft Sentinel (KQL)**,
  **Chronicle**. Read-only queries, results cited with search job IDs.
- Makes ARGUS usable inside a real SOC instead of beside it — and lets it *start* from an alert.
- Also unlocks **scheduled hunts** via the existing DSH schedule tool: daily rarity hunt, weekly coverage diff.

## Pack 10 — Containment behind approval (T2, ~3 weeks) **the one that changes the product**

- EDR APIs (Defender, CrowdStrike, SentinelOne), cloud (disable key, revoke session, isolate instance,
  block hash at the edge), identity (disable account, revoke tokens).
- Every action: R3 only, named approver, dry-run preview, recorded rollback, and a post-action verification.
- This is where ARGUS stops being an analyst and becomes a responder — and where the governance work below
  becomes mandatory, not optional.

## Pack 11 — Governance & safety (runs alongside 10)

- **Policy engine (OPA/Rego)** for action authorization instead of scattered `if` checks.
- **Dual control** for R3: two distinct humans, one of whom is not the requester.
- **PII minimisation** and redaction before anything reaches a model.
- **Prompt-injection fuzzing** in CI: a corpus of hostile log lines that must not change agent behaviour.
- **Action journal with rollback** for every mutating call.

## Pack 12 — Evals that keep it honest (continuous)

- **DFIR-Metric** harness (500 NIST CFTT cases + 150 CTF tasks) as an external benchmark.
- **Agent transcript regression suite**: every doctrine failure becomes a permanent test (already started).
- **Cost/latency budgets** per case type; a case that needs 400 tool calls is a design smell.
- **Schema-drift tests**: parsers must fail loudly when a log format changes.

## Pack 13 — Reporting & legal (T0/T1, ~1 week)

- DOCX/PDF report generation with exhibit numbering, hash appendix, and a signature block.
- **RFC 3161 timestamping** + **Sigstore** signing for the evidence bundle (already designed, not built).
- This is the difference between a report and something counsel can file.

---

## Scoring

| Pack | Value | Effort | Dependency | When |
|---|---|---|---|---|
| 1 Intel enrichment | ★★★★★ | 1 wk | API keys | now |
| 2 Email/phishing | ★★★★★ | 1 wk | — | now |
| 3 Malware triage | ★★★★ | 1 wk | — | now |
| 4 RAG knowledge | ★★★★ | 1 wk | — | now |
| 12 Evals | ★★★★ | ongoing | — | continuous |
| 13 Reporting/legal | ★★★★ | 1 wk | — | soon |
| 5 Live triage | ★★★★★ | 2 wk | T1 | after T1 |
| 6 Network | ★★★★★ | 2 wk | T1 | after T1 |
| 7 Memory | ★★★★ | 1 wk | T1 + RAM | after T1 |
| 8 Identity/AD | ★★★★ | 2 wk | T1 + lab DC | after T1 |
| 9 SIEM | ★★★★★ | 2 wk | T1/T2 | after T1 |
| 10 Containment | ★★★★★ | 3 wk | T2 + creds | last, deliberately |
| 11 Governance | ★★★★★ | 2 wk | — | with 10 |

## Recommended order

**While T1 is blocked (T0 work):** 1 → 2 → 3 → 4 → 13 → 12.
That is roughly four weeks and roughly doubles the agent's practical coverage without needing a reboot,
Docker, or a single credential.

**After T1 lands:** 5 → 6 → 7 → 9 → 8.
**Then, only with governance in place:** 10 + 11.

## What I would refuse to build

- Autonomous containment without dual control. One bad model generation should not be able to isolate a
  production database.
- A "malware detonator" that executes samples on the analyst's machine.
- Anything that scrapes behind authentication without the owner's consent.
- A silent fallback anywhere: if a backend is unavailable, the agent must fail loudly, not quietly switch.
