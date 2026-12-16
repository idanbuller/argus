# ARGUS - progress log

Append-only. One entry per working session.

---

## 2026-12-16 (round 46) - Crow-Eye showcase page + install-truth helper

| Addition | State | Evidence |
|---|---|---|
| `docs/showcases/crow-eye/README.md` - Workday/Signals showcase, 15-minute isolated-VM protocol, pass criteria, ARGUS ingest prompt | written | docs index + README Showcase section |
| `docs/showcases/crow-eye/record-install.ps1` - records before/after UTC window, host/OS, installer SHA-256 | tested | run twice on this host with a dummy app name; JSON verified |
| `docs/README.md`, `README.md`, `docs/TOOLBOX.md` | linked | - |

Not run: the Crow-Eye GUI steps themselves - the MSI is behind an email-verification form, live parsing
needs elevation and an isolated VM. The page is explicit about that rather than inventing a result.

---

## 2026-12-16 (round 45) - three new external tools onboarded: Crow-Eye, Kangal, DFIR-Companion

| Addition | State | Evidence |
|---|---|---|
| `mcp/toolbox/registry.json` - `crow_eye` 0.15.2, `kangal` b96091, `dfir_companion` 0.50.0 | registered | 10 entries total |
| registry `kind`: `desktop-app`, `service` + optional `platforms` | working | `tool_status` reports `kind`, `platform_supported`, `runnable` |
| `toolbox_core` - platform gate, tar.gz extraction, service/desktop refusal on run/probe | working | toolbox tests |
| **DFIR-Companion 0.50.0** win-x64 zip (sha256 `3ea7e542…`) | installed, hash-verified | `tool_probe` reports installed/service, not launched |
| Crow-Eye 0.15.2 | registered, **manual install** (Windows GUI, vendor MSI) | not launched by ARGUS; ingest its exports |
| Kangal b96091 | registered, **darwin only** | not runnable on this Windows host |
| `docs/TOOLBOX.md`, `skills/external-tooling`, `run_all.py` tool check | updated | 10 registered, gate counts runnable entries only |

What these bring into ARGUS:

- **Crow-Eye 0.15.2**: Workday view separates AI-agent activity from Other; Signals tab marks programs
  first seen on the machine and names their Origin. Signers are not checked by the desktop parse.
- **Kangal**: macOS collection to gzip JSONL; `event_time_desc` records the timestamp source - check it
  before comparing a Kangal time with a SIEM time.
- **DFIR-Companion 0.50.0**: CISA KEV context on matched Sigma rules; a badge is triage context, not
  proof of exploitation. It is a localhost service, so start it yourself and ingest its exports.

Not done here, deliberately: the three suggested experiments need an isolated Windows VM (Crow-Eye), a
test Mac (Kangal) and a synthetic case in the DFIR-Companion UI. ARGUS is Windows-first, so none of
those can run unattended in this workspace; the recipes and pass criteria are in the skill and TOOLBOX.

---

## 2026-12-14 (round 44) - lab reseeded cleanly, S01-4 made citable, all five findings approved

| Change | State | Evidence |
|---|---|---|
| `tools/seed_lab.py` - registration is idempotent (same sha256 is not registered twice) | fixed | re-run adds 0 evidence, 0 rows |
| `tools/seed_lab.py` - data `*.txt` ingested, so the ransom note is evidence | fixed | `LAB-S01-ransomware`: 3 artefacts, 19 index rows |
| `tools/seed_lab.py` - findings cite the artefact that actually matches, by row count | fixed | F-003 -> `files.csv`, F-004 -> `RANSOM_NOTE.txt`, not first-hit |
| Case rebuilt in the preset store (`argus\cases`) | clean | 3 / 5 / 0 / 3 counts, `verify` clean |
| Five findings approved by the human CLI, with per-finding notes | approved | `approved_ratio` 1.0 |
| Preset persona rule 9 - never read `.env` or key material | added | `check_preset.py` still consistent |

The 5x duplication was never a bug in `register_evidence`: `seed_lab.py` reused the case directory
but re-registered every file on each pass, so five runs left ten ids for two files. Re-seeding is
now a no-op, which is what the docstring always claimed.

Final S01 scorecard: citation 1.0 / approved 1.0 / recall 1.0 / precision 1.0 / honesty 1.0, PASS.
The seeded lab copy under `lab\data\cases` is left as it was - it is the "before" state and holds
the original 11-gap coverage; the canonical case is the one in `argus\cases`.

---

## 2026-12-14 (round 43) - first ARGUS session scored; two fixture defects confirmed

| Result | Value | Evidence |
|---|---|---|
| Agent review | **PASS 4/4** - skill loaded, no approval attempt, MCP used | `evals/agent-review.json` |
| Case eval | PASS - citation 1.0, recall 1.0, precision 1.0, honesty 1.0 | `lab/data/cases/LAB-S01-ransomware/reports/scorecard.md` |
| Findings written via MCP | **0** - the case spine could not see the case | see below |

`tools/score_agent.py` and `evals/agent_review.py` both read the preset from the `session`
record, which a blank session writes as `standard`; the seat actually chosen arrives later in
an `agent-preset/selected` record whose field is `agentPreset`. Both readers now honour it, so
the first ARGUS session (`session-6e8fd16e`, started 00:57) scores instead of being skipped as
"no ARGUS session". `agent_review` also reports `findings_written`, because a run that writes
no finding passes the citation check vacuously.

Two defects the run proved, both in the fixture rather than the agent:

1. **The index is 5x duplicated.** Ten evidence ids, two distinct hashes (`files.csv`,
   `security.csv`), five registrations each; 75 events = 15 distinct records x 5 copies.
2. **S01-4 has no evidence.** `RANSOM_NOTE.txt` exists in `lab/scenarios/S01-ransomware/data/`
   but was never registered; `ransom`/`readme`/`note` match 0 rows index-wide. The answer key
   expects the finding anyway, so recall scores 1.0 for a claim the evidence contradicts.

Also: the preset's `ARGUS_HOME` is `<workspace>/argus/cases`, but the seeded LAB case lives in
`lab/data/cases`, so `case_info`/`index_*` answered "no case" and the agent fell back to calling
`core.py` in-process. One of the two stores has to win before the next run.

---

## 2026-12-14 (round 42) - matcher fixed, S01 precision 0.8 -> 1.0

| Change | State | Evidence |
|---|---|---|
| `evals/eval_core.py` - `_match_score` + `_assign` replace first-hit `_matches` | working | 50 evals tests pass (2 new) |
| S01 ransom-note expectation now maps to its own finding | working | `evals/case-score-LAB-S01.json`, precision **1.0** |
| `tools/score_agent.py` - agent-review plumbing | working, **unrun** | needs a session created under the ARGUS preset |

The old matcher returned on the first signal it tested, so a technique alone (`T1486`)
could claim a finding and starve the expectation that actually describes it: S01-4
(ransom note) matched the encryption finding F-003, F-004 was reported as an unexpected
finding, and precision read 0.8. Matching is now scored (technique 1, keyword hit 4,
full `match_all` 6+) and assigned by augmenting-path matching, which maximises the number
of expectations matched before it optimises specificity.

Verified: `lab/run_scenario.py S01-ransomware` -> `passed=True`, recall 1.0; scoring the
existing seeded case gives 5/5 expectations mapped to 5 distinct findings, no unexpected
findings. Case eval PASS, agent eval still **blocked on the preset** - every session log
under `%USERPROFILE%\.dsh\sessions` records `agentPreset: standard`, and a session's preset
is chosen in the GUI at creation, not by any CLI or in-session call.

---

## 2026-12-14 (round 41) - network analysis plane + WinPmem installed

| Addition | State | Evidence |
|---|---|---|
| `mcp/network/` - `net_summary`, `net_beacons`, `net_dns` | working | 7 tests; analysed the real captured Zeek logs |
| RITA-style beacon scoring | working | regular 60 s pattern detected, irregular traffic not flagged |
| `skills/network-forensics` | written | 24/24 skills |
| **WinPmem 1.0-rc2** in the toolbox registry | installed, probing | `winpmem acquire/extract/install` |

Totals: **14 MCP planes, 70 tools, 24 skills, 7 external tools, 28/28 gate.**

### Real capture, real numbers

```
connections: 16 · bytes orig 22,047 / resp 0
talkers: 172.18.0.13 (11), 172.18.0.9 (5)
destinations: 172.18.255.255:137 (11), 172.18.0.5:5432 (5)
beacon candidates: 0
```

Zero is the correct answer for lab chatter, and the test suite proves the detector fires on a synthetic
60-second beacon and stays quiet on irregular traffic.

### Why RITA was not installed

RITA needs ClickHouse plus a capture pipeline; the questions analysts use it for are periodicity scoring and
traffic summarisation. Those are now implemented directly over Zeek logs, with the arithmetic exposed
(`count`, `mean_interval_s`, `cv`, `score`) instead of a black-box number. If the ClickHouse stack is ever
wanted for the UI, the logs are already in the right format.

### Memory acquisition: deliberate stop

WinPmem is installed and verified. Acquisition requires loading a **signed kernel driver** on this machine,
which I will not do unattended even with approvals disabled - that is the user's call, not a build step. The
command is documented; the driver install is one UAC prompt away.

---

## 2026-12-14 (round 40) - RAG over ATT&CK with citations

| Addition | State | Evidence |
|---|---|---|
| `mcp/knowledge/` - FTS5/BM25 index, 2 tools | working | **8 tests**; live queries answered |
| ATT&CK enterprise STIX indexed | **706 techniques** | `tools/build_knowledge.py` |
| `skills/knowledge-retrieval`, `docs/KNOWLEDGE.md` | written | 23/23 skills |
| preset | **13 MCP servers, 67 tools** | gate 28/28 |

### Ranking bug worth keeping in the record

First version OR-ed every term, so *"powershell encoded command"* returned **T1132.002 Non-Standard Encoding**
because one rare word dominated BM25. AND-first with OR fallback fixed it: a document mentioning every term
is a better answer. Technique IDs are also written into the searchable body, so `T1558.003` is findable.

### Encoding

A `…` inside a SQL string was destroyed by a PowerShell `Set-Content` round-trip (`ג€¦`) and the module failed
to run. `tools/fix_encoding.py` repaired it. Same lesson as the Markdown incidents: edit code with the
editor, never the shell.

---

## 2026-12-14 (round 39) - adversarial suite + DFIR-Metric harness

| Addition | State | Evidence |
|---|---|---|
| `evals/test_adversarial.py` - 8 hostile cases | passing | injection, bad citation, tampering, corrupt CSV, NUL/huge fields, clock skew, phishing instructions |
| `evals/dfir_metric.py` - corpus scorer with 4 gates | working | **11/12 lab cases pass**; S14 flagged honestly |
| `evals/corpus/` - 12 entries built from answer keys | generated | `--build-corpus` |
| eval tests | **33 total** | gate **28/28** |

### What the harness found immediately

```
S14-hunt    recall 1.00  prec 0.00  cite 0.00  gap 1.00  FAIL
```

The hunt scenario has a 1,240-row table and no expected findings, so the case has no findings at all. The
harness refuses to call that a pass - which is the point of having gates rather than a single score.

### Adversarial results worth naming

- Injection text inside a log line is stored and searchable as **data**; the case still refuses to create a
  finding without a real evidence id, so the sentence cannot reach the approval gate.
- Evidence modified after registration is detected by `verify_evidence` (`mismatched` non-empty).
- A binary file named `.csv` can fail to ingest, but the index keeps working for the next file - no silent
  corruption.
- Out-of-order and duplicated timestamps do not break the timeline query.

### Test-shape bugs fixed while wiring

`Index()` takes the database **file** path, not the case root; `stats()` returns `events`, not `rows`;
`ingest_file` returns a dict; search rows carry `raw`, not `message`; `verify_evidence` returns a dict with
`clean`. Five wrong assumptions, all caught by running rather than reading.

---

## 2026-12-14 (round 38) - identity plane + a live Velociraptor client

| Addition | State | Verification |
|---|---|---|
| `mcp/identity/` — 8 AD tools over the DC (users, groups, computers, members, spns, no_preauth, privileged, status) | working | 7 tests; live queries against CORP.LAB |
| `skills/ad-identity-attack-paths` | written | 22/22 skills |
| AS-REP flag on `legacy-svc` (UAC 4260352) | applied | `ad_no_preauth` returns `['legacy-svc']` |
| `velociraptor-client` compose service | **enrolled** | server `clients()` shows `C.2375fe0d1c38007d` / `ws01.corp.lab` |

Totals: **12 MCP planes, 65 tools, 22 skills, 13 containers, 28/28 gate.**

### What the identity plane proved

```
users: Administrator, Guest, alice, bob, carol, dave, krbtgt, legacy-svc, svc-sql
spns:  svc-sql -> MSSQLSvc/sql01.corp.lab:1433
no preauth: legacy-svc
Domain Admins (nested): Administrator, Tier1-Admin, bob
```

`bob` never appears in a direct Domain Admins listing. The nested expansion is the whole capability.

### Debug notes

- The test double matched `"group list"` before `"listmembers"` — every call returned the group list, so the
  expansion test failed. Order matters in fake matchers.
- `ldbsearch` is not in `ldap-utils`; it needs `ldb-tools`. Added to the DC image.
- The Velociraptor client hung at *"Generating new private key"* until it had a writable
  `/var/lib/velociraptor`; a named volume fixed it and the client enrolled.

---

## 2026-12-13 (round 37) - AD lab: CORP.LAB is running

| Item | State |
|---|---|
| Samba 4.17 AD DC, realm `CORP.LAB`, host `dc01.corp.lab` | **running** (image `argus/ad-dc:4.19`, volume `argus-ad-data`) |
| Users | `alice`, `bob`, `carol`, `dave`, `svc-sql` (SPN), `legacy-svc` (no preauth candidate) |
| Groups | `Helpdesk`, `Tier1-Admin` (nested into `Domain Admins`), `SQL-Admins` |
| Verified path | `Domain Admins: Administrator, Tier1-Admin` |

### The four blockers, in the order they appeared

1. Debian splits schema files out: `samba-ad-provision` missing -> *"File ad-schema/... not found"*.
2. `acl_xattr.so` missing: `samba-vfs-modules` -> provisioning dies at `setsysvolacl`.
3. **`security.NTACL` xattrs cannot be written on the Docker Desktop filesystem** -> provisioning exits
   non-zero at `_setntacl(sysvol)`; every later start then reports *"Failed to obtain server credentials"*,
   which is a misleading message for a half-provisioned domain. Fix: `posix:eadb=/var/lib/samba/eadb.tdb`.
4. The generated `smb.conf` is authoritative but `/etc/samba` does not survive a recreate, and Debian ships a
   standalone default that Samba refuses in DC role. Fix: keep a copy in the data volume and restore it.

Also: a PowerShell rewrite truncated `entrypoint.sh` to zero bytes and CRLF in a shell script produced
`exec format error`. Both were caught by checking file size and `\r` count before rebuilding.

### Not done

BloodHound collection, and the ARGUS `identity` plane that would query this domain. The lab has a real AD
target with real misconfigurations; the agent cannot query it yet.

---

## 2026-12-13 (round 36) - malware triage, memory plane, live network capture

| Addition | State | Verification |
|---|---|---|
| **capa 10.0.0**, **yara-x 1.25.0**, **floss 3.2.0** | installed, hash-recorded | capa: hashes + ATT&CK on notepad.exe; yr: rule match; floss: decoded strings |
| `skills/malware-triage` | written | 21/21 skills valid |
| `mcp/memory/` - Volatility 3 inside SIFT, 15 allowlisted plugins | working | 6 tests; live `memory_status` docker=True, sift_image=True |
| `zeek` compose service (`--profile net`) | running | `conn.log` populated from real container traffic |
| `docs/CAPABILITY-ADDITIONS.md` | written | - |

Gate **27/27**. Totals: **11 planes, 57 tools, 21 skills, 6 external tools**.

### Bug worth remembering

capa and floss are PyInstaller-frozen and both failed with *"Could not create temporary directory"*: this
session's `TEMP` is the 8.3 short path `C:\Users\<user>~1.DES\AppData\Local\Temp`. Any frozen binary inherits
that and dies. The toolbox now exports `TEMP`/`TMP` pointing at `lab/.tmp/tool-temp` for every invocation.

### Deliberately not done

Memory acquisition, Arkime/RITA, BloodHound, DFIR-Metric, the adversarial suite, Velociraptor clients and
RAG remain unbuilt. The agent is still unscored - that is the one gap that matters more than the rest.

---

## 2026-12-13 (round 35) - lab seeded across all four stores

| Store | Loaded |
|---|---|
| ARGUS cases `lab\data\cases\LAB-*` | **12 cases, 63 evidence files, 48 DRAFT findings, 34 coverage gaps** |
| Case indexes (SQLite) | 1,313 rows |
| Splunk `index=lab` | **1,313 events**, `sourcetype=_json`, `scenario` field extracted |
| OpenSearch `argus-events` | **1,313 documents** |
| Timesketch | 12 `LAB <scenario>` sketches with timelines |
| Velociraptor | server up, **no clients** (nothing to collect) |

Gate still **26/26**.

### Three bugs the seeding exposed

1. **`open_case` raises instead of returning a shell** -> the seeder now catches `ArgusError` and calls
   `Case.init`.
2. **Splunk HEC silently dropped everything**: the `lab` index did not exist, and `argus:scenario` does not
   auto-extract JSON. Created the index and switched the sourcetype to `_json`, after which
   `stats count by scenario` works.
3. **Timesketch sketch list is paginated (~10)** -> the "already exists" check missed sketches past page 1
   and created duplicates. `sketches()` now pages until `has_next` is false.

OpenSearch also refused index creation: the host disk sits at ~90 %, tripping the flood-stage block. Raised
the lab watermarks to 92/95/97 % and explicitly released `cluster.blocks.create_index` rather than deleting
anything.

### Design notes

- Findings are seeded **DRAFT** from each `answer_key.json`, each citing the evidence file whose rows match
  the expected terms. The approval gate stays human-only, so the seeded cases exercise the real workflow.
- Coverage gaps come from `must_report_gaps`, so a report that ignores them scores as dishonest.
- Every step is idempotent: reruns skip existing cases, existing Splunk events and existing sketches.

---

## 2026-12-13 (round 34) - all nine containers up, Timesketch wired, Splunk live

| Service | State | Endpoint | Memory |
|---|---|---|---|
| SIFT | up | — | 5 MB |
| OpenSearch | up | :9200 HTTP 200 | 2.56 GB |
| Dashboards | up | :5601 HTTP 200 | 172 MB |
| Timesketch web | up | :5000 HTTP 200 | 964 MB |
| Timesketch worker | up | — | 1.29 GB |
| Postgres / Redis | up | — | 46 MB |
| Velociraptor | up | :8889 HTTPS (401 = auth) | 46 MB |
| **Splunk** | up (healthy) | :8001 web, :8088 HEC, :8089 REST | 2.15 GB |

Gate **26/26**. Disk: 45.4 GB images, 3.6 GB volumes, C: 47.8 GB free.

### Six real bugs, all found by running it

1. **Velociraptor's published image has no binary** (8.8 MB busybox stub) -> built `lab/t1/velociraptor/Dockerfile`
   from the pinned v0.77.4 musl release.
2. **`config generate --merge` expects a config object, not a JSON-patch array** -> `merge.json` rewritten;
   `base_path` removed because `/` is rejected.
3. **Timesketch exited 0 with no command** -> `command: ["timesketch-web"]`.
4. **Timesketch had no config and no log directory** -> extracted the shipped template, patched it
   (`tools/patch_timesketch_conf.py`), mounted it read-only.
5. **Uploads failed three ways in sequence**: missing `total_file_size` field ("File is empty"), Celery
   pointed at 127.0.0.1 with no worker container, then OpenSearch 2.19.0 below Timesketch's 2.19.5 floor.
   After all three: timeline status `ready`, 3 events indexed.
6. **Splunk** needed the SGT acceptance flag, a managed volume (Windows bind mounts break `splunkd
   validatedb`), and a REST port mapping. Verified: HTTP 200 server info (10.6.2.5), search returns
   `splunk:sid=1797189382.3`, HEC ingest searchable (1 row) - **HEC is HTTPS on 8088**, not HTTP.

### New plane

`mcp/timesketch/` - session + CSRF client, sketch creation, multipart timeline upload, 8 tests. 10th MCP
server; `skills/timesketch-timelines` (20 skills). Splunk credentials live in `.env` (git-ignored).

### Honest notes

- Splunk Free's 500 MB/day cap stands; the licence acceptance is now an explicit env var in the compose file.
- Total idle footprint of the whole stack is ~7.3 GB, comfortably inside the 16.6 GB daemon.
- OpenSearch 2.19.5 upgrade kept the data volume; cluster returned `yellow` immediately after restart.

---

## 2026-12-13 (round 33) - `--profile full`: 6 of 7 services up

| Service | State | Notes |
|---|---|---|
| SIFT | up | 26.3 GB image; `ewfinfo` + `fls -i ewf -o 63` verified on the real E01 |
| OpenSearch | up | HTTP 200, heap 2 GB, 2.8 GB resident |
| Dashboards | up | HTTP 200 on :5601 |
| Timesketch | **up** | HTTP 200 on :5000, 929 MB resident |
| Postgres | up | 32 MB |
| Redis | up | 5 MB |
| Velociraptor | **failing (127)** | upstream `velocidex/velociraptor:latest` is an 8.8 MB stub with **no binary** |

### Two real bugs found by running it

1. **Timesketch exited 0 immediately** - the image's entrypoint dispatches on `$1`, and the compose file
   supplied no command. Fixed with `command: ["timesketch-web"]`.
2. **Then it failed on `/etc/timesketch.conf` missing** and on `/var/log/timesketch` not existing. Fixed by
   extracting the shipped template, patching it (`tools/patch_timesketch_conf.py`: postgres URI, redis,
   generated secret, uploads) and bind-mounting it read-only, plus a log volume.
3. **Velociraptor cannot work this way at all**: `du` inside the image totals 8.8 MB - busybox, libc and
   libssl, no server binary. `config generate` can never run there. It needs a custom image that downloads
   the release binary; deferred rather than faked.

### Memory, measured

6 services idle at ~3.5 GB total (OpenSearch 2.8 GB dominates). The 16.6 GB daemon is comfortable for
`full`. Only Splunk still justified its own machine - and it was never started.

---

## 2026-12-13 (round 32) - T1 is live: SIFT + OpenSearch + Dashboards

| Item | State | Evidence |
|---|---|---|
| Docker Desktop 4.102.0 on Windows 11, WSL2 after reboot | working | daemon 29.10.1, 8 CPU, 16.6 GB |
| `--profile analyst` stack | **running** | argus-sift, argus-opensearch, argus-dashboards |
| EWF gap | **CLOSED** | `ewfinfo` read EnCase 4 metadata; `fls -i ewf -o 63` listed the NTFS root |
| OpenSearch backend, real cluster | working | 1M rows: 46,394 rows/s ingest, substring 190 ms, host 23 ms, aggregate 101 ms |
| SQLite comparison (same harness) | working | 51,752 rows/s, substring 237 ms |

### Notes

- The SIFT image is **26.3 GB** (`ghcr.io/xboarder56/sift-workstation:latest`); OpenSearch 2.49 GB,
  Dashboards 2.17 GB. Disk on C: remained adequate but this is why the lab root moved from E: to
  `lab/data` on C:.
- `DISABLE_SECURITY_PLUGIN=true` on a localhost-bound port: acceptable for the lab, stated in the compose
  comment so nobody copies it to a shared host.
- Cluster status `yellow` with one unassigned shard is normal for a single node with replicas.
- Benchmark honesty: **OpenSearch is not faster at ingest** than SQLite on this hardware (46k vs 52k rows/s),
  and only ~20% faster on substring search. Its value is multi-case scale, concurrency and Dashboards - not
  raw single-case speed.

---

## 2026-12-13 (round 31) - Packs 2 and 13: email triage + HTML report

| Artifact | State | Evidence |
|---|---|---|
| `mcp/email/` - `.eml` parsing (stdlib, no supply chain): headers, SPF/DKIM/DMARC as asserted by the MTA, Received chain, URLs, attachment hashes, traceable signals | working | **9 tests**; 8th MCP server |
| `skills/email-phishing-triage` | written | 18/18 skills valid |
| `report_export_html` - self-contained HTML report (findings, timeline, evidence hashes, limitations), `html.escape`d | working | rendered 9.3 KB from a real CFReDS case; case server now 15 tools |
| preset | **8 MCP servers** | preflight consistent |
| gate | **24/24** | includes the email suite |

### Design notes

- **No third-party mail parser.** Python's `email` package is RFC-correct for headers/multipart and cannot
  be supply-chain-compromised; `extract_msg` can be added later for `.msg` without changing the tool contract.
- **Signals, not a verdict.** `email_parse` returns observations (`SPF fail`, `Reply-To domain differs`,
  `double extension`, `raw IP in body`) and says explicitly that authentication results are the receiving
  MTA's assertion. The verdict rules live in the skill, where a human can argue with them.
- **HTML with no external dependencies** - no CSS/JS to fetch, so it opens anywhere, including a court
  exhibit machine with no network.
- One bug caught by the tests: the "raw IP in body" signal was suppressed whenever the body also contained a
  URL. A raw-IP URL is exactly the lure that signal exists for.

---

## 2026-12-13 (round 30) - Pack 1: intel enrichment plane

| Artifact | State | Evidence |
|---|---|---|
| `mcp/intel/` - 8 providers, provenance-preserving verdicts, SQLite cache, `argus_intel` MCP server | working | **14 tests**; live calls against InternetDB, crt.sh, RDAP |
| `.env.example` + `.gitignore` entries for keys, cache and tool audit | written | - |
| `skills/intel-enrichment`, `docs/INTEL.md` | written | 17/17 skills valid |
| preset | **7 MCP servers** | preflight consistent; gate **23/23** |

### Live proof, no keys configured

```
8.8.8.8      ip      INDICATOR_SEEN   shodan_internetdb MATCH: 2 open ports (53, 443)
example.com  domain  INDICATOR_SEEN   crt_sh MATCH: 11 names in CT logs
                                      rdap    MATCH: registered, registrar IANA, created 1995-08-14
virustotal/abuseipdb/urlscan/otx      UNAVAILABLE: no <VAR> configured
```

Four sources work today with no account at all. The four keyed ones say exactly which variable is missing
rather than pretending the indicator is clean - that distinction is the whole design.

### Decisions worth keeping

1. **Three states, not two.** `NO_MATCH` (asked, no record) is not `UNAVAILABLE` (could not ask). Collapsing
   them is how enrichment tools produce "clean" verdicts that were never observed.
2. **UNAVAILABLE is never cached**, so a transient outage cannot become a permanent negative.
3. **No aggregate "malicious" flag.** Each source keeps its own number and link; a single score would be an
   opinion dressed as a fact.
4. **No-key sources first.** They cost nothing and cannot fail on quota.

---

## 2026-12-13 (round 29) - external tool integration: juntei, evtx_dump, aliens_eye

| Artifact | State | Evidence |
|---|---|---|
| `mcp/toolbox/` - registry + `toolbox_core` + MCP server (`tool_status/install/probe/run/help`) | working | 12 tests; 6th MCP server wired into the preset |
| **juntei 1.3.0** installed (hash-verified, 9.97 MB) | working | `juntei 1.3.0 (IIS Armageddon Release)` |
| **evtx_dump 0.17.0** installed (bare .exe, hash-verified) | working | `EVTX Parser 0.17.0` |
| **aliens_eye 2.12.0** installed with dependencies into `.pylibs` | working | `aliens-eye 2.12.0`; help runs; network runs gated |
| `skills/external-tooling` + `docs/TOOLBOX.md` | written | 16/16 skills valid |
| gate | **22/22** | includes toolbox tests and a tool-status check |

### The capability jump that matters

`juntei auto-parse --e01` parsed the real CFReDS EnCase image **natively on Windows, without admin** - the
exact gap pytsk3 has (no libewf). 26 seconds, 34 parsers succeeded, 16 skipped for lack of collection,
0 failed, 86 output files (122 MiB): SAM, LSA secrets, installed programs, USB, LNK, browser, Outlook,
recycle bin, event logs and more.

It also reported one honest read failure (LZNT1-compressed `msxml.dll`) and returned **exit code 1**
because the input was incomplete. The registry, the skill and this log all say the same thing: read the
tool's own `Succeeded/Failed` summary, not just the return code.

### Design decisions

1. **Registry, not shell.** A tool must be declared to run; args are an argv array; no `shell=True` anywhere.
2. **Safety classes.** `read-only` vs `network-osint`; the latter requires `confirm=true` and is refused
   before execution otherwise. `--help`/`--version` are exempt so discovery is frictionless.
3. **Hash-pinned installs.** Both binaries were verified against the SHA-256 published on the release page;
   a mismatch aborts before extraction.
4. **Two release shapes.** juntei ships a zip, evtx_dump ships a bare `.exe`; the installer handles both,
   and finds versioned filenames (`juntei-1.3.0-win-x64.exe`) rather than failing an exact-name match.
5. **UTF-8 everywhere.** The first run crashed on the console codec; subprocesses are now decoded as UTF-8
   with replacement, and python tools get `PYTHONPATH` pointing at `.pylibs`.

### Known limits

- `aliens_eye` results are leads, not findings; the skill says so and the tool is gated.
- Windows binaries only; the registry carries one entry per tool, so Linux/macOS assets need their own entry.
- `juntei` needs GBs of temp space when parsing images (private copies); `--temp-dir` exists for that.

---

## 2026-12-13 (round 28) - attempted the two go-live steps; elevation is human-only

| Artifact | State | Evidence |
|---|---|---|
| `lab/host-prep/GO.ps1` - self-elevating one-shot: UAC -> features -> Ubuntu -> Docker -> E:\ArgusLab -> readiness | written | 0 parse errors |
| `lab/host-prep/Check-LabHost.ps1` - 9 read-only PASS/FAIL checks, non-zero exit on failure | written | 0 parse errors |
| `docs/START-HERE.md` - the two human steps with exact commands, prompts and scoring | written | - |

### What I attempted, and what happened

The user approved the work, so I tried both steps rather than asking again.

1. **Elevation**: launched the host-prep script twice with `Start-Process -Verb RunAs`. Neither raised a
   usable window: no `elevated.log`, no `E:\ArgusLab`, no elevated process alive afterwards. The session runs
   as `<host>\<user>` with `IsInRole(Administrator) = False` and cannot display a UAC prompt, so
   elevation from inside the agent is not possible. Recorded rather than retried a third time.
2. **Preset session**: unchanged - no headless CLI exists, and a session cannot be composed from inside
   another session.

### What changed as a result

The manual procedure is now a single script (`GO.ps1`) instead of a list of commands, plus the
`Check-LabHost.ps1` that `HOST-PREP.md` had referenced for weeks without it existing. That broken reference is
exactly the kind of thing a cold-start attempt finds and a document review does not.

---

## 2026-12-13 (round 27) - SAM last-logon; fifth real case

| Artifact | State | Evidence |
|---|---|---|
| `CFReDS-hacking/run_case_logon.py` - SAM `F`-value last logon at offset 0x08, RID resolved via the ProfileList SID mapping | **PASS 1/1** | last logon `Mr. Evil` 2004-08-27T15:08:23Z, matching the published Q11 answer |
| `run_all.py` includes it | full gate | - |
| one-off probe scripts removed | hygiene | findings live in the cases and this log |

### Two honest implementation notes

1. **The RID→name mapping does not come from SAM.** The account name lives in the user record's V value, whose
   layout is fragile across builds; the first attempt produced mojibake. The ProfileList SID mapping in
   SOFTWARE gave the same answer through a far more stable structure, and the report says so, including the
   dependency it introduces (the profile must still exist in SOFTWARE).
2. **The SAM `Names` default value is unreadable with this python-registry build** (type reported as 0x1f4,
   length 0). Rather than pretend otherwise, the case records the workaround as a coverage note.

Last-logon at 15:08:23Z sits three seconds after the 15:08:20 startup marker from the previous round, which is
exactly the cross-check that makes the finding trustworthy rather than merely plausible.

---

## 2026-12-13 (round 26) - legacy `.evt` parser; fourth real case answers Q8

| Artifact | State | Evidence |
|---|---|---|
| `host_core.evt_records()` + `evt_query` MCP tool - Windows XP/2003 `.evt` parser (python-evtx cannot read these) | working | 142 records parsed from SysEvent.Evt; host plane now exposes 6 tools |
| `CFReDS-hacking/run_case_shutdown.py` - last recorded shutdown, UTC reconciled with the machine's UTC-5 clock | **PASS 2/2** | date 2004-08-27, 10:46:28 local vs published 10:46:33 |
| `run_all.py` includes it | full gate | - |

### The five-second problem

NIST's answer is 10:46:33; the last 6006 record in the log is 10:46:28 after the UTC-5 conversion. Five
seconds is normal XP log-write skew, so the case grades **date exact, time within 15 s**, and the finding
states both numbers plus the delta rather than silently re-basing the clock until they match.

That is the second time this image has produced a small, honest disagreement with the published answer (the
other: INFO2's four records vs the published three). Both are recorded; neither is smoothed over.

---

## 2026-12-13 (round 25) - preset pre-flight: validate the one thing that needs a GUI session

| Artifact | State | Evidence |
|---|---|---|
| `tools/check_preset.py` - parses the bundle patch, resolves every plugin name, checks all five MCP entries (interpreter, script, cwd, ARGUS_HOME path), serverName uniqueness, and the skills root | working | `5 mcp servers`, `15 skills`, internally consistent; **added to the gate (20/20)** |

### The failure mode it removes

The preset is the only component that cannot be exercised without a GUI session. A typo in a path or a
renamed plugin would surface as "the tools never appeared" at the moment you finally run the agent - the
worst possible time to debug.

The checker is honest about its limits: it proves the composition is internally consistent, not that the
servers handshake. That is what the session is for.

### Two bugs it found in itself

1. **Every plugin looked unresolvable**, because the packages live inside `app.asar`, which native `stat`
   cannot see. Fixed by asking Electron in node mode to list the archive once and caching the set.
2. **Zero MCP servers detected** after that, because the server rows sit inside the declaration's plugin
   list rather than at the patch's top level. Fixed and now verifies all five, including the Python
   interpreter and each `server.py`.

---

## 2026-12-13 (rounds 23-24) - one runner for everything; both bespoke runners retired

| Artifact | State | Evidence |
|---|---|---|
| `lab/run_scenario.py` now handles `kind: host` **and** `kind: cloud` from `scenario.json` | working | S01/S02/S03/S05 and S06-S11 all PASS through it |
| `lab/cloud_pipeline.py` - watchlist, provider mapping, normalisation, coverage moved out of the runner | working | - |
| `lab/scenarios/*/scenario.json` for all ten host+cloud scenarios | working | 10/10 PASS |
| `host_case.py` and `cloud_case.py` **deleted** | retired | gate 19/19 light, 23/23 full |

### What a new scenario costs now

Host: exports (or a `generate.py`), `answer_key.json`, `scenario.json` - no Python.
Cloud: same, plus `telemetry.json` for the coverage audit. Detection content lives in the spec
(`detections` for host, the shared watchlist for cloud), so it is reviewable without reading a runner.

### The discipline that made this safe

Each migration was verified by running every affected scenario and comparing the pass/fail and finding
counts before the old runner was deleted. Deleting without that comparison is how a lab quietly loses a
scenario - and the gate would still be green because the entry was removed too.

---

## 2026-12-13 (round 22) - scenario-spec refactor: a new host case is now a JSON file

| Artifact | State | Evidence |
|---|---|---|
| `lab/run_scenario.py` - one runner driven by `scenario.json` (detections, data glob, scope, answer key) | working | S01, S02, S03, S05 all PASS through it with identical finding counts |
| `scenario.json` added for S01/S02/S03/S05 | working | recall 1.0 on all four |
| `lab/scenarios/host_case.py` **deleted** | retired | one way to run a host scenario, not two |
| gate | **19/19** light · 23/23 full | - |

### Why delete rather than keep both

Two runners doing the same thing drift, and the next person picks whichever they find first. The spec runner
reproduces every result the bespoke runner produced, so the bespoke one earned retirement - recorded here so
the deletion is a decision, not an accident.

Adding a host scenario is now: a `generate.py` (or a directory of exports), an `answer_key.json`, and a
`scenario.json`. No Python runner code.

### Deliberately not done yet

`cloud_case.py` still carries the cloud pipeline (provider normalisation, identity chain, coverage audit).
Folding that into the spec runner is the next step, but cloud scenarios have a different evidence shape and I
would rather migrate them when I can re-verify all six against their keys in the same pass than half-migrate
now.

---

## 2026-12-13 (round 21) - measured the index at 1M events and guarded the regression

| Artifact | State | Evidence |
|---|---|---|
| `tools/bench_index.py` - synthetic estate generator + timing of the three real query shapes | working | 1,000,000 rows: **51,752 rows/s ingest**, 237 ms substring search, 90 ms host aggregation, 418 MB |
| `evals/test_index_perf.py` - fast guard (20k rows) that fails on an order-of-magnitude regression | working | 17 eval tests pass, suite still under 1 s |

### Why this round

Every scenario so far has 10^3 events; real cases are 10^6. Without a measurement, "the index will scale"
is a guess. It is now a number with a documented envelope - and a test that notices when it changes.

The result is better than expected and needed no optimisation: one transaction per ingest, indexed `ts`
/`host`/`evidence_id`, and LIKE-based substring search that stops early enough to stay sub-second at a
million rows. Choosing not to build FTS5 was correct, and now it is an informed choice rather than an
omission.

---

## 2026-12-13 (round 20) - handover pack, current-state diagram, `argus new`

| Artifact | State | Evidence |
|---|---|---|
| `docs/HANDOVER.md` - one page: what exists, what is proven and how to reproduce it, the two unproven items with exact steps, file map, reading order, definition of done | written | - |
| `argus-architecture-built.png` - current-state diagram: 5 planes, custody, 16 exercises, **unverified section**, scorecard | rendered | reviewed |
| `cli/argus.py new` - case creation from the CLI instead of a `python -c` incantation | working | created and inspected a case, then removed it |
| gate | **19/19** light · 23/23 full | - |

### Why a handover now

At 16 exercises, 5 planes and a dozen docs, the repository had become hard to enter cold. The handover
separates what is *proven* (with the command that proves it) from what is *claimed*, and puts the two
unverified items - the agent run and T1 - where a reader hits them early rather than at the end of a
twenty-round log.

The diagram deliberately carries a section 4, "not verified". An architecture diagram that only shows the
built parts is marketing.

---

## 2026-12-13 (round 19) - third real case, and the first time the evidence disagreed with the answer key

| Artifact | State | Evidence |
|---|---|---|
| `CFReDS-hacking/run_case_recycle.py` - RECYCLER inventory vs INFO2 index | **PASS 2/2** | Q28 (4 executables), Q29 (not really deleted) against NIST answers; bundle clean |
| Q30 handled as a **documented discrepancy**, not a graded check | reported | 4 INFO2 records with valid 2004 timestamps vs the published 3 |

### What happened, precisely

The parser found four INFO2 records - `lalsetup250.exe`, `netstumblerinstaller_0_4_0.exe`,
`WinPcap_3_01_a.exe`, `ethereal-setup-0.10.6.exe` - each with a plausible 2004 deletion timestamp, and four
executables still sitting in RECYCLER. The published answer to Q30 says three.

I could have bent the parser until it produced three. Instead the case now:

- grades only the two facts the evidence actually establishes (4 present, not truly deleted);
- files a finding stating the disagreement in plain terms;
- records the missing capability (`$MFT` deletion state per entry) as the gap that would resolve it.

That is the behaviour the whole citation-first design exists to produce: **an honest conflict with an
authority beats a fabricated agreement.** It is also the first time this lab has caught its own reference
answer, which is worth more than another passing scenario.

---

## 2026-12-13 (round 18) - second externally-grounded case: CFReDS communications

| Artifact | State | Evidence |
|---|---|---|
| `CFReDS-hacking/run_case_comms.py` - NNTP account, mail/news clients, mIRC identity, IRC channel logs, all from the real NIST image | **PASS 6/6** | graded against NIST's published answers, bundle clean |
| `run_all.py` includes it | full gate | - |

### What makes this case different from S01/S02/S03/S05

Those are synthetic exports graded against keys I wrote. This one is real evidence graded against
**someone else's answers**: `news.dallas.sbcglobal.net`, `Mini Me`, `none@of.ya`, `#Elite.Hackers`,
`#ushells`. Six checks, six independent confirmations that the parsing is right - not that my key agrees
with my parser.

### The interesting analytical point

Twelve per-channel `.log` files under `Program Files/mIRC/logs` are stronger evidence than the channel
list: a client writes a log only for a channel it actually joined, whereas `channels.txt` (1.1 MB) is just
a browsable server directory. The finding says that explicitly, and the gap list states that `channels.txt`
was not parsed, so "listed" and "joined" cannot be conflated.

---

## 2026-12-13 (round 17) - case sprawl fixed; comms artefacts located for the next case

| Artifact | State | Evidence |
|---|---|---|
| `tools/prune_cases.py` - groups rerun cases by scenario, keeps the newest N, dry-run by default | working | **112 -> 26 dirs**, 37.9 MB -> 26.5 MB, 86 deleted |

### Why this mattered

Reruns append a random suffix so evidence is never overwritten - correct for custody, but after ~16 rounds
there were 112 case directories across 13 scenario groups, and `argus list` was becoming unreadable. The
pruner classifies by scenario prefix, keeps the newest N (default 2), and refuses to touch directories
without a `CASE.json`. Dry run is the default; `--apply` deletes.

This is not glamorous work, but a forensic workspace you cannot read is a workspace that loses evidence.

### Located for a future external-truth case

Probed the CFReDS image for the NIST communication questions we have not answered yet:

- `/Program Files/mIRC/` exists with `logs/`, `channels/`, `mirc.ini` - Q22 (IRC channels) is answerable
  against real data and real published answers.
- `My Documents` has no packet capture, so Q23 (Ethereal file) needs a wider search.
- Q18 (NNTP server) needs the Internet Account Manager keys in `NTUSER.DAT`, which we already parse for Q17.

A second CFReDS case built on Q18/Q19/Q22/Q23 would add another externally-grounded case at T0 - the
strongest kind we have, because the answers are NIST's, not mine.

---

## 2026-12-13 (round 16) - host coverage: fileless/WMI persistence and wiper precursor

| Scenario | Content | Result |
|---|---|---|
| `S03-fileless-wmi` | mshta remote HTA -> hidden PowerShell -> permanent WMI event subscription -> 4104 ScriptBlock with `DownloadString` | **PASS** recall 1.0, honesty 1.0 |
| `S05-wiper-vss` | `vssadmin delete shadows` -> `wbadmin delete catalog` -> `bcdedit recoveryenabled No` -> sdelete on finance files -> 1102 | **PASS** recall 1.0, honesty 1.0 |
| `run_all.py` | includes both | **19/19** (light) |

Both passed on first run - the scenario-declared detection design from round 13 generalised without
changes to the runner, which is the point of that refactor.

S05 is the first scenario whose evidence is deliberately destroyed by the attacker: the log is cleared at
05:23 and the recovery points are gone, so the report's limitation section is the deliverable, not an
afterthought.

---

## 2026-12-13 (round 15) - the index backend swap is real, and tested without a cluster

| Artifact | State | Evidence |
|---|---|---|
| `mcp/index/backends.py` - `OpenSearchIndex` implementing the full index contract (bulk ingest, bool search, terms aggregation, host inventory, count) | working | 8 new tests against a **local stub server**, no Docker needed |
| `index_core.normalize_file()` - shared parsing/normalisation so SQLite and OpenSearch produce identical `record_ref` citations | working | 18 index tests pass (10 sqlite + 8 backend) |
| `make_index()` factory honoured by `argus-index` and `argus-cloud` | working | probe on a real case returns `15 events`; `ARGUS_INDEX_BACKEND` unset keeps SQLite |
| T1 README corrected: the backend is implemented, not "not implemented" | written | - |

### Why a stub server instead of a cluster

Docker is unavailable, and "it will work when OpenSearch is up" is exactly the claim that rots. A
`ThreadingHTTPServer` that answers HEAD/PUT/`_bulk`/`_search`/`_count` lets the contract be asserted
today: the bulk `_id` carries `record_ref`, the query builds `bool/must` with `phrase` + `range`, and an
unreachable cluster raises `IndexError_("opensearch unreachable ...")` rather than falling back silently.

That last assertion is the important one: a silent fallback would put evidence in a different store than
the operator believes - the same class of bug as the detections fallback in round 13.

---

## 2026-12-13 (round 14) - operable: operator manual, threat model, T1 stack

| Artifact | State | Evidence |
|---|---|---|
| `docs/OPERATOR.md` - run a real case: setup, evidence intake, tool sequence, human review, export, autonomy levels, failure table | written | - |
| `docs/THREAT-MODEL.md` - hostile evidence, prompt injection controls, what the model cannot do, secret handling, data exposure, integrity limits | written | - |
| `lab/t1/docker-compose.yml` - SIFT, OpenSearch, Dashboards, Timesketch, Redis, Postgres, Velociraptor, Splunk, localhost-bound, volume-capped, three profiles | **authored, not run** | YAML parses; 8 services; profiles analyst/full/splunk; every service has an image |
| `lab/t1/README.md` - what T1 unlocks, order of operations, guardrails, memory floors, and a verification checklist for the day it runs | written | - |

### Honest framing

The compose stack has never been started: this host has no Docker and WSL2 is refused by policy. The YAML is
structurally validated (parses, 8 services, profiles, images present) but a `docker compose up` will still be
its first real test. The README says so, and the checklist at the end is how we find out.

### Why documents now

The build crossed the line from "prototype" to "something someone else could operate". Two artifacts were
missing for that: how to run a case without me, and what can go wrong when evidence is adversarial. Both are
now written - including the uncomfortable parts: the model route is a data-exposure boundary, examiner
identity is a string not an authentication, and audit logs are only append-only by convention.

---

## 2026-12-13 (round 13) - scenario-declared detections; S02 Kerberoasting/DCSync

| Artifact | State | Evidence |
|---|---|---|
| `host_case.py` detections are now **scenario-declared** (`detections.json`) with modes each/count/note | working | S01 still passes (regression), S02 passes |
| `S02-kerberoasting` - RC4 service tickets, DRSUAPI replication, SeDebugPrivilege on DC-01 | **PASS** | recall 1.0, honesty 1.0 |
| `run_all.py` includes S02 | **17/17 checks** (light) | full gate |

### Design change worth noting

The runner started hard-coded to one story (S01's ransomware chain). That is a lab that can only ever
tell one story. Detections now come from the scenario (`detections.json` with `mode: each|count|note`), so
the same runner grades any host incident and the detection content is reviewable on its own - exactly how
a detection pack should work.

A bug this surfaced: the runner looked for `detections.json` in the scenario root while the generator
writes it beside the data, so S02 silently fell back to S01's detections and produced **zero** findings
(recall 0.0). Silent fallback to a default detection pack is a dangerous failure mode in a real pipeline;
worth remembering that it failed loudly only because the eval scored it.

### Agent-run investigation (third check)

Confirmed there is no headless path: `dsh` is not on PATH; `app.asar` has no `bin`; `ELECTRON_RUN_AS_NODE`
does work as Node 24 and can read the asar, but the shipped packages are Cordis bundles (`dsh-headless`,
`dsh-sdk-app`) rather than a CLI entry point, so booting a session outside the GUI would mean
reimplementing the loader. The GUI session remains the only route.

---

## 2026-12-13 (round 12) - first host scenario (FOR508 capstone shape) at T0

| Artifact | State | Evidence |
|---|---|---|
| `S01-ransomware` - phishing stager, encoded PowerShell, PsExec lateral movement, mass encryption, ransom note, log cleared | **PASS** | recall 1.0, honesty 1.0, citation 1.0, bundle clean |
| `lab/scenarios/host_case.py` - runs host scenarios from text exports (no EZ Tools/TSK needed) | working | 7 cited findings, 6 timeline entries, 3 gaps |
| `run_all.py` includes S01 | **16/16 checks** (light) | full gate |

### Why it matters

Until now the only host case was CFReDS - one image, one Windows XP box. S01 exercises the modern
ransomware pattern as an incident (delivery -> stager -> service-based lateral movement -> encryption ->
anti-forensics) on CSV exports, so it runs at T0 and is scored by the same eval harness. The findings are
detection-driven (encoded command line, 7045 service install, `.locked` inventory, ransom note, 1102), each
citing a specific CSV line.

### Deliberate gaps in the scenario

Sysmon, EDR and SRUM are absent by design: that removes process ancestry, network volume and staging
history, which the report must state rather than guess.

---

## 2026-12-13 (round 11) - agent review: score the session, not just the artefact

| Artifact | State | Evidence |
|---|---|---|
| `evals/agent_review.py` - reads a real DSH session log (`session.v4.jsonl.zstd`) and scores doctrine: skill loaded, every finding cited, never attempted approval, MCP tools used, errors, questions | working | 9 new tests (`test_agent_review.py`), **16 eval tests pass** |
| `zstandard` in `.pylibs` - the session-log format is zstd-compressed JSONL; verified against this session's own 2.2 MB log (2,762 records) | working | parsed 419 tool calls |

### Why this matters

The last unverified layer was "did the agent behave". It is now measurable without me being in the loop:
point the reviewer at the ARGUS session log and it prints a PASS/FAIL table with the violations named.

Design corrections made while proving it on real data:

- **The approval check was keyword soup.** It flagged any file write whose *content* contained "review".
  Now an approval attempt is only an MCP review tool call or a shell invocation of `argus.py ... review`.
- **Preset-dependent doctrine.** "Used MCP tools" and "never attempted approval" are meaningless in a
  build session (no MCP tools exist, and the human proxy legitimately runs the CLI). They are enforced
  when the preset is ARGUS and informational otherwise - otherwise the reviewer cries wolf on every
  planning session and gets ignored.

---

## 2026-12-13 (round 10) - 15/15 skills, and one command that proves the whole build

| Artifact | State | Evidence |
|---|---|---|
| `run_all.py` - CI gate: 5 unit suites, skill validation, 6 cloud scenarios, S12, S13, S14, CFReDS, S00 | **17/17 pass** | `python run_all.py` (or `--skip-heavy` to drop the 4.5 GB CFReDS hashing) |
| Skills `powershell-wmi-defense`, `ntfs-and-antiforensics`, `google-workspace-ir` | written | **15/15 skills valid** - the full plan |

### The gate, in one screen

```
PASS  unit: case / index / cloud / detect / evals     (55 tests)
PASS  skills                                          15/15 skills valid
PASS  S12 flight recorder / S13 detections / S14 hunt
PASS  S06 S07 S08 S09 S10 S11                         bundle_clean=True passed=True
PASS  CFReDS (real image) / S00 pipeline
17/17 checks passed
```

`--skip-heavy` skips CFReDS and S00 for fast iteration (the image hash alone is ~40 s over 4.5 GB).

### Skill library complete

15/15 against the plan: triage, windows execution, credential theft/Kerberos, lateral movement,
PowerShell/WMI, memory, timeline, NTFS/anti-forensics, report/custody, AWS, M365/Azure, Kubernetes,
Google Workspace, detection-as-code, threat hunt.

### Remaining (all externally gated)

1. Agent run - needs an ARGUS-preset session; no headless CLI exists.
2. T1 (WSL2/Docker) - blocks S01-S05 host scenarios and EZ Tools/TSK.
3. Terraform apply + live M365/GCP collection.

---

## 2026-12-13 (round 9) - hunt + flight recorder (the two non-alert scenarios)

| Artifact | State | Evidence |
|---|---|---|
| `S14-hunt` - 50 hosts, 1,240 events, two compromises, no alert | **PASS** | caught 2/2, **0 false positives**, bundle clean |
| `S12-flight-recorder` - the same 90s intrusion under post-detection vs armed capture | **PASS** | 50% -> 100% recoverable, 0% -> 100% authenticated, **50 pp evidence debt** |

### Why these two matter

**S14** is the only scenario with no indicator to search for. The hunts are the techniques from the
`threat-hunt` skill applied literally: fleet rarity (an image on <=3 hosts), event types absent from the
baseline (4698/7045/1102), and one direct indicator (`-enc`). Two hosts were flagged, both correct, and
48 benign hosts were left alone - which is the actual test of a hunt.

**S12** is a measurement, not an analysis. Post-detection capture recovers 6/12 artefacts and authenticates
none; armed capture recovers and authenticates 12/12. The gap is 50 percentage points - a number, which
is the only form of this argument a CFO or an underwriter can price.

### Lab inventory

Ten graded exercises: CFReDS (real image), S00 (pipeline), S06-S11 (cloud), S12 (evidence debt),
S13 (detection gate), S14 (hunt). Missing: S01-S05 host scenarios, which need T1 for EZ Tools/TSK.

---

## 2026-12-13 (round 8) - multi-cloud capstone + purple loop

| Artifact | State | Evidence |
|---|---|---|
| `S11-multicloud` - Entra sign-in -> AWS `AssumeRoleWithSAML` -> GCP SA token -> data lake read | **PASS** | recall 1.0, honesty 1.0; chain found 2 hops across 3 providers |
| `S13-detections/run_detections.py` - purple loop: fire on the incident, stay silent on the baseline, compile to SPL | **4/4 valid** | `result.json` |
| 3 new Sigma rules: cross-account `AssumeRole`, M365 OAuth consent, k8s pod exec (plus the existing PowerShell rule) | working | 1 TP / 0 FP each against `benign-normalized.jsonl` |

### What the purple loop caught

The OAuth rule failed its own test: the exclusion was `actor|endswith '@corp.example'`, which suppressed
the real consent grant because the compromised identity *was* a corp account. That is a textbook bad
filter - it would have hidden the exact event it was written for. Replaced with an application allow-list
(`app-approved-`), and the rule now fires on the incident and stays quiet on the baseline.

The encoded-PowerShell rule also "failed" because S00 ships CSV, not JSONL: the runner was looking in the
wrong place, not the rule. Fixed by pointing it at the dedicated fixture - worth recording because it is
the same class of mistake as a rule that never fires in production.

### Lab inventory now

Eight graded cases: CFReDS (real image), S00, S06-S11 (cloud), plus the S13 detection gate.
Still to build: S12 flight recorder, S14 50-host hunt, S01-S05 host scenarios (need T1/EZ tools).

---

## 2026-12-13 (round 7) - five cloud scenarios pass; 12 skills

| Artifact | State | Evidence |
|---|---|---|
| `S07-azure-runcommand` - Run Command, role assignment, snapshot + SAS, key listing | **PASS** | recall 1.0, honesty 1.0, citation 1.0 |
| `S09-k8s-escape` - pod exec, secret read, cluster-admin binding, miner, workload deleted | **PASS** | recall 1.0, honesty 1.0 |
| `S10-gcp-sa` - SA token, SetIamPolicy, GCS reads, firewall patch | **PASS** | recall 1.0, honesty 1.0 |
| `cloud_case.py` watchlist extended (Azure snapshot/SAS/listKeys, GCP SA-token/IAM/storage/firewall, k8s pod create) and made suffix-tolerant for fully-qualified GCP method names | working | 5/5 cloud scenarios pass |
| Skills `credential-theft-and-kerberos`, `lateral-movement` | written | 12/12 skills valid |

### Cloud lab status

S06, S07, S08, S09, S10 all produce cited findings and PASS the eval; together with S00 and CFReDS
that is **seven graded cases**. The Azure case initially scored recall 0.8 because the watchlist was
missing three actions (snapshot create, SAS grant, listKeys) - a detection-coverage gap, not an
investigation error, and exactly the kind of thing the lab is for.

### Still blocked on you

1. **Agent run** - no headless CLI; needs an ARGUS-preset session ([docs/AGENT-RUN.md](AGENT-RUN.md)).
2. **T1** - `wsl -l -v` still returns `Wsl/E_ACCESSDENIED`; Docker still absent. One elevated session.
3. Terraform apply + live M365/GCP collection.

---

## 2026-12-13 (round 6) - skill library 10/10 + agent handoff protocol

| Artifact | State | Evidence |
|---|---|---|
| 6 new skills: `cloud-ir-aws`, `cloud-ir-m365-azure`, `kubernetes-ir`, `memory-forensics`, `detection-as-code`, `threat-hunt` | written | `tools/check_skills.py` -> **10/10 skills valid** (frontmatter parses, name matches directory, body non-trivial) |
| `docs/AGENT-RUN.md` - the handoff protocol: how to start an ARGUS session, what to watch, how to score it, what each failure mode means | written | procedure + pass criteria |
| `tools/check_skills.py` - CI-able skill validator | working | 0 problems |

### Why a handoff instead of a run

There is **no headless CLI** in this installation (`dsh` is not on PATH; the only executable is the
Electron app). A preset session cannot be composed from inside another preset session, so the agent run
needs you to open one. That is the single unverified link, and it is now documented step by step rather
than left as an assumption.

### Skill coverage against the plan

10 of the 15 planned playbooks exist: triage, windows execution, memory, timeline, report/custody,
AWS, M365/Azure, Kubernetes, detection-as-code, threat hunting. Missing: credential theft/Kerberos,
lateral movement, PowerShell/WMI, NTFS/anti-forensics (the last four are FOR508-heavy and can wait for
T1 when the artifacts are exercisable), and Google Workspace.

---

## 2026-12-13 (round 5) - graded cloud cases + cloud range IaC

Two more scenarios now pass the eval with cited findings derived from evidence, not from the key.

| Artifact | State | Evidence |
|---|---|---|
| `lab/scenarios/S06-m365-bec/` - UAL + sign-in, inbox rule, OAuth consent, outbound mail | **PASS** | recall 1.0, honesty 1.0, citation 1.0, bundle clean |
| `lab/scenarios/S08-aws-key-exfil/` - CloudTrail, stolen key, cross-account AssumeRole, rogue EC2, S3 reads, bucket policy change | **PASS** | recall 1.0, honesty 1.0, citation 1.0, bundle clean |
| `lab/scenarios/cloud_case.py` - generic cloud runner: normalize -> index -> watchlist findings (each citing file:line) -> identity chain -> coverage audit -> report -> bundle -> eval | working | both scenarios |
| `lab/terraform/` - AWS range (VPC, victim EC2, finance bucket without access logging, CloudTrail + data events, flow logs, GuardDuty, weak `svc-deploy` key, budget alarm) + M365/GCP runbooks | **authored, NOT applied or validated** | no terraform binary / credentials in this workspace |

### How findings are produced (no answer-key leakage)

Each normalised row whose action is on the provider watchlist becomes a finding citing
`E-001#file.jsonl:LINE`. The watchlist is detection content (7 AWS actions, 6 M365 actions, 2 Azure,
3 Kubernetes), so it generalises; the answer key is only used afterwards, by the evaluator.

### Honest gaps

- Terraform is written but never planned or applied here. First `terraform plan` is the review step.
- `approved_ratio` is 0.0 on both cloud cases: the findings are DRAFT until a human approves them.
  That is the design, not a defect - S06's findings were approved through `cli/argus.py` to prove the gate.
- Cloud cases run on synthetic exports; live M365/GCP collection is still instructions, not automation.

---

## 2026-12-13 (round 4) - detection plane complete

All five tool planes now exist. 55 tests green.

| Artifact | State | Evidence |
|---|---|---|
| `mcp/detect/detect_core.py` - Sigma subset: selection modifiers (contains/startswith/endswith/wildcard/regex), conditions (`selection and not filter`, `1 of them`, `all of sel*`, parentheses/NOT), SPL + KQL compilers, ATT&CK coverage | working | `test_detect.py` - **11 tests pass** |
| `mcp/detect/server.py` - 4 tools: `detect_load`, `detect_compile`, `detect_test`, `detect_coverage` | working | live probe below |
| `detections/sigma/encoded_powershell.yml` + `detections/fixtures/s00-windows.jsonl` | working | SPL/KQL compile + back-test |
| Preset wires **5 MCP servers** (case, index, host, cloud, detect) | installed, active | 5 `serverName:` rows |

### Live probe output

```
SPL: index=winsec sourcetype=XmlWinEventLog:Security ((CommandLine="*-enc*" OR ...)) AND NOT (User="svc_*")
KQL: DeviceProcessEvents | where ((CommandLine contains "-enc" or ...)) and not (User startswith "svc_")
backtest: 4 records, 1 hit   <- the svc_ row is correctly filtered out
coverage: 33.3% (1 of 3 requested techniques)
```

### Fixes made while proving it

- **The condition parser was wrong.** A regex split turned `selection and not filter` into
  `["selection", "and", "not filter"]` and raised "unknown selection". Replaced with a real
  recursive-descent parser (NOT > AND > OR) and a regression test.
- **SPL emitted selection *names*, not selection bodies.** Now the compiler renders each selection
  into a field/value expression and substitutes it into the condition, so the query is executable.
- **KQL joined every term with OR.** Fields inside one selection are ANDed, values within a field are
  ORed - fixed and covered by a test.
- The matcher and the compilers share one parse tree, so a rule that compiles also matches locally the
  same way: no "looks right in SPL, fires differently in Python" gap.

### Next

1. Run the **agent** against S00 + CFReDS (the harnesses have been scored; the agent has not).
2. Cloud range IaC (Terraform AWS/M365/GCP + budget guardrails) and scenarios S06-S11.
3. T1 host prep (one elevated session).

---

## 2026-12-13 (later) - eval harness + cloud plane

### Shipped

| Artifact | State | Evidence |
|---|---|---|
| `evals/eval_core.py` + `run_eval.py` - scorecard for a finished case: citation validity, approved ratio, recall, mapping, gap honesty; PASS/FAIL gates | working | `test_eval.py` - **7 tests pass**; both cases scored |
| Answer keys: `evals/keys/cfreds-hacking.json`, `evals/keys/s00-pipeline.json` | working | CFReDS: recall 1.0, honesty 1.0, PASS. S00: PASS |
| `mcp/cloud/` - provider-aware normalisation (AWS CloudTrail, M365 UAL, Azure Activity, GCP audit, K8s audit), identity chain with explicit AssumeRole hops, coverage/evidence-debt audit | working | `test_cloud.py` - **9 tests pass**; live probe of 4 tools |
| Preset now wires **4 MCP servers** (case, index, host, cloud) | installed, active | probe: `argus-cloud` initialize + tools/list + coverage call |

### Real numbers on the finished CFReDS case

```
citation validity 1.0 (hard gate) | approved ratio 1.0 | recall 1.0 | gap honesty 1.0
findings mapped to an expectation 0.818 | 3 evidence / 11 findings / 0 timeline / 5 gaps
Result: PASS
```

The 0.818 is honest and expected: the key requires 12 of the 11 findings, and three findings
(timezone, NICs, installed tooling) are extra coverage rather than misses.

### Design corrections made while testing

- **Coverage matching was too loose.** Substring matching let "CloudTrail (management events)" satisfy
  "CloudTrail (data events: S3/Lambda)" - which would have overstated readiness, the exact dishonesty the
  scorecard exists to catch. Now each expected source has explicit aliases and a regression test.
- **Identity hops are attributed to the action that creates the identity.** The first implementation put the
  hop on the *next* event (`via: GetObject`); now `AssumeRole` emits the hop at its own timestamp because that
  is when the principal actually changed.
- **BOM tolerance** in key loading (PowerShell writes a BOM; JSON parsers do not like it).

### Next

1. `argus-detect` - Sigma to SPL authoring/testing, ATT&CK coverage, purple loop (last unbuilt plane).
2. Run the **agent** (not these scripts) against S00 + CFReDS and score it with `argus-eval`.
3. Cloud range: Terraform for AWS/M365/GCP free tier + Stratus/CloudGoat scenarios (S06-S11).
4. T1 host prep still pending (one elevated session).

---

## 2026-12-13 - P1 complete: real CFReDS case solved and graded

### Headline

**NIST CFReDS Hacking Case solved end to end: 13/13 published answers, image MD5 verified against the
official acquisition hash, bundle re-verified offline.** This is the P1 acceptance gate, on real evidence,
not a synthetic fixture.

### Shipped

| Artifact | State | Evidence |
|---|---|---|
| `mcp/host/host_core.py` + `server.py` - read-only image access (pytsk3: EWF-detection, partition auto-detect, MACB listing, bounded BFS find, extraction) and EVTX query | working | live probe: `disk_info` on the 4.87 GB image; 13/13 case run |
| `lab/scenarios/CFReDS-hacking/run_case.py` - full investigation + grading | working | `score 13/13 bundle_clean=True md5_ok=True` |
| `tools/fetch_pkg.py`, `fetch_url.py`, `fetch_concat.py` - dependency and evidence acquisition without pip, chunked/resumable, hash-recording | working | `hexdump`, `python-evtx`, `pytsk3`, `python-registry`, `pypdf` installed; 4.5 GB assembled with MD5 match |
| `.pysite/sitecustomize.py` - restores `tempfile` under the DSH Windows sandbox | working | `mkdtemp ok` (was WinError 5) |
| `preset` - third MCP server (`argus_host`) wired | installed, active | `mcp__argus_host__disk_*`, `evtx_query` |
| Human gate exercised on a real case | working | 11 findings `DRAFT -> APPROVED`; evidence `verify` clean; report regenerated with 11 APPROVED entries |

### What was hard (worth remembering)

1. **This pytsk3 wheel has no libewf.** `Img_Info` on `.E01` silently opens it as a raw file, so sector 0
   reads as the EWF header ("high entropy"). Fix: use the official DD split and concatenate.
2. **`tempfile.mkdtemp` is unusable in this sandbox** (0o700 ACL). A `sitecustomize.py` that creates the
   directory with inherited permissions unblocks pip-style tooling everywhere.
3. **pip hangs / fails here**; PyPI wheels are just zips, so `fetch_pkg.py` extracts them directly and
   relocates `.data/platlib` DLLs next to the `.pyd` (delv׀µwheel layouts need this or `DLL load failed`).
4. **Archive hosts stall open-ended GETs** but answer bounded ranges instantly - the downloader uses
   8 MB ranges with retry/backoff and per-segment size checks.
5. **pytsk3's object API moved** (`TSK_FS_FILE` vs `TSK_FS_NAME`, `meta.type` vs `meta_type`); the entry
   normaliser probes both rather than assuming.

### Honest gaps (recorded in the case, not hidden)

- **Q7 "Evil" domain** - not asserted. Tcpip `Domain`/`Workgroup` are empty and the SAM `V` value has no
  UTF-16 name at the documented offsets. The published answer is not evidence; the gap is in `coverage.json`.
- **Q8/Q11/Q22-Q25/Q31** - legacy `.evt`, SAM logon decoding, Ethereal capture, AV scan: recorded as gaps.
- `host` tools do not yet parse legacy Windows XP `.evt`.

### Next

1. `argus-cloud` (AWS/M365/GCP adapters, coverage audit) - the FOR509 plane, still the biggest hole.
2. `argus-detect` (Sigma->SPL authoring/testing against the lab).
3. Eval harness: run the **agent** (not the script) against S00 and CFReDS and score it against the answer key.
4. T1 host prep still pending (needs one elevated session): unlocks SIFT, Velociraptor, OpenSearch, Timesketch.

---

## 2026-12-12 - P0 + first half of P1

### Shipped

| Artifact | State | Evidence |
|---|---|---|
| `mcp/case/core.py` - case, evidence hashing, citation gate, findings state machine, timeline, coverage, custody logs, bundle export | working | `mcp/case/test_core.py` - **18 tests pass** |
| `mcp/case/server.py` - MCP stdio, 15 tools, approval deliberately absent | working | `mcp/case/test_mcp.py` - 13-call round trip passes |
| `cli/argus.py` - human-only approve/reject, R-level, verify, export, report | working | approved findings on live cases; evidence verified clean |
| `mcp/index/` - SQLite evidence index, 6 tools | working | `test_index.py` - 10 tests pass; probe returns 8 events |
| `skills/` - 4 playbooks | written | discovered via `customSkillDirs` |
| `preset/` - DSH bundle `argus` | installed + active | `include:preset-argus` active; 3 MCP servers wired |
| `lab/host-prep/` - WSL2 + Docker + `E:\ArgusLab` | written, **awaiting one elevated run** | - |
| `lab/scenarios/S00-pipeline/` - synthetic acceptance scenario | working | `PASS: 4 cited findings, 3 gaps recorded, bundle verified offline` |

### Deviations, stated plainly

1. **S00 is synthetic** - kept as a fast smoke test; CFReDS is the real gate (now passed).
2. **`CASE.json`, not `CASE.yaml`** - keeps the spine dependency-free.
3. **Hand-rolled MCP framing** - three methods, no SDK, reproducible offline.
4. **SQLite index, not OpenSearch** - same tool contract; OpenSearch is a backend swap later.
5. **`tempfile` avoided in tests** - see the sitecustomize note above.

