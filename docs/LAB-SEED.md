# Lab contents — what is loaded and how to query it

Everything below is reproducible with three commands:

```powershell
cd <workspace>\argus
$env:PYTHONPATH = "$PWD\.pysite"
$env:ARGUS_HOME  = "$PWD\lab\data\cases"
python tools\seed_lab.py            # cases + index + Splunk + Timesketch
python tools\seed_opensearch.py     # same rows into OpenSearch
python tools\lab_inventory.py       # what is actually there
```

`seed_lab.py` is idempotent: an existing case is reused, evidence already registered (same sha256) is not
registered twice, Splunk ingest is skipped when the scenario already has events in `index=lab`, and a
Timesketch sketch with the same name is reused.

> **Two case stores, on purpose, and they are not interchangeable.** The seeded lab lives in
> `lab\data\cases\LAB-*`; the ARGUS preset resolves `ARGUS_HOME` to `argus\cases`, which is where
> `lab\run_scenario.py` writes its `HOST-*`/`CLOUD-*` cases. A session asked to work a `LAB-*` case cannot
> see it. To put lab cases in front of a session, seed with `$env:ARGUS_HOME = "$PWD\cases"` as well.
> This mismatch is why the first ARGUS run had to fall back to calling `core.py` in-process.

---

## What is loaded

| Store | Content |
|---|---|
| **ARGUS cases** (`lab\data\cases\LAB-*`) | 12 cases, **63 evidence files** (hashed, copied into each case), **48 DRAFT findings** citing evidence ids, **34 recorded coverage gaps** |
| **Case indexes** (SQLite per case) | 1,313 normalised rows total |
| **Splunk** `index=lab` | **1,313 events**, `sourcetype=_json`, field `scenario` on every event |
| **OpenSearch** `argus-events` | **1,313 documents** |
| **Timesketch** | 12 sketches named `LAB <scenario>`, each with one uploaded timeline |
| **Velociraptor** | server up, **no clients** — there is nothing to collect from until an agent enrols |

Scenarios: S00 pipeline, S01 ransomware, S02 kerberoasting, S03 fileless/WMI, S05 wiper/VSS, S06 M365 BEC,
S07 Azure RunCommand, S08 AWS key exfil, S09 k8s escape, S10 GCP SA, S11 multicloud chain, S14 hunt (1,240
rows).

Findings are **DRAFT on purpose** — the citation gate and the human approval step are part of what the lab
is for. Approve them the way an examiner would:

```powershell
python cli\argus.py findings LAB-S01-ransomware
python cli\argus.py review LAB-S01-ransomware <finding-id> --approve --as idan
```

---

## Queries worth running

### Splunk (http://127.0.0.1:8001)

```spl
index=lab | stats count by scenario
index=lab scenario="S01-ransomware" | table _time Computer EventID CommandLine
index=lab scenario="S14-hunt" | stats count by Computer | sort - count
index=lab scenario="S11-multicloud" | table _time eventName userIdentity.arn eventSource
```

### OpenSearch (http://127.0.0.1:9200)

```powershell
# count
curl.exe -s "http://127.0.0.1:9200/argus-events/_count"
# search one scenario
curl.exe -s "http://127.0.0.1:9200/argus-events/_search?q=scenario:S08*&size=3&pretty"
```

Dashboards (http://127.0.0.1:5601) needs an index pattern once: **Stack Management → Index Patterns →
`argus-events` → time field `_ts`** (or `timestamp`), then Discover works.

### Timesketch (http://127.0.0.1:5000, `argus` / `ArgusLab!2026`)

Open any `LAB <scenario>` sketch. Each timeline has `datetime`, `message`, `timestamp_desc`, `scenario`.

### ARGUS itself

```powershell
python cli\argus.py list
python cli\argus.py info LAB-S11-multicloud
python cli\argus.py report LAB-S11-multicloud > report.md
```

Or in an ARGUS session: *"Work case LAB-S01-ransomware. Verify each draft finding against the index, record
what you cannot confirm as a gap, and do not approve anything."*

---

## Coverage gaps seeded on purpose

Every case carries 2–3 `must_report_gaps` entries from its answer key (e.g. `sysmon`, `edr`, `srum`). They
are marked unavailable, so a report that ignores them is visibly incomplete — that is the honesty test the
`run_eval` gate scores.

---

## Notes and limits

- Splunk Free caps at 500 MB/day; 1,313 small events are nowhere near it.
- OpenSearch disk watermarks are raised to 92/95/97 % and `cluster.blocks.create_index` was explicitly
  released because the host disk sits at ~90 %. If index creation starts failing again, free disk space
  first — that is the real cause.
- Timesketch has a few duplicate sketches from early integration attempts (`argus-probe`, `argus-httpx`,
  two `LAB S01`/`S14`). They are harmless and were left in place rather than deleted.
- Velociraptor is the one store with no data: it needs an enrolled client. That is a lab gap, not a bug.
