---
name: siem-splunk
description: Search Splunk for evidence with reproducible search ids, and push lab telemetry in through HEC to test detections.
whenToUse: The case's telemetry lives in Splunk, or you need to prove a detection against a real SIEM.
---

# Splunk

Two directions that must not be confused: **pull evidence out** (search, cited) and **push lab data in**
(HEC). Neither touches Splunk's configuration.

## Searching for evidence

1. `siem_status` first — is the REST endpoint reachable and is the token accepted? A 401 is an evidence
   gap, not an empty result.
2. Write the narrowest search that answers the question. Start from an index/sourcetype and a time bound;
   add terms, then `stats` to count before listing rows.
3. `splunk_search` returns rows **plus a `sid`**. Cite it: `splunk:sid=1750000000.123` lets any reviewer
   re-run the identical job and get the identical evidence.
4. Put the query in the report. A number without its SPL is an assertion.

```
index=winsec EventCode=4688 CommandLine="*-enc*" earliest=-24h
| stats count by Computer, User
```

## Ingesting lab telemetry

`splunk_hec` posts newline-delimited envelopes to `/services/collector/event`. Use it after a scenario run
so the same events exist in Splunk and in the case's index — then a detection authored in Sigma can be
tested in both places and the two results compared.

## Rules

- **Never** construct a search by concatenating untrusted text into SPL without quoting. An indicator from a
  phishing email is attacker-controlled; escape it or pass it as a bounded term.
- `earliest`/`latest` are mandatory in your head even when the tool defaults them. An unbounded search is a
  denial-of-service on your own cluster.
- Read-only: no `| delete`, no `collect`, no saved-search writes. If an investigation needs a config change,
  a human does it outside the agent.
- The 500 MB/day Splunk Free cap is a lab constraint: if ingest fails on volume, that is a licence limit, not
  a parsing bug.
