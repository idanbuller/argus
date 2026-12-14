---
name: intel-enrichment
description: Enrich indicators with free intelligence sources and report provenance honestly - MATCH, NO_MATCH, or UNAVAILABLE, never "clean".
whenToUse: You have an IP, domain, URL or file hash and need reputation, infrastructure context or a lead - before writing a finding about it.
---

# Intel enrichment

An indicator is not a finding. Enrichment answers *"what do the sources say, and which sources could we
not ask?"* - it never answers *"is this malicious"* on its own.

## The three states

| State | Meaning | What you may write |
|---|---|---|
| `MATCH` | a source has a record | "VT: 61/72 engines malicious, first seen …" with the link |
| `NO_MATCH` | the sources you asked had no record | "no record in InternetDB/CIRCL" - not "benign" |
| `UNAVAILABLE` | key missing, auth rejected, rate-limited, network down | **say so**; the indicator is unassessed, not clean |

`verdict: INCONCLUSIVE` means at least one source could not be asked. Treat that as a gap in the report,
exactly like a missing log source.

## What to query, by indicator

| Indicator | Sources |
|---|---|
| IP | Shodan InternetDB (no key), AbuseIPDB, VirusTotal, OTX, urlscan |
| Domain / URL | RDAP (no key), crt.sh (no key), VirusTotal, urlscan, OTX |
| File hash | CIRCL hashlookup (no key), VirusTotal, OTX |
| Email | not supported by this plane - use exposure sources, not reputation |

## Procedure

1. `intel_status` once per session: never promise enrichment a provider cannot deliver.
2. `intel_lookup` with the indicator; results are cached (24 h for network indicators, 30 d for hashes).
3. In the finding, cite the **provider + status + the number**, e.g.
   *"VirusTotal: 61/72 malicious (`E-004#sha256`)"*; the placeholder tells a reviewer what to check if the
   link rots.
4. If a source is UNAVAILABLE, add it to `coverage_set` - a missing API key is an evidence gap.

## Rules

- **Never** upgrade "no record" to "clean". Absence of a record in a free feed is absence of a record.
- Never paste an API key, or the fact that you hold one, into a report.
- A high abuse score is not attribution: shared hosting and NAT exist.
- Prefer the no-key sources first - they cost nothing and cannot fail on quota.
