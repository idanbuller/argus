# Intel plane — free sources, honest verdicts

`argus_intel` enriches an indicator (IP, domain, URL, file hash) across free intelligence sources and
returns, per source, one of **MATCH**, **NO_MATCH** or **UNAVAILABLE**.

The rule that makes it safe to use in a report: **a source that could not be asked is UNAVAILABLE, never
"clean".** An overall `INCONCLUSIVE` verdict means exactly that — and belongs in the coverage section.

## Sources and keys

| Provider | Key | Free? | Covers | Notes |
|---|---|---|---|---|
| Shodan InternetDB | **none** | yes | IP | open ports + known vulns |
| CIRCL hashlookup | **none** | yes | hash | known-file corpus (NSRL + community) |
| crt.sh | **none** | yes | domain | certificate-transparency hostnames |
| RDAP (rdap.org) | **none** | yes | domain | registration + registrar + dates |
| VirusTotal | `VT_API_KEY` | free public API | hash, IP, domain | 4 req/min, 500/day, non-commercial |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | free tier | IP | 1,000 checks/day |
| urlscan.io | `URLSCAN_API_KEY` | free tier | domain, IP, URL | community scans |
| AlienVault OTX | `OTX_API_KEY` | free | IP, domain, hash | pulse membership |
| abuse.ch MalwareBazaar | `ABUSECH_AUTH_KEY` | free account | hash | sample known? family + tags |
| abuse.ch URLhaus | `ABUSECH_AUTH_KEY` | free account | domain, IP | has it served malware URLs? |

Not free, deliberately excluded: HIBP API (paid), Shodan full API (paid — InternetDB is the free one),
GreyNoise full (community key exists but is limited), MISP/OpenCTI (self-hosted).

## Connected

VirusTotal, AbuseIPDB and OTX keys are configured and verified live. URLScan and abuse.ch are registered but
unkeyed (account too new / key pending) and therefore report UNAVAILABLE — which is the correct answer, and
belongs in the coverage section of any report that relied on them.

Verified against real APIs:

```
8.8.8.8      virustotal NO_MATCH  0 engines malicious of 92
             abuseipdb  MATCH      abuse confidence 0%, 585 reports from 181 users
             otx        NO_MATCH   in 0 pulses
example.com  virustotal NO_MATCH  0/92
             otx        MATCH      in 50 pulses
```

Note the AbuseIPDB line: 0% confidence **with 585 reports** is still a record. Status reflects *whether the
source observed something*, not whether the provider scored it highly today.

## Configure

Create `argus/.env` (git-ignored) and paste only the keys you actually have — the rest stay UNAVAILABLE:

```ini
VT_API_KEY=
URLSCAN_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
```

Check what is live:

```
intel_status    → ready: [shodan_internetdb, circl_hashlookup, crt_sh, rdap, ...]
                → needs_key: [VT_API_KEY, ...]
```

## Use

```
intel_lookup {"indicator": "203.0.113.9"}
intel_lookup {"indicator": "<sha256>", "providers": ["circl_hashlookup", "virustotal"]}
```

Results are cached in `evals/intel-cache.sqlite` — 24 h for network indicators, 30 days for hashes.
`UNAVAILABLE` is never cached, so a transient failure does not become a permanent "no record".

## Live results from this build (no keys configured)

```
8.8.8.8      ip      INDICATOR_SEEN   shodan_internetdb MATCH: 2 open ports (53, 443)
example.com  domain  INDICATOR_SEEN   crt_sh MATCH: 11 names in CT logs
                                      rdap    MATCH: registered, registrar IANA, created 1995-08-14
```

The four keyed providers reported UNAVAILABLE with the exact env var that is missing, which is the
behaviour that keeps the report honest.

## In a finding

> VirusTotal: 61/72 engines malicious (`E-004#sha256`), first submitted 2026-11-30. AbuseIPDB: 87% abuse
> confidence from 24 reports. CIRCL: known file. Shodan InternetDB: 3 open ports, 1 known CVE.

Each number carries its provider; nothing is aggregated into a single "malicious" flag, because that would
be an opinion dressed as a fact.
