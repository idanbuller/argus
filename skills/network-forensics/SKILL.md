---
name: network-forensics
description: Read Zeek logs for what the network shows - talkers, destinations, beacon-like regularity, DNS smells - and report it without overclaiming.
whenToUse: A case includes PCAP or Zeek logs, or the question is about C2, exfiltration volume or lateral movement over the wire.
---

# Network forensics

Packet capture answers questions host logs cannot: what left, where it went, and how regular it was.

## Procedure

1. Capture or locate logs. The lab's `zeek` service writes `conn.log`, `dns.log`, `http.log` into
   `lab/data/network/`; a case's own PCAP can be run through Zeek the same way.
2. `net_summary` — connection count, bytes in each direction, top talkers, destinations, services.
3. `net_beacons` — repeated connections to the same host:port with low interval jitter. Read the arithmetic:
   `connections`, `mean_interval_s`, `cv`. A score with `cv > 0.35` is not a beacon.
4. `net_dns` — query volume, response codes, long/random labels. A tunnel looks like many unique long
   labels under one parent domain, not one long name.
5. Correlate with `intel_lookup` on the destination and with host evidence. A regular connection to a
   corporate update server is patching, not C2.

## What regularity means and does not mean

High regularity is **compatible with** C2, and equally compatible with:

- update checks and telemetry
- health probes and monitoring
- retry loops from a broken client

So the finding must say "regular connections to X every N seconds, consistent with beaconing, not confirmed as
C2", and the report must show the destination's reputation and whether the process on the host explains it.

## Rules

- Bytes are directional: `orig` is client→server. Quoting only the total hides an exfiltration.
- Never call a destination malicious from its port or its country.
- If a log has no `#fields` header it is not Zeek output; do not guess the columns.
- Capture is evidence: hash the pcap and register it before analysis, exactly like a disk image.
