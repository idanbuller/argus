# Capability additions — malware triage, memory, network

Three of the eight gaps from the capability audit are now built and verified. This page covers what was
added, what it does, and what is still honest to call missing.

## 1. Malware triage (3 tools, registry-driven)

| Tool | Version | Answers |
|---|---|---|
| **capa** | 10.0.0 | what the binary *can do*, mapped to ATT&CK, statically |
| **yara-x** (`yr`) | 1.25.0 | does it match a rule; `yr compile` validates rules first |
| **floss** | 3.2.0 | decoded/stack strings that `strings` misses |

Verified on a benign PE (`C:\Windows\System32\notepad.exe`):

```
capa rc=0   sha256 2d0b3948…  ATT&CK Tactic / Technique table
yara-x rc=0 argus_smoke notepad.exe
floss  rc=0 decoded strings extracted
```

Installed with `tool_install`, hash recorded in `tools/ext/installed.json`. Skill: `skills/malware-triage`
— static only, never detonate.

**Bug found:** both capa and floss are PyInstaller-frozen and fail with *"Could not create temporary
directory"* because this session's `TEMP` is the 8.3 short path (`C:\Users\<user>~1.DES\…`). The toolbox now
points `TEMP`/`TMP` at `lab/.tmp/tool-temp` for every tool run.

## 2. Memory forensics (new plane, 3 tools)

`mcp/memory/` runs **Volatility 3 (2.28.2)** plugins inside the SIFT container — symbols and plugin set are
already correct there, and the image is mounted `:ro` so nothing is written into evidence.

```
memory_status   docker=True sift_image=True plugins=15
memory_plugins  windows.pslist / pstree / cmdline / netscan / malfind / svcscan / modules / …
memory_run      {image, plugin} -> stdout + exact command + return code
```

15 plugins are allowlisted by name; anything else is refused, so a plugin cannot become an arbitrary
command. 6 unit tests. **No memory image is included in the lab yet** — acquisition (WinPmem/AVML) is the
remaining half of this capability.

## 3. Network capture (Zeek service, live)

`docker compose --profile net up -d zeek` captures the lab bridge continuously into
`lab/data/network/` (`conn.log`, plus http/dns/ssl as traffic appears). Filtered to IPv4 TCP/UDP because
Docker's IPv6 multicast chatter drowned the log.

Verified against real container traffic (`curl` from SIFT to OpenSearch/Timesketch): `conn.log` populated
with live flows. Analysis tooling (Arkime UI, RITA beacon scoring) is **not** wired yet.

## What is still missing — stated plainly

| Gap | Status |
|---|---|
| Memory **acquisition** (WinPmem/AVML) | not built |
| Arkime / RITA over the Zeek logs | not built |
| AD identity (BloodHound, domain lab) | not built |
| DFIR-Metric external benchmark | not built |
| Adversarial suite (prompt injection, corrupt evidence) | not built |
| Velociraptor client enrolled | not built — server up, zero clients |
| Agent scored on a real session | **still unmeasured** |
| RAG over ATT&CK/Sigma/LOLBAS | not built |

## Current totals

**11 MCP planes · 57 tools · 21 skills · 6 external tools · 27/27 gate.**
