---
name: credential-theft-and-kerberos
description: Determine which credentials were stolen, how, and what they still unlock - and distinguish authentication from authorization.
whenToUse: You see pass-the-hash, Kerberoasting, DCSync, golden/silver tickets, token theft, or an account behaving outside its normal context.
---

# Credential theft and Kerberos

**Authentication vs authorization** is the axis. A stolen credential authenticates; what it can reach
is an authorization question answered by group membership, ACLs and delegation. Report both.

## Evidence per technique

| Technique | Where it shows | What proves it |
|---|---|---|
| LSASS access / credential dumping | Sysmon 10, 4656 on lsass, EDR | handle to lsass by a non-system process, plus the dumping tool's artefacts |
| Pass-the-hash | 4624 type 3, NTLM, no 4768 | NTLM auth with a workstation that never logged on interactively |
| Kerberoasting | 4769 with RC4 (0x17), high volume | service ticket requests for SPNs by a user with no reason to |
| AS-REP roasting | 4768 with preauth disabled | account flag + 4768 without pre-auth |
| DCSync | 4662 on the domain NC, DRSUAPI | replication rights used by a non-DC principal |
| Golden ticket | 4769 with absurd lifetime, unknown SID history | TGT with lifetime/fields a real KDC would not issue |
| Delegation abuse | 4624 type 3 to a service, S4U logs | unconstrained/constrained delegation to a target |
| Token theft | 4624 type 2/9 anomaly, process token | a logon session reused where it never existed |

## Procedure

1. Build the **account timeline** first: when did this identity authenticate, from where, and by which
   protocol (Kerberos vs NTLM vs local).
2. Identify the **first anomalous use**, not the loudest. Theft is quiet; use is loud.
3. Enumerate what the account **can** reach (groups, ACLs, delegation, local admin) — that is the blast
   radius, and it is usually larger than the observed activity.
4. Assume **re-use**: any credential seen in memory or in a dump is compromised until rotated. Say which.
5. Record what you cannot see: LSASS access without Sysmon 10 is invisible; NTLM usage is not centrally
   logged on many estates.

## Rules

- Never paste hashes, tickets or plaintext secrets into a report; reference the artefact and a safe label.
- A 4624 type 3 is not lateral movement by itself — it is a network logon. Pair it with what followed.
- Kerberoasting looks like normal service use at low volume. Volume and RC4 are the signal, not a single event.
