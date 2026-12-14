---
name: lateral-movement
description: Trace how an attacker moved between systems, and separate a real hop from a shared admin habit.
whenToUse: You have more than one compromised host, or an account authenticating to hosts it has no business on.
---

# Lateral movement

The question is not "which logons happened" — it is **which logon caused code to run on another host**.
Most 4624s are noise. A hop needs an execution or service artefact on the destination.

## Hop signatures

| Method | Source artefact | Destination artefact |
|---|---|---|
| PsExec / SMB service | service creation 7045, `PSEXESVC` | service binary in `ADMIN$`, 4688 `PSEXESVC.exe` |
| WMI / WinRM | 4688 `wmic`/`WinRM`, WMI-Activity log | process start with parent `WmiPrvSE.exe` |
| Scheduled task | 4698 / 106 | task action executing the payload |
| RDP | 4624 type 10, TerminalServices logs | interactive session, `RdpCoreTS` events |
| Remote Registry / DCOM | 4663 registry access, DCOM 10016 | service start under a different token |
| Admin share copy | 5140/5145 to `C$`, `ADMIN$` | file creation in `$MFT`/`$UsnJrnl` |

## Procedure

1. Build a **source→destination matrix** from authentication events, then subtract pairs explained by
   normal admin tooling (SCCM, backup, monitoring service accounts).
2. For every remaining pair, require a **destination-side artefact**. No artefact → hypothesis, not hop.
3. Order hops by time and look for the **foothold expansion pattern**: one host → several → domain
   controller. The fan-out is the tell.
4. Check for **shared credentials**: the same local admin password across hosts turns one compromise into
   many. That is an architecture finding, worth stating separately.
5. Contain in dependency order: identity first (the credential is what moves), then hosts.

## Traps

- RDP reconnects and drive redirection produce logon events that look like movement.
- A 4624 type 3 to a file server may be a user opening a document.
- `svc_*` accounts doing exactly what they were built for is not movement — check the baseline before
  calling it.
- Missing 4688/command-line auditing means you can see the door but not who walked through it: say so.
