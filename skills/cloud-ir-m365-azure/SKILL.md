---
name: cloud-ir-m365-azure
description: Investigate Microsoft cloud incidents across the Unified Audit Log, Entra ID and Azure Activity, and keep the three record types straight.
whenToUse: The case involves M365, Exchange Online, SharePoint, Teams, Entra ID (Azure AD) or an Azure subscription.
---

# M365 and Azure

Three different logs that people conflate. Get the mapping right before you query:

| Question | Log | Notes |
|---|---|---|
| Who signed in, from where, MFA result | Entra ID sign-in logs | Not in the UAL unless the workload is AAD |
| What did a user do in Exchange/SharePoint/Teams | Unified Audit Log (UAL) | Needs `UnifiedAuditLogIngestionEnabled`; default retention 90d (E3) / 1y (E5) |
| What changed in the subscription | Azure Activity log | Resource-plane operations, not data-plane |
| Who read blob contents | Storage diagnostic logs | Separate, opt-in, off by default |

## BEC pattern (most common M365 case)

`New-InboxRule` (hide replies / move to RSS) → sign-in from a new ASN → `Add OAuth2PermissionGrant` or
`Add service principal` (persistence that survives a password reset) → `Send` / `SendAs` to external
recipients → `Set-Mailbox` forwarding. Check **both** the rule and the forwarding setting; attackers
usually set one and not the other.

## Azure pattern

`Microsoft.Compute/virtualMachines/runCommand/action` is remote code execution with the subscription's
own RBAC — a favourite. Then managed identity token theft → disk snapshot → SAS URL → download. The
snapshot chain is: `CreateSnapshot` → `GrantAccess` (SAS) → `GetBlob`. Cite each hop.

## Rules

- UAL `Operation` strings vary by workload (`Send.` vs `Send`); match case-insensitively and allow both.
- `ClientIP` is attacker-controlled if the client is a proxy; corroborate with sign-in logs.
- Retention is a licence feature. If the window is shorter than the incident, that is a gap, not a dead end.
- Purview, message trace and MDATP are separate sources: their absence limits scope, not conclusion.
