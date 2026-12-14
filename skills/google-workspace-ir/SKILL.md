---
name: google-workspace-ir
description: Investigate Google Workspace incidents from the Admin audit log, OAuth token grants and Drive activity, and export evidence before retention expires.
whenToUse: The case involves Workspace (Gmail, Drive, Admin console), a suspicious OAuth app, or data leaving via Drive sharing.
---

# Google Workspace incident response

Workspace evidence is **tenant-located and retention-bounded**: the Admin console keeps 6 months for
audit logs, Drive activity less, and OAuth grants persist until revoked. Collection order is therefore a
decision, not a formality.

## Sources and what each proves

| Log | Proves | Access |
|---|---|---|
| Admin audit (login, admin, OAuth token) | who signed in, what an admin changed, which scopes an app was granted | Admin console → Reporting |
| Drive activity / access | file created, shared externally, downloaded | Admin console / Drive audit |
| Gmail log search | mail sent, filters created, forwarding set | Admin console → Email log search |
| OAuth token audit | third-party app granted scopes, token used | Security → API controls |

## The four Workspace cases

1. **Business email compromise** — new filter/forwarding, sign-in from a new ASN, mail sent to an external address.
2. **OAuth abuse** — a consent grant to an unverified app with `gmail.readonly` or `drive` scope; the app is the persistence.
3. **Insider Drive exfiltration** — sharing changes to `anyoneWithLink`, bulk downloads.
4. **Admin takeover** — super-admin added, 2SV bypassed, recovery email changed.

## Procedure

1. **Preserve first**: export the audit log range, record the export hash and the query used. Retention may be shorter than your investigation.
2. **Identity**: sign-in events per user, IP, device; then token grants for the same user.
3. **App inventory**: which OAuth apps have mail/drive scopes, who granted them, when, from where.
4. **Data**: sharing changes and download counts; Workspace audit gives counts, not contents, so volume is an estimate — label it.
5. **Containment inputs**: revoke tokens (not just reset the password), suspend the app, remove forwarding rules, transfer Drive ownership.

## Traps

- Revoking a password does **not** revoke an OAuth token; the app keeps working. Say so explicitly.
- `UserLoggedIn` in the UAL and sign-in logs disagree in detail — cite both when they differ.
- Suspending a user stops collection from that account; export first.
- Drive "shared externally" is not exfiltration until you show a download or a sync.

## Deliverable

Identity timeline · app/scope inventory with grant provenance · data exposure with method and confidence ·
containment actions in dependency order · retention statement and what expired before you arrived.
