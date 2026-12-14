---
name: ad-identity-attack-paths
description: Answer identity questions in the lab domain - who is privileged through which nested group, which accounts are kerberoastable or lack pre-authentication - and turn them into blast-radius findings.
whenToUse: An account is compromised or suspected, and the question is what it can reach rather than what it did.
---

# AD identity and attack paths

Activity tells you what happened. Identity tells you **what was reachable**. In a domain, the second
question usually decides the severity.

## Procedure

1. `ad_status` — is the DC answering, and which domain.
2. `ad_users` / `ad_groups` / `ad_computers` — the population you are reasoning about.
3. `ad_privileged` — membership of Domain Admins, Enterprise Admins, Administrators, expanded **through
   nested groups**. Read it carefully: a member that is itself a group is the interesting part.
4. `ad_spns` — accounts with a servicePrincipalName are kerberoastable. Ignore machine accounts (`DC01$`)
   unless you are specifically looking at them; a *user* account with an SPN is the finding.
5. `ad_no_preauth` — accounts without Kerberos pre-authentication can be AS-REP roasted.
6. `ad_group_members <group>` — direct members when you need the exact edge.

## Turning it into a finding

A finding must state the **path**, not the observation:

> `bob` is not a member of Domain Admins directly, but is a member of `Tier1-Admin`, which is nested inside
> `Domain Admins`. Compromise of `bob` is therefore a path to domain admin. (`E-###` from the DC export)

And a separate one for each roastable principal:

> `svc-sql` holds `MSSQLSvc/sql01.corp.lab:1433` and its password never expires; any authenticated user can
> request a service ticket and crack it offline. (`E-###`)

## Rules

- **A path is not an event.** Record it as an exposure with confidence `medium` unless you also have log
  evidence that it was used.
- Never claim "domain admin compromised" from a group nesting alone. Say "path to".
- Machine accounts always have SPNs; filtering them out is the difference between a finding and noise.
- Do not modify the directory. No group changes, no password resets, no delegation edits - this plane is
  read-only and stays that way.
