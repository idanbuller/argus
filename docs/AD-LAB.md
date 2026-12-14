# AD lab — CORP.LAB

A real Samba 4 Active Directory domain, built and running in the lab. Not a mock: provisioned with
`samba-tool domain provision`, with users, groups, an SPN, and the misconfigurations attack-path analysis
looks for.

```powershell
docker compose -f lab\t1\docker-compose.yml --profile ad up -d ad-dc
docker exec argus-ad-dc samba-tool user list
```

| Item | Value |
|---|---|
| Realm / domain | `CORP.LAB` / `CORP` |
| DC host | `dc01.corp.lab` (container `argus-ad-dc`) |
| Admin | `Administrator` / `ArgusLab!2026` |
| LDAP | `127.0.0.1:389` (mapped to the host), `636` |
| Data | named volume `argus-ad-data` |

## Seeded population

| Principal | Purpose |
|---|---|
| `alice`, `carol`, `dave` | ordinary staff |
| `bob` | member of `Tier1-Admin` → **nested into `Domain Admins`** (attack path) |
| `svc-sql` | service account with `MSSQLSvc/sql01.corp.lab:1433` SPN → kerberoastable |
| `legacy-svc` | integration account (AS-REP roasting candidate) |
| groups | `Helpdesk`, `Tier1-Admin`, `SQL-Admins` |

Verified:

```
Domain Admins: Administrator, Tier1-Admin
```

That is the whole point of the lab: `bob` is not a Domain Admin, but a single nested group makes him one.

## Why this container needed three specific fixes

1. **`samba-ad-provision`** — Debian splits the schema files out of the main package; without it
   provisioning dies with *"File ad-schema/… not found"*.
2. **`samba-vfs-modules`** — supplies `acl_xattr.so`; without it provisioning fails at `setsysvolacl`.
3. **`posix:eadb=/var/lib/samba/eadb.tdb`** — `security.NTACL` extended attributes cannot be written on the
   Docker Desktop filesystem, so Samba is told to keep EAs in a tdb file instead. This was the real blocker:
   provisioning exited non-zero at `_setntacl(sysvol)` and every later start failed with
   *"Failed to obtain server credentials"*.
4. The generated `smb.conf` is copied into the data volume and restored on start, because `/etc/samba` does
   not survive a container recreate and Debian ships a standalone default that Samba refuses as a DC.

## Status of the AD identity capability

| Piece | State |
|---|---|
| Domain controller + users + groups | ✅ running and verified |
| Nested privilege path | ✅ verified — `ad_privileged` expands `Tier1-Admin` → `Domain Admins` → `bob` |
| Kerberoastable SPN | ✅ `svc-sql` with `MSSQLSvc/sql01.corp.lab:1433` |
| AS-REP roastable account | ✅ `legacy-svc`, UAC 4260352 set, `ad_no_preauth` returns it |
| ARGUS `identity` plane (8 tools) | ✅ live against CORP.LAB |
| BloodHound collection + graph | ❌ not built (the LDAP queries cover the same questions textually) |

Live result:

```
users: Administrator, Guest, alice, bob, carol, dave, krbtgt, legacy-svc, svc-sql
spns:  svc-sql -> MSSQLSvc/sql01.corp.lab:1433   (plus the DC machine account, filtered as expected)
no preauth: legacy-svc
Domain Admins (nested): Administrator, Tier1-Admin, bob
```

