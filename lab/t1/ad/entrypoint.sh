#!/bin/bash
# Provision the CORP.LAB domain on first start, seed a realistic population, then run Samba in the
# foreground. Idempotent: an existing sam.ldb is never re-provisioned.
#
# Two container-specific facts baked in:
#   1. `posix:eadb` keeps extended attributes in a tdb file, because security.NTACL xattrs cannot be set
#      on the Docker Desktop filesystem - without it, provisioning dies in setsysvolacl.
#   2. the generated smb.conf is authoritative and /etc/samba does not survive a container recreate, so a
#      copy is kept in the data volume and restored on start.
set -e

REALM="${REALM:-CORP.LAB}"
DOMAIN="${DOMAIN:-CORP}"
ADMIN_PASS="${ADMIN_PASS:-ArgusLab!2026}"
EADB=/var/lib/samba/eadb.tdb
KEEP=/var/lib/samba/smb.conf.keep

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  echo "[ad] provisioning domain ${REALM}"
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --realm="${REALM}" --domain="${DOMAIN}" \
    --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_PASS}" \
    --option="posix:eadb=${EADB}" \
    --option="dns forwarder=8.8.8.8"

  # make the EA tdb sticky for runtime, not just provisioning
  if ! grep -q "posix:eadb" /etc/samba/smb.conf; then
    sed -i "/^\[global\]/a \\    posix:eadb = ${EADB}" /etc/samba/smb.conf
  fi
  cp /etc/samba/smb.conf "$KEEP"
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf 2>/dev/null || true

  echo "[ad] seeding users and the misconfigurations attack-path analysis looks for"
  for u in alice bob carol dave; do
    samba-tool user create "$u" "ArgusLab!2026" --given-name="$u" --surname="User" >/dev/null
  done
  samba-tool user create svc-sql "ArgusLab!2026" --description="SQL service account" >/dev/null
  samba-tool spn add MSSQLSvc/sql01.corp.lab:1433 svc-sql >/dev/null
  samba-tool user setexpiry svc-sql --noexpiry >/dev/null
  samba-tool user create legacy-svc "ArgusLab!2026" --description="legacy integration account" >/dev/null
  samba-tool user setexpiry legacy-svc --noexpiry >/dev/null
  samba-tool group add "Helpdesk" >/dev/null
  samba-tool group add "Tier1-Admin" >/dev/null
  samba-tool group add "SQL-Admins" >/dev/null
  samba-tool group addmembers "Helpdesk" alice >/dev/null
  samba-tool group addmembers "Tier1-Admin" bob >/dev/null
  samba-tool group addmembers "SQL-Admins" svc-sql >/dev/null
  samba-tool group addmembers "Domain Admins" "Tier1-Admin" >/dev/null
  echo "[ad] seeded: 4 staff, 1 kerberoastable service account, 3 groups"
fi

if [ -f "$KEEP" ]; then
  cp "$KEEP" /etc/samba/smb.conf
fi

echo "[ad] starting samba"
exec samba --foreground --no-process-group --debug-stdout
