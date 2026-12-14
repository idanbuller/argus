# A real Samba 4 AD DC for the lab.
#
# Why not a third-party image: Samba's own provisioning is deterministic and I control the domain,
# the users and the misconfigurations that make attack-path analysis interesting (an SPN to kerberoast,
# an account without pre-authentication, an unconstrained-delegation host).
#
# Build: docker compose -f lab/t1/docker-compose.yml --profile ad build ad-dc
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    DEBIAN_FRONTEND=noninteractive \
    REALM=CORP.LAB \
    DOMAIN=CORP \
    ADMIN_PASS=ArgusLab!2026

RUN apt-get update \
 && apt-get install -y --no-install-recommends samba samba-ad-provision samba-dsdb-modules samba-vfs-modules ldb-tools smbclient ldap-utils krb5-user winbind \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

EXPOSE 53 88 135 139 389 445 464 636 3268 3269

ENTRYPOINT ["/bin/bash", "/usr/local/bin/entrypoint.sh"]




