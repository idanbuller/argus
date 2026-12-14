# Velociraptor server image for the ARGUS lab.
#
# Why this exists: the published `velocidex/velociraptor:latest` image is an 8.8 MB stub with busybox and
# libraries but NO velociraptor binary, so `config generate` can never run there (exit 127).
# This builds a real image from the pinned upstream release.
#
# Build: docker compose -f lab/t1/docker-compose.yml build velociraptor
FROM alpine:3.20

ARG VELOCIRAPTOR_VERSION=0.77.4
ARG TARGETARCH=amd64

RUN apk add --no-cache curl gzip ca-certificates \
 && curl -fsSL -o /tmp/velociraptor.gz \
    "https://github.com/Velocidex/velociraptor/releases/download/v${VELOCIRAPTOR_VERSION}/velociraptor-v${VELOCIRAPTOR_VERSION}-linux-${TARGETARCH}-musl.gz" \
 && gunzip /tmp/velociraptor.gz \
 && mv /tmp/velociraptor /usr/local/bin/velociraptor \
 && chmod 0755 /usr/local/bin/velociraptor \
 && /usr/local/bin/velociraptor version

ENTRYPOINT ["/usr/local/bin/velociraptor"]
