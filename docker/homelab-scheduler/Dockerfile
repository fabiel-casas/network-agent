FROM python:3.13-slim

ARG TARGETARCH
ARG SUPERCRONIC_VERSION=v0.2.33

# Minimal read-only network utilities (no nmap, no root cron daemon)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       curl \
       iproute2 \
       iputils-ping \
       tzdata \
    && rm -rf /var/lib/apt/lists/*

# Install pinned supercronic with official SHA1 checksum verification
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${ARCH}" in \
      amd64) SC_ARCH="amd64"; SC_SHA="71b0d58cc53f6bd72cf2f293e09e294b79c666d8" ;; \
      arm64) SC_ARCH="arm64"; SC_SHA="e0f0c06ebc5627e43b25475711e694450489ab00" ;; \
      *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aptible/supercronic/releases/download/${SUPERCRONIC_VERSION}/supercronic-linux-${SC_ARCH}" \
      -o /usr/local/bin/supercronic; \
    echo "${SC_SHA}  /usr/local/bin/supercronic" | sha1sum -c -; \
    chmod +x /usr/local/bin/supercronic; \
    apt-get purge -y --auto-remove curl; \
    rm -rf /var/lib/apt/lists/*

# Create unprivileged runtime user matching default Linux UID/GID 1000
RUN useradd -u 1000 -m -s /bin/sh appuser

WORKDIR /app
COPY --chown=appuser:appuser jobs/ /app/jobs/
COPY --chown=appuser:appuser viewer/ /app/viewer/

RUN chmod +x /app/jobs/network-weekly/run.sh /app/jobs/_template/run.sh

USER appuser
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

CMD ["/usr/local/bin/supercronic", "/app/config/crontab"]
