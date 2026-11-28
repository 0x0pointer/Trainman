# One image for amd64 and arm64. Both halves of the observer run from it:
#   trainman serve-netd     the watcher: host network namespace, network admin
#   trainman serve-control  the control daemon: unprivileged, published on host loopback
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nftables dnsmasq-base iproute2 conntrack tini ca-certificates \
      python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 trainman \
 && useradd -u 10001 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin trainman \
 && mkdir -p /var/lib/trainman \
 && chown 10001:10001 /var/lib/trainman \
 && chmod 2770 /var/lib/trainman

WORKDIR /opt/trainman
COPY pyproject.toml README.md ./
COPY trainman ./trainman
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir . \
 && rm -rf /root/.cache

ENV PATH=/opt/venv/bin:$PATH \
    TRAINMAN_STATE=/var/lib/trainman \
    PYTHONUNBUFFERED=1

VOLUME /var/lib/trainman
ENTRYPOINT ["/usr/bin/tini", "--", "trainman"]
CMD ["serve-control"]
