# One image for amd64 and arm64. All three parts of the observer run from it:
#   trainman serve-netd     the watcher: host network namespace, network admin
#   trainman serve-sensor   the passive sensor: host network namespace, capture only, its own user
#   trainman serve-control  the control daemon: unprivileged, published on host loopback
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nftables dnsmasq-base iproute2 conntrack tini ca-certificates \
      suricata libcap2-bin \
      python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 trainman \
 && useradd -u 10001 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin trainman \
 && useradd -u 10002 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin trainman-sensor \
 # The sensor runs as uid 10002 without root. Suricata gets the capture capability, and
 # nothing else, from its file; the container's bounding set allows only that one.
 && setcap cap_net_raw+ep /usr/bin/suricata \
 && mkdir -p /var/lib/trainman /var/lib/trainman-sensor \
 && chown 10001:10001 /var/lib/trainman \
 && chmod 2770 /var/lib/trainman \
 && chown 10002:10001 /var/lib/trainman-sensor \
 && chmod 2770 /var/lib/trainman-sensor

WORKDIR /opt/trainman
COPY pyproject.toml README.md ./
COPY trainman ./trainman
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir . \
 && rm -rf /root/.cache

ENV PATH=/opt/venv/bin:$PATH \
    TRAINMAN_STATE=/var/lib/trainman \
    PYTHONUNBUFFERED=1

# No VOLUME line: it would give every container of this image, the sensor too, an
# anonymous volume at the state path. compose.yaml mounts each volume where it belongs.
ENTRYPOINT ["/usr/bin/tini", "--", "trainman"]
CMD ["serve-control"]
