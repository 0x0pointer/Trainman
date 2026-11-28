# Lab image for the O0 spike and the acceptance tests: scanners, a DNS client and small
# targets. Never shipped.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nmap masscan curl dnsutils netcat-openbsd iproute2 iputils-ping tcpdump \
      iptables python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 target.py /usr/local/bin/lab-target
ENTRYPOINT []
