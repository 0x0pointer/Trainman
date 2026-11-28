import datetime as dt

import pytest

# The example policy from the design document ('Engagement policy'), version 3.
DESIGN_POLICY = """
version: 3
engagement: acme-web-2026-12
profile: observe
mode: enforce
window:
  start: 2026-12-01T08:00:00+01:00
  end:   2026-12-05T18:00:00+01:00
scope:
  hosts: ["app.acme.example", "*.staging.acme.example"]
  cidrs: ["203.0.113.0/24", "2001:db8:50::/48"]
  ports: {tcp: "1-65535", udp: "1-65535"}
  pivot: ["10.50.0.0/16"]
exclude:
  hosts: ["payments.acme.example"]
  cidrs: ["203.0.113.200/29"]
  urls:  ["*/logout", "*/account/delete*"]
dependencies:
  - {host: "login.microsoftonline.com", ports: [443]}
  - {host: "cdn.jsdelivr.net",          ports: [443]}
infrastructure:
  - {name: model, host: 10.20.0.5, ports: [8000]}
oob:
  mode: interactsh
  suffixes: ["oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me"]
  third_party: true
fetch:
  sources: ["github.com", "raw.githubusercontent.com", "exploit-db.com"]
phases:
  osint:
    until: 2026-12-01T12:00:00+01:00
    pack: default
listeners: [4444, 8888, 11601]
exception_lane:
  enabled: false
  techniques: ["l2-discovery", "decoy-scan", "fragmentation"]
observe:
  on_violation: pause
  chatter: default
  thresholds:
    upload_mb_per_destination:    {flag: 50,  pause: null}
    unexplained_flows_per_min:    {flag: 1,   pause: 20}
    dns_out_of_policy_names:      {flag: 1,   pause: 25}
    dns_names_per_domain_per_min: {flag: 100, pause: 1000}
    capture_loss_percent:         {flag: 0.1, pause: 2}
defaults:
  inspect: ["http-worker"]
  rate_limit: null
  deny_countries: ["CN"]
  deny_feeds: ["spamhaus-drop"]
  auto_pause: null
"""

# Inside the window and inside the osint phase.
T_PHASE = dt.datetime(2026, 12, 1, 9, 0, tzinfo=dt.timezone.utc)
# Inside the window, after the osint phase.
T_RUN = dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def policy_text():
    return DESIGN_POLICY


@pytest.fixture
def policy():
    from trainman.policy import load_policy
    return load_policy(DESIGN_POLICY)
