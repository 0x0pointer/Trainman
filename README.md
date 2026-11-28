# Trainman

Trainman watches every connection an agent-smith scan makes, compares it with the scope a
person approved, can stop the scan on its own, and seals a signed traffic report onto each
scan. The design is in [docs/design.md](docs/design.md).

This release builds the **Observe profile** (delivery track A: milestones O0, O1 and the
Trainman-side parts of O3, including the passive sensor). The **Enforce profile** (the
egress gateway, track B) is not built yet; a policy with `profile: enforce` is refused
with a clear message.

## How it works

- **One observer per host**, in three parts with separate privileges:
  - `netd` runs in the host's network namespace (on Docker Desktop: the VM's) with network
    admin. It loads Trainman's own nftables table. That table holds per-run address sets,
    a report-only rule for each new flow, and the breaker. It also reads the kernel's
    reports over NFLOG and runs one logging DNS forwarder per run. It never parses
    traffic content.
  - `sensor` runs in the same namespace as its own user, with the capture capability and
    nothing else. It runs one Suricata per run bridge and writes TLS server names, HTTP
    metadata, flow sizes and its own capture loss. It cannot change rules and cannot see
    Trainman's state.
  - `control` runs unprivileged and is published on `127.0.0.1:8765`. It holds the policy
    and approval state, the operator passphrase check, trip decisions, the hash-chained
    record stream and the signed report. It reads the sensor's output: a server name
    outside the policy on a learned address trips the breaker (FR-12), and a blind sensor
    holds the run (FR-47). It also serves the review page, where a reviewer works through
    the flagged items and signs off, and the operator controls: quarantine of one source,
    OOB registration and the exception lane.
- **Judged in the kernel, per new flow.** Allowed destinations return early and are
  counted. Only a flow on no list reaches the last rule, which reports it. A full-port
  sweep that stays in scope produces no reports at all.
- **The breaker is a closed door by default.** A run's breaker starts closed and opens on
  approval. On the first hard violation, `netd` closes it itself; it doesn't wait for
  agent-smith, the model or the control daemon. Only the operator passphrase reopens it.
- **Every scan ends with evidence.** The record stream is hash-chained. The report
  (`report.json`, `report.html`) and a manifest signed with the install's Ed25519 key are
  built at the seal. `trainman verify` checks a bundle offline.

## Platforms

agent-smith runs on a laptop, so Trainman targets Docker Desktop on macOS (tested) and
Windows (to be tested). On a laptop, Trainman sees only what runs in Docker; see
[docs/platforms.md](docs/platforms.md) for what that requires from agent-smith, and for
running the tests on Windows.

## Quick start

```sh
docker compose up -d --build
docker compose exec -it control trainman passphrase set   # the only way to set it
docker compose exec control trainman token                # service token for agent-smith
curl -s 127.0.0.1:8765/health
```

## Development

```sh
python3.12 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest                 # unit tests, no Docker needed
python3 tests/spike/o0.py                  # O0 gate on the local Docker engine
python3 tests/spike/o3.py                  # the passive sensor on the local Docker engine
.venv/bin/trainman policy check my-policy.yaml
```

See [docs/operating.md](docs/operating.md) for the API and the agent-smith integration
contract, and [docs/implementation-notes.md](docs/implementation-notes.md) for what is
built, where it refines the design, and what is still open.

## Licence

AGPL-3.0, the same as agent-smith.
