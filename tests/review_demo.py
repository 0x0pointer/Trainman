#!/usr/bin/env python3
"""A sealed demo run with every kind of flag, served with the review page.

For working on the review UI without Docker: the watcher is a stand-in, the sensor's
output is written by hand, and everything else is the real control daemon.

    .venv/bin/python tests/review_demo.py            # prints a review link, serves on :8799
    .venv/bin/python tests/review_demo.py --port 0   # build only, print the state directory
"""
from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import tempfile
from pathlib import Path

RUN = "run-demo0001"
SRC, KALI = "172.30.10.5", "172.30.10.30"
PASSPHRASE = "demo passphrase, not a secret"


class StubNetd:
    async def call(self, op, **kw):
        if op == "counters":
            return {"ok": True, "counters": {"n_scope": {"packets": 184_220, "bytes": 0}, "n_dependency": {"packets": 41},
                                             "n_chatter": {"packets": 12}, "vb_out": {"bytes": 1893}, "vb_in": {"bytes": 5120},
                                             "blk": {"packets": 37}}}
        return {"ok": True}


def stamp(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def build(state: Path) -> "object":
    from trainman.control.auth import Auth
    from trainman.control.service import Service
    from trainman.sensor.link import SensorLink

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    sensor = SensorLink(state / "sensor")
    svc = Service(state / "trainman", StubNetd(), auth=Auth(state / "trainman" / "secrets"), sensor=sensor)
    svc.auth.set_passphrase(PASSPHRASE)
    svc.netd_seen = svc.clock()

    def run(coro):
        return asyncio.run(coro)

    def status(state_="running"):
        (sensor.root / "status.json").write_text(json.dumps(
            {"ts": svc.clock().timestamp(), "captures": {RUN: {"state": state_, "since": now.timestamp() - 60}}}))

    def eve(*lines):
        d = sensor.root / "runs" / RUN
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "eve-1.json", "a") as fh:
            fh.write("\n".join(json.dumps(x) for x in lines) + "\n")
        run(svc.ingest_sensor(svc.runs[RUN]))

    def flow(kind, dst, **body):
        return {"timestamp": stamp(svc.clock()), "event_type": kind, "flow_id": body.pop("flow_id", 1),
                "src_ip": body.pop("src", SRC), "src_port": 40000, "dest_ip": dst, "dest_port": body.pop("dport", 443),
                "proto": "TCP", "app_proto": body.pop("app_proto", "tls"), kind: body}

    def stats(packets, drops=0):
        return {"timestamp": stamp(svc.clock()), "event_type": "stats",
                "stats": {"uptime": 100, "capture": {"kernel_packets": packets, "kernel_drops": drops}, "flow": {}}}

    policy = {
        "version": 3, "engagement": "acme-web-2026-12", "profile": "observe",
        "window": {"start": (now - dt.timedelta(hours=2)).isoformat(), "end": (now + dt.timedelta(hours=6)).isoformat()},
        "scope": {"hosts": ["app.acme.example", "*.staging.acme.example"], "cidrs": ["203.0.113.0/24"]},
        "exclude": {"hosts": ["payments.acme.example"]},
        "dependencies": [{"host": "cdn.jsdelivr.net", "ports": [443]}],
        "observe": {"on_violation": "pause", "chatter": "default"},
    }
    run(svc.attach(RUN, "tmr-demo0001", ["172.30.10.0/24"], target="app.acme.example", client="claude",
                   model="claude-opus-5-5"))
    status()
    eve(stats(1000))
    p = run(svc.propose(RUN, policy))
    run(svc.approve(RUN, p["policy_hash"], PASSPHRASE, "glenn"))
    run(svc.register_sources(RUN, [{"ip": SRC, "role": "scanner", "name": "smith-nmap-1", "tool": "nmap"},
                                   {"ip": KALI, "role": "kali", "name": "smith-kali-demo", "tool": "kali"}]))
    run(svc.tick())
    t0 = now - dt.timedelta(minutes=50)
    svc.statements(RUN, [
        {"kind": "tool_call_start", "call_id": "c-01", "tool": "nmap", "container": "smith-nmap-1", "at": t0.isoformat()},
        {"kind": "tool_call_end", "call_id": "c-01", "at": (t0 + dt.timedelta(minutes=8)).isoformat()},
        {"kind": "tool_call_start", "call_id": "c-02", "tool": "kali", "container": "smith-kali-demo",
         "at": (t0 + dt.timedelta(minutes=10)).isoformat()},
        {"kind": "tool_call_end", "call_id": "c-02", "at": (t0 + dt.timedelta(minutes=12)).isoformat()},
        {"kind": "ledger", "call_id": "c-03", "technique": "arp-scan", "outcome": "not run: exception lane off"},
    ])
    # DNS: a scope name and another organisation on one CDN address; an odd name from Kali.
    ts = svc.clock().strftime("%b %e %H:%M:%S")
    lines = [f"{ts} dnsmasq[9]: 1 {SRC}/5000 query[A] app.acme.example from {SRC}",
             f"{ts} dnsmasq[9]: 1 {SRC}/5000 reply app.acme.example is <CNAME>",
             f"{ts} dnsmasq[9]: 1 {SRC}/5000 reply app.acme.example.cdn.example.net is 104.16.1.1",
             f"{ts} dnsmasq[9]: 2 {SRC}/5001 query[A] www.othershop.example from {SRC}",
             f"{ts} dnsmasq[9]: 2 {SRC}/5001 reply www.othershop.example is 104.16.1.1",
             f"{ts} dnsmasq[9]: 3 {KALI}/5002 query[A] aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgbGFiZWw.exfil.example from {KALI}"]
    log = svc.runs[RUN].dir / "dns.log"
    log.write_text("\n".join(lines) + "\n")
    run(svc.ingest_dns(svc.runs[RUN]))
    # Sensor: an unusual name on a scope address, an unexplained flow from Kali, then a
    # server name outside the policy on the shared learned address (FR-12), which trips.
    # Target-side content is hostile: this server name must show as text, never as markup.
    eve(flow("tls", "203.0.113.10", sni="www.google.com", flow_id=11),
        flow("tls", "203.0.113.11", sni="<img src=x onerror=alert(1)>", flow_id=14),
        {**flow("flow", "203.0.113.10", app_proto="http", dport=80, flow_id=12, src=KALI,
                pkts_toserver=6, pkts_toclient=5, bytes_toserver=812, bytes_toclient=4120, start=stamp(now), end=stamp(now))},
        stats(40_000, 3))
    eve(flow("tls", "104.16.1.1", sni="www.othershop.example", flow_id=13))
    run(svc.resume(RUN, "resume_once", PASSPHRASE, "glenn"))
    run(svc.tick())
    # The watcher's fast path: an address on no list.
    svc.netd.breakers = {}
    run(svc.handle_event({"ev": "report", "run_id": RUN, "kind": "v", "code": "10", "ts": svc.clock().timestamp(),
                          "ts_source": "nflog", "proto": "tcp", "src": KALI, "dst": "198.51.100.23", "sport": 41000,
                          "dport": 4444, "length": 60, "tripped": True, "time_to_stop_ms": 3.1, "bytes_out": 1833,
                          "bytes_in": 5120}))
    run(svc.resume(RUN, "resume_once", PASSPHRASE, "glenn"))
    run(svc.tick())
    # A callback from an address outside the scope, and third-party infrastructure.
    run(svc.handle_event({"ev": "report", "run_id": RUN, "kind": "cb", "code": "", "ts": svc.clock().timestamp(),
                          "proto": "tcp", "src": "192.0.2.77", "dst": KALI, "sport": 51000, "dport": 8888}))
    run(svc.handle_event({"ev": "report", "run_id": RUN, "kind": "r", "code": "i", "ts": svc.clock().timestamp(),
                          "proto": "tcp", "src": SRC, "dst": "178.128.209.14", "sport": 42000, "dport": 443}))
    # The sensor goes blind for a moment: the run is held, then resumed.
    status("exited")
    run(svc.tick())
    status()
    eve(stats(41_000, 3))
    run(svc.resume(RUN, "resume_once", PASSPHRASE, "glenn"))
    run(svc.tick())
    run(svc.seal(RUN, "completed"))
    return svc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--state", help="state directory (default: a new temporary one)")
    args = ap.parse_args()
    state = Path(args.state or tempfile.mkdtemp(prefix="trainman-review-demo-"))
    svc = build(state)
    link = svc.review_link(RUN)
    print(f"state: {state}", flush=True)
    print(f"review: http://127.0.0.1:{args.port}{link['path']}", flush=True)
    print(f"passphrase for the sign-off: {PASSPHRASE}", flush=True)
    if not args.port:
        return 0
    import uvicorn

    from trainman.control.app import create_app
    uvicorn.run(create_app(svc, run_background=False), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
