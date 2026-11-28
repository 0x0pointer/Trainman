"""The passive sensor: its configuration, its output, its supervisor, and what the control
daemon does with it (FR-12 server names, FR-47 a blind sensor, capture loss, reconciliation)."""
import asyncio
import datetime as dt
import json
import sys
import time

import pytest
import yaml

from trainman.control.auth import Auth
from trainman.control.service import Service
from trainman.sensor.config import SensorSpec, SensorSpecError, render_bpf, render_config
from trainman.sensor.daemon import Sensord
from trainman.sensor.eve import mask_query, parse_line, server_name
from trainman.sensor.link import SensorLink

from .conftest import DESIGN_POLICY, T_RUN
from .test_control import PASS, Clock, FakeNetd, _dns_lines, run

RUN = "run-aaaa1111"
SRC = "172.30.10.5"
CDN = "104.16.1.1"


def stamp(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def eve(kind: str, t: dt.datetime = T_RUN, **body) -> str:
    e = {"timestamp": stamp(t), "event_type": kind}
    if kind != "stats":
        e.update({"flow_id": body.pop("flow_id", 1), "src_ip": body.pop("src", SRC), "src_port": 40000,
                  "dest_ip": body.pop("dst", CDN), "dest_port": body.pop("dport", 443), "proto": body.pop("proto", "TCP")})
        if "app_proto" in body:
            e["app_proto"] = body.pop("app_proto")
    e[kind] = body
    return json.dumps(e)


def stats(t: dt.datetime, packets: int, drops: int = 0, uptime: int = 10) -> str:
    return json.dumps({"timestamp": stamp(t), "event_type": "stats",
                       "stats": {"uptime": uptime, "capture": {"kernel_packets": packets, "kernel_drops": drops},
                                 "flow": {"emerg_mode_entered": 0}}})


# -- configuration -------------------------------------------------------------------------

def test_spec_checks_every_value():
    ok = SensorSpec.from_dict({"run_id": RUN, "bridge": "tmr-aaaa1111", "subnets": ["172.30.10.0/24", "fd00:10::/64"]})
    assert ok.bridge == "tmr-aaaa1111" and len(ok.subnets) == 2
    for bad in ({"run_id": RUN, "bridge": "tmr-x\nbpf-filter: x", "subnets": ["172.30.10.0/24"]},
                {"run_id": "../etc", "bridge": "tmr-a", "subnets": ["172.30.10.0/24"]},
                {"run_id": RUN, "bridge": "tmr-a", "subnets": ["172.30.10.0/24 or host 1.1.1.1"]},
                {"run_id": RUN, "bridge": "tmr-a", "subnets": []}):
        with pytest.raises(SensorSpecError):
            SensorSpec.from_dict(bad)


def test_capture_filter_passes_content_and_leaves_out_probes_and_the_run_network():
    bpf = render_bpf(SensorSpec.from_dict({"run_id": RUN, "bridge": "b", "subnets": ["172.30.10.0/24"]}).subnets)
    assert bpf.startswith("not ((src net 172.30.10.0/24) and (dst net 172.30.10.0/24))")
    assert "(tcp[13] & 0x12) == 0x12" in bpf          # SYN-ACK
    assert "(tcp[13] & 0x15) == 0x11" in bpf          # FIN-ACK, not a bare FIN probe
    assert "udp[4:2] > 8" in bpf and "ip6[44:2] > 8" in bpf


def test_config_holds_what_the_spike_measured():
    spec = SensorSpec.from_dict({"run_id": RUN, "bridge": "tmr-aaaa1111", "subnets": ["172.30.10.0/24"]})
    text = render_config(spec, cluster_id=100)
    assert text.startswith("%YAML 1.1\n---\n")
    doc = yaml.safe_load(text.split("---\n", 1)[1])
    afp = doc["af-packet"][0]
    assert afp["interface"] == "tmr-aaaa1111" and afp["checksum-checks"] == "no" and afp["cluster-id"] == 100
    assert doc["default-packet-size"] == 65536        # a filter truncates merged packets otherwise
    assert doc["stream"]["checksum-validation"] == "no" and doc["stream"]["midstream"] == "true"
    on = {p for p, v in doc["app-layer"]["protocols"].items() if v["enabled"] == "yes"}
    assert on == {"tls", "http", "ssh", "quic"}
    assert doc["rule-files"] == [] and doc["unix-command"]["enabled"] == "no"
    with pytest.raises(SensorSpecError):
        render_config(spec, cluster_id=0)


# -- output ----------------------------------------------------------------------------------

def test_eve_lines_are_reduced_and_bounded():
    tls = parse_line(eve("tls", sni="App.Acme.Example.", version="TLS 1.3"))
    assert tls.kind == "tls" and tls.name == "app.acme.example" and tls.dst == CDN and tls.dport == 443
    http = parse_line(eve("http", dport=80, hostname="app.acme.example:8080", url="/a?token=s3cret&x=1",
                          http_method="GET", status=200, length=10))
    assert http.name == "app.acme.example" and http.detail["url"] == "/a?token=***&x=***"
    flow = parse_line(eve("flow", app_proto="tls", pkts_toserver=8, pkts_toclient=7, bytes_toserver=2247,
                          bytes_toclient=6992, start=stamp(T_RUN), end=stamp(T_RUN), state="closed"))
    assert flow.detail["bytes_out"] == 2247 and flow.app_proto == "tls"
    st = parse_line(stats(T_RUN, 44, 1))
    assert st.detail["packets"] == 44 and st.detail["drops"] == 1
    assert parse_line("x" * 70000) is None and parse_line("{not json") is None
    assert parse_line(json.dumps({"event_type": "tls", "timestamp": "yesterday"})) is None


def test_server_names_from_hostile_input():
    assert server_name("10.0.0.1:443") == (None, False)
    assert server_name("[2001:db8::1]:443") == (None, False)
    assert server_name("2001:db8::1") == (None, False)
    name, invalid = server_name("evil‮.example")
    assert invalid and name.isascii()
    assert mask_query("/p") == "/p" and mask_query(None) is None


def test_link_reads_across_rotation_and_deletes_what_it_read(tmp_path):
    link = SensorLink(tmp_path)
    d = tmp_path / "runs" / RUN
    d.mkdir(parents=True)
    (d / "eve-100.json").write_text("a\nb\n")
    (d / "eve-130.json").write_text("c\nd-partial")
    lines, pos = link.read(RUN, None)
    assert lines == [b"a", b"b", b"c"] and not (d / "eve-100.json").exists()
    assert pos == {"file": "eve-130.json", "offset": 2}
    with open(d / "eve-130.json", "a") as fh:
        fh.write("\n")
    (d / "eve-160.json").write_text("e\n")
    lines, pos = link.read(RUN, pos)
    assert lines == [b"d-partial", b"e"] and not (d / "eve-130.json").exists()
    link.remove_run(RUN)
    assert not d.exists()


def test_link_capture_states(tmp_path):
    now = [1000.0]
    link = SensorLink(tmp_path, clock=lambda: now[0])
    assert link.capture(RUN) == (False, "the sensor has not started")
    (tmp_path / "status.json").write_text(json.dumps({"ts": 1000.0, "captures": {RUN: {"state": "running"}}}))
    assert link.capture(RUN) == (True, "")
    now[0] = 1010.0
    assert link.capture(RUN)[1] == "the sensor's heartbeat stopped"


# -- the supervisor ----------------------------------------------------------------------------

FAKE_SURICATA = """#!{python}
import os, sys, time
out = sys.argv[sys.argv.index("-l") + 1]
print("i: threads: Threads created -> W: 1 FM: 1 FR: 1   Engine started.", flush=True)
open(os.path.join(out, "eve-1.json"), "a").write("{{}}\\n")
if os.environ.get("FAKE_EXIT"):
    sys.exit(3)
time.sleep(60)
"""


@pytest.fixture
def fake_suricata(tmp_path):
    path = tmp_path / "suricata"
    path.write_text(FAKE_SURICATA.format(python=sys.executable))
    path.chmod(0o755)
    return str(path)


def test_supervisor_starts_stops_and_refuses_bad_wants(tmp_path, fake_suricata):
    root = tmp_path / "sensor"
    sd = Sensord(root, suricata=fake_suricata)
    link = SensorLink(root)

    async def go():
        sd._mkdir(sd.want_dir)
        link.watch(RUN, "tmr-aaaa1111", ["172.30.10.0/24"])
        (sd.want_dir / "run-bbbb2222.json").write_text(json.dumps({"run_id": "run-cccc3333", "bridge": "b",
                                                                  "subnets": ["10.0.0.0/24"]}))
        await sd.tick()
        for _ in range(50):
            await asyncio.sleep(0.05)
            if sd.captures[RUN].state == "running":
                break
        sd.write_status()
        assert link.capture(RUN) == (True, "")
        assert "run-bbbb2222.json" in sd.errors and "run-cccc3333" not in sd.captures
        assert (root / "runs" / RUN / "suricata.yaml").exists()
        proc = sd.captures[RUN].proc
        link.unwatch(RUN)
        await sd.tick()
        assert RUN not in sd.captures and proc.returncode is not None
    asyncio.run(go())


def test_supervisor_restarts_an_exited_capture_with_backoff(tmp_path, fake_suricata, monkeypatch):
    monkeypatch.setenv("FAKE_EXIT", "1")
    root = tmp_path / "sensor"
    sd = Sensord(root, suricata=fake_suricata)

    async def go():
        sd._mkdir(sd.want_dir)
        SensorLink(root).watch(RUN, "tmr-aaaa1111", ["172.30.10.0/24"])
        await sd.tick()
        await sd.captures[RUN].proc.wait()
        await sd.tick()
        cap = sd.captures[RUN]
        assert cap.state == "exited" and cap.code == 3 and cap.restarts == 1 and cap.next_start > time.time()
        doc = json.loads((root / "status.json").read_text())
        assert doc["captures"][RUN]["state"] == "exited"
    asyncio.run(go())


# -- the control daemon --------------------------------------------------------------------------

@pytest.fixture
def senv(tmp_path):
    clock = Clock(T_RUN)
    netd = FakeNetd()
    link = SensorLink(tmp_path / "sensor", clock=lambda: clock().timestamp())
    svc = Service(tmp_path / "state", netd, clock=clock, auth=Auth(tmp_path / "state" / "secrets"), sensor=link)
    svc.netd_seen = clock()
    svc.auth.set_passphrase(PASS)
    return svc, netd, clock, link


def capturing(link, clock, state="running", since=None):
    cap = {"state": state, **({"since": since} if since is not None else {})}
    (link.root / "status.json").write_text(json.dumps({"ts": clock().timestamp(), "captures": {RUN: cap}}))


def emit(svc, *lines, name="eve-1000.json"):
    d = svc.sensor.root / "runs" / RUN
    d.mkdir(parents=True, exist_ok=True)
    with open(d / name, "a") as fh:
        fh.write("\n".join(lines) + "\n")
    return run(svc.ingest_sensor(svc.runs[RUN]))


def records(svc):
    return [json.loads(line) for line in open(svc.runs[RUN].recorder.path)]


def started(senv, policy=DESIGN_POLICY):
    """Attached, approved, one container registered, and the sensor capturing."""
    svc, netd, clock, link = senv
    run(svc.attach(RUN, "tmr-aaaa1111", ["172.30.10.0/24"], target="app.acme.example"))
    proposal = run(svc.propose(RUN, policy))
    run(svc.approve(RUN, proposal["policy_hash"], PASS, "glenn"))
    run(svc.register_sources(RUN, [{"ip": SRC, "role": "scanner", "name": "smith-nmap-1", "tool": "nmap"}]))
    capturing(link, clock)
    emit(svc, stats(clock(), 10))
    svc.netd_seen = clock()
    run(svc.tick())
    return svc, netd, clock, link


def test_attach_tells_the_sensor_and_the_breaker_waits_for_it(senv):
    svc, netd, clock, link = senv
    run(svc.attach(RUN, "tmr-aaaa1111", ["172.30.10.0/24"]))
    want = json.loads((link.root / "want" / f"{RUN}.json").read_text())
    assert want == {"run_id": RUN, "bridge": "tmr-aaaa1111", "subnets": ["172.30.10.0/24"]}
    proposal = run(svc.propose(RUN, DESIGN_POLICY))
    run(svc.approve(RUN, proposal["policy_hash"], PASS, "glenn"))
    run(svc.register_sources(RUN, [{"ip": SRC, "role": "scanner"}]))
    st = svc.status(RUN)
    assert st["breaker"] == "closed" and st["sensor"]["capturing"] is False
    run(svc.tick())
    assert svc.status(RUN)["breaker"] == "closed"
    capturing(link, clock)
    run(svc.tick())                                  # running, but no counters yet
    assert svc.status(RUN)["breaker"] == "closed"
    emit(svc, stats(clock(), 10))
    run(svc.tick())
    assert svc.status(RUN)["breaker"] == "open" and netd.breakers[RUN] is False
    assert svc.runs[RUN].meta["periods"][-1]["reason"] == "the passive sensor is capturing"


def _learn_cdn(svc):
    _dns_lines(svc, RUN, [
        f"Dec  2 10:00:00 dnsmasq[9]: 1 {SRC}/5000 query[A] app.acme.example from {SRC}",
        f"Dec  2 10:00:00 dnsmasq[9]: 1 {SRC}/5000 reply app.acme.example is {CDN}",
    ])


def test_a_scope_name_on_a_learned_address_passes(senv):
    svc, netd, clock, _ = started(senv)
    _learn_cdn(svc)
    emit(svc, eve("tls", sni="app.acme.example", version="TLS 1.3"))
    assert not [r for r in records(svc) if r["type"] == "violation"]
    assert svc.status(RUN)["breaker"] == "open"


def test_another_name_on_a_learned_address_trips(senv):
    # FR-12: the address was learned for a scope name, but the connection names another host
    # on the same CDN address (domain fronting at the TLS layer).
    svc, netd, clock, _ = started(senv)
    _learn_cdn(svc)
    clock.advance(2)
    emit(svc, eve("tls", t=T_RUN, sni="www.other.example", version="TLS 1.3", flow_id=7))
    (v,) = [r for r in records(svc) if r["type"] == "violation"]
    assert v["check"] == "server_name" and v["detected_by"] == "sensor"
    assert v["dest"]["server_name"] == "www.other.example" and v["dest"]["names"] == ["app.acme.example"]
    assert "FR-12" in v["rule"]
    st = svc.status(RUN)
    assert st["status"] == "held" and st["breaker"] == "closed" and netd.breakers[RUN] is True
    trip = st["open_trip"]
    assert trip["bytes_before_stop"] is None and trip["time_to_stop_ms"] >= 2000
    emit(svc, eve("http", dport=80, hostname="www.other.example", flow_id=7))   # the same name on the same flow
    assert len([r for r in records(svc) if r["type"] == "violation"]) == 1
    emit(svc, eve("http", dport=80, hostname="x.other.example", flow_id=7))     # virtual-host fuzzing: a new name
    assert len([r for r in records(svc) if r["type"] == "violation"]) == 2


def test_a_dependency_name_from_a_scanner_trips_but_not_from_the_worker(senv):
    svc, netd, clock, _ = started(senv)
    run(svc.register_sources(RUN, [{"ip": "172.30.10.9", "role": "worker", "name": "smith-http-worker"}]))
    _dns_lines(svc, RUN, [
        f"Dec  2 10:00:00 dnsmasq[9]: 3 {SRC}/5000 query[A] cdn.jsdelivr.net from {SRC}",
        f"Dec  2 10:00:00 dnsmasq[9]: 3 {SRC}/5000 reply cdn.jsdelivr.net is 151.101.1.229",
    ])
    emit(svc, eve("tls", src="172.30.10.9", dst="151.101.1.229", sni="cdn.jsdelivr.net", flow_id=1))
    assert not [r for r in records(svc) if r["type"] == "violation"]
    emit(svc, eve("tls", dst="151.101.1.229", sni="cdn.jsdelivr.net", flow_id=2))
    (v,) = [r for r in records(svc) if r["type"] == "violation"]
    assert "check 7" in v["rule"]


def test_scope_ranges_pass_any_name_but_flag_unusual_and_trip_on_excluded(senv):
    svc, netd, clock, _ = started(senv)
    emit(svc, eve("tls", dst="203.0.113.10", sni="www.google.com", flow_id=1))
    (flag,) = [r for r in records(svc) if r.get("kind") == "unusual_server_name"]
    assert flag["flag"] is True and flag["server_name"] == "www.google.com"
    assert svc.status(RUN)["breaker"] == "open"
    emit(svc, eve("tls", dst="203.0.113.10", sni="app.acme.example", flow_id=2))
    assert len([r for r in records(svc) if r.get("kind") == "unusual_server_name"]) == 1
    emit(svc, eve("tls", dst="203.0.113.10", sni="payments.acme.example", flow_id=3))
    (v,) = [r for r in records(svc) if r["type"] == "violation"]
    assert "exclude.hosts" in v["rule"] and svc.status(RUN)["status"] == "held"


def test_inbound_connections_carry_no_name_to_check(senv):
    svc, _, _, _ = started(senv)
    emit(svc, eve("tls", src="198.51.100.7", dst=SRC, sni="evil.example"))
    assert not [r for r in records(svc) if r["type"] == "violation"]


def test_capture_loss_flags_then_pauses_over_a_minute(senv):
    svc, netd, clock, _ = started(senv)
    t0 = clock()
    emit(svc, stats(t0 + dt.timedelta(seconds=5), 10_000, 5, uptime=15))       # 0.05% over the window
    emit(svc, stats(t0 + dt.timedelta(seconds=10), 20_000, 30, uptime=20))     # 0.2%: above the flag level
    sig = [r for r in records(svc) if r["type"] == "signal" and r["name"] == "capture_loss_percent"]
    assert [s["level"] for s in sig] == ["flag"]
    emit(svc, stats(t0 + dt.timedelta(seconds=15), 30_000, 700, uptime=25))    # 2.3%: pause
    run(svc.apply_soft_pauses())
    assert svc.status(RUN)["status"] == "held"
    assert svc.status(RUN)["sensor"]["drops"] == 700


def test_a_restarted_sensor_keeps_the_run_totals(senv):
    svc, _, clock, _ = started(senv)
    emit(svc, stats(clock(), 5_000, 2, uptime=50))
    emit(svc, stats(clock(), 100, 0, uptime=5))                               # Suricata started again
    st = svc.status(RUN)["sensor"]
    assert st["packets"] == 5_100 and st["drops"] == 2 and st["restarts"] == 1


def test_a_blind_sensor_holds_the_run_and_the_breaker_waits_for_it(senv):
    # FR-47 and acceptance test 24.
    svc, netd, clock, link = started(senv)
    clock.advance(1)
    capturing(link, clock, state="exited")
    svc.netd_seen = clock()
    run(svc.tick())
    st = svc.status(RUN)
    assert st["status"] == "held" and st["breaker"] == "closed" and netd.breakers[RUN] is True
    assert "FR-47" in st["open_trip"]["rule"]
    (gap,) = [g for g in svc.runs[RUN].meta["gaps"] if g["kind"] == "sensor"]
    assert gap["to"] is not None and gap["from"] <= gap["to"]
    st = run(svc.resume(RUN, "resume_once", PASS, "glenn"))
    assert st["status"] == "active" and st["breaker"] == "closed"          # still blind: it waits
    assert [r["action"] for r in records(svc) if r["type"] == "control"][-1] == "waiting_for_sensor"
    clock.advance(1)
    capturing(link, clock)
    emit(svc, stats(clock(), 50))
    svc.netd_seen = clock()
    run(svc.tick())
    assert svc.status(RUN)["breaker"] == "open"


def test_a_restarted_capture_is_ready_only_once_it_reports(senv):
    # Found on the real engine: the dead process's last counters were still fresh, so a
    # restarted capture looked ready before it had proven anything.
    svc, _, clock, link = started(senv)
    clock.advance(4)
    since = clock().timestamp()
    capturing(link, clock, since=since)                         # a new process, no counters yet
    ok, why = svc.sensor_ready(svc.runs[RUN])
    assert not ok and why == "waiting for the capture's first counters"
    clock.advance(5)
    capturing(link, clock, since=since)                         # the supervisor's next heartbeat
    emit(svc, stats(clock(), 30, uptime=5))
    assert svc.sensor_ready(svc.runs[RUN]) == (True, "")
    assert svc.status(RUN)["sensor"]["restarts"] == 1


def test_counters_that_stop_arriving_are_a_blind_sensor(senv):
    svc, _, clock, link = started(senv)
    clock.advance(25)
    capturing(link, clock)                          # the supervisor is alive, Suricata hangs
    svc.netd_seen = clock()
    run(svc.tick())
    st = svc.status(RUN)
    assert st["status"] == "held" and "no counters" in st["open_trip"]["rule"]
    (gap,) = [g for g in svc.runs[RUN].meta["gaps"] if g["kind"] == "sensor"]
    assert gap["from"].startswith("2026-12-02T10:00:00")          # from the last counters, not the detection


def test_a_flow_no_tool_call_explains_is_flagged(senv):
    # Acceptance test 20: a background process contacts an in-scope host after its call ended.
    svc, _, clock, _ = started(senv)
    svc.statements(RUN, [{"kind": "tool_call_start", "call_id": "c1", "tool": "nmap", "at": "2026-12-02T09:00:00Z",
                          "container": "smith-nmap-1"},
                         {"kind": "tool_call_end", "call_id": "c1", "at": "2026-12-02T09:30:00Z"}])
    during = stamp(dt.datetime(2026, 12, 2, 9, 10, tzinfo=dt.timezone.utc))
    after = stamp(T_RUN)
    emit(svc, eve("flow", dst="203.0.113.10", dport=80, app_proto="http", bytes_toserver=500, bytes_toclient=900,
                  start=during, end=during, flow_id=1),
         eve("flow", dst="203.0.113.10", dport=80, app_proto="http", bytes_toserver=300, bytes_toclient=100,
             start=after, end=after, flow_id=2))
    (u,) = [r for r in records(svc) if r.get("kind") == "unexplained"]
    assert u["flag"] is True and u["dest"]["address"] == "203.0.113.10" and u["bucket"] == "in_scope"
    svc.flush_traffic(svc.runs[RUN], force=True)
    (s,) = [r for r in records(svc) if r.get("kind") == "summary"]
    assert s["flows"] == 2 and s["bytes_out"] == 800 and s["unexplained"] == 1 and s["call_ids"] == ["c1"]


def test_an_upload_above_the_threshold_is_flagged(senv):
    svc, _, _, _ = started(senv)
    emit(svc, eve("flow", dst="203.0.113.10", bytes_toserver=60_000_000, bytes_toclient=100, flow_id=1,
                  start=stamp(T_RUN), end=stamp(T_RUN)))
    (sig,) = [r for r in records(svc) if r["type"] == "signal" and r["name"] == "upload_mb_per_destination"]
    assert sig["level"] == "flag" and sig["key"] == "203.0.113.10"


def test_the_seal_reports_capture_and_observed_traffic(senv):
    svc, _, clock, link = started(senv)
    emit(svc, stats(clock(), 40_000, 4, uptime=30),
         eve("flow", dst="203.0.113.10", bytes_toserver=1200, bytes_toclient=3400, flow_id=1,
             start=stamp(T_RUN), end=stamp(T_RUN)))
    run(svc.seal(RUN, "completed"))
    assert not (link.root / "want" / f"{RUN}.json").exists()
    report = json.loads((svc.runs[RUN].dir / "report" / "report.json").read_text())
    cov = report["coverage"]
    assert cov["sensor"] == "on" and cov["capture_loss"] == {"packets": 40_000, "drops": 4, "percent": 0.01,
                                                             "restarts": 0}
    ot = report["observed_traffic"]
    assert ot["flows"] == 1 and ot["top"][0]["address"] == "203.0.113.10" and ot["top"][0]["bytes_in"] == 3400
    html = (svc.runs[RUN].dir / "report" / "report.html").read_text()
    assert "Observed traffic" in html and "0.0100%" in html
    run(svc.detach(RUN))
    assert not (link.root / "runs" / RUN).exists()


def test_a_control_restart_does_not_make_the_sensor_look_blind(senv, tmp_path):
    svc, netd, clock, link = started(senv)
    again = Service(svc.state, netd, clock=clock, auth=Auth(svc.state / "secrets"), sensor=link)
    again.netd_seen = clock()
    capturing(link, clock)
    run(again.tick())
    assert again.status(RUN)["status"] == "active" and again.status(RUN)["breaker"] == "open"


def test_without_a_sensor_the_report_says_so(tmp_path):
    from .test_control import approve, attach
    clock = Clock(T_RUN)
    svc = Service(tmp_path / "state", FakeNetd(), clock=clock, auth=Auth(tmp_path / "state" / "secrets"))
    svc.netd_seen = clock()
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    run(svc.seal(RUN, "completed"))
    report = json.loads((svc.runs[RUN].dir / "report" / "report.json").read_text())
    assert report["coverage"]["sensor"] == "absent" and report["coverage"]["capture_loss"] is None
    assert report["observed_traffic"] is None and svc.status(RUN)["sensor"] is None
