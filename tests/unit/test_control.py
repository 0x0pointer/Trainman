import asyncio
import datetime as dt
import json
from pathlib import Path

import pytest
import yaml

from trainman.control.auth import Auth
from trainman.control.service import Service, ServiceError
from trainman.enforcer.watcher import RunSpec, render_run
from trainman.recorder.chain import verify_chain
from trainman.report import keys
from trainman.report.manifest import verify_bundle

from .conftest import DESIGN_POLICY, T_RUN

PASS = "correct horse battery staple"


class FakeNetd:
    """Stands in for the privileged watcher. Every spec is validated and rendered with
    the real watcher code, so the control-to-watcher contract is exercised."""

    def __init__(self):
        self.calls, self.breakers, self.counters, self.specs = [], {}, {}, {}

    async def call(self, op, **kw):
        self.calls.append((op, kw))
        if op == "apply":
            spec = RunSpec.from_dict(kw["run"], idx=len(self.specs) + 1)
            render_run(spec)
            self.specs[kw["run"]["run_id"]] = kw["run"]
        elif op == "breaker":
            self.breakers[kw["run_id"]] = kw["closed"]
        elif op == "counters":
            return {"ok": True, "counters": self.counters.get(kw["run_id"], {})}
        return {"ok": True}


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += dt.timedelta(seconds=seconds)


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def env(tmp_path):
    clock = Clock(T_RUN)
    netd = FakeNetd()
    svc = Service(tmp_path / "state", netd, clock=clock, auth=Auth(tmp_path / "state" / "secrets"))
    svc.netd_seen = clock()
    return svc, netd, clock


def attach(svc, run_id="run-aaaa1111", bridge="tmr-aaaa1111", subnet="172.30.10.0/24"):
    return run(svc.attach(run_id, bridge, [subnet], target="app.acme.example", client="claude", model="m"))


def approve(svc, run_id="run-aaaa1111", policy=DESIGN_POLICY, register="172.30.10.5"):
    proposal = run(svc.propose(run_id, policy))
    status = run(svc.approve(run_id, proposal["policy_hash"], PASS, "glenn"))
    if register:
        # With strict sources (the default, FR-45) every container must be registered
        # before it sends, or its first flow is an unknown-source violation.
        run(svc.register_sources(run_id, [{"ip": register, "role": "scanner", "name": "smith-nmap-1", "tool": "nmap"}]))
    return status


def violation(svc, run_id="run-aaaa1111", dst="198.51.100.23", tripped=True, src="172.30.10.5"):
    if tripped:
        # The watcher's fast path closed the breaker in the kernel before reporting.
        svc.netd.breakers[run_id] = True
    run(svc.handle_event({"ev": "report", "run_id": run_id, "kind": "v", "code": "10", "ts": T_RUN.timestamp(),
                          "ts_source": "received", "proto": "tcp", "src": src, "dst": dst, "sport": 40000,
                          "dport": 443, "length": 60, "tripped": tripped, "time_to_stop_ms": 4.2,
                          "bytes_out": 0, "bytes_in": 0}))


# -- the fail-closed start ---------------------------------------------------------------

def test_attach_closes_the_breaker_first(env):
    svc, netd, _ = env
    status = attach(svc)
    assert status["status"] == "pending" and status["breaker"] == "closed"
    assert netd.breakers["run-aaaa1111"] is True
    assert [op for op, _ in netd.calls] == ["apply", "breaker"]


def test_run_dir_is_writable_by_the_watcher_group(env):
    # The watcher runs as root without DAC_OVERRIDE, in the shared group, and writes dns.log here.
    import stat
    svc, _, _ = env
    attach(svc)
    mode = stat.S_IMODE((svc.state / "runs" / "run-aaaa1111").stat().st_mode)
    assert mode == 0o2770


def test_nothing_opens_without_the_passphrase(env):
    svc, netd, _ = env
    attach(svc)
    proposal = run(svc.propose("run-aaaa1111", DESIGN_POLICY))
    with pytest.raises(ServiceError) as err:
        run(svc.approve("run-aaaa1111", proposal["policy_hash"], PASS, "glenn"))
    assert err.value.status == 409                         # no passphrase set yet
    svc.auth.set_passphrase(PASS)
    with pytest.raises(ServiceError) as err:
        run(svc.approve("run-aaaa1111", proposal["policy_hash"], "wrong passphrase!", "glenn"))
    assert err.value.status == 403
    assert netd.breakers["run-aaaa1111"] is True
    status = run(svc.approve("run-aaaa1111", proposal["policy_hash"], PASS, "glenn"))
    assert status["status"] == "active" and status["breaker"] == "open"


def test_approval_binds_to_the_shown_policy(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    shown = run(svc.propose("run-aaaa1111", DESIGN_POLICY))
    run(svc.propose("run-aaaa1111", DESIGN_POLICY.replace("203.0.113.0/24", "0.0.0.0/0")))
    with pytest.raises(ServiceError) as err:
        run(svc.approve("run-aaaa1111", shown["policy_hash"], PASS, "glenn"))
    assert err.value.status == 409


def test_enforce_profile_is_refused_until_built(env):
    svc, _, _ = env
    attach(svc)
    with pytest.raises(ServiceError) as err:
        run(svc.propose("run-aaaa1111", DESIGN_POLICY.replace("profile: observe", "profile: enforce")))
    assert err.value.status == 422


def test_breaker_stays_closed_outside_the_window(env):
    svc, netd, clock = env
    svc.auth.set_passphrase(PASS)
    clock.t = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
    attach(svc)
    assert approve(svc)["breaker"] == "closed"
    clock.t = T_RUN
    svc.netd_seen = clock()
    run(svc.tick())
    assert svc.status("run-aaaa1111")["breaker"] == "open"
    clock.t = dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc)
    svc.netd_seen = clock()
    run(svc.tick())
    assert netd.breakers["run-aaaa1111"] is True


def test_passphrase_lockout(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    h = run(svc.propose("run-aaaa1111", DESIGN_POLICY))["policy_hash"]
    for _ in range(5):
        with pytest.raises(ServiceError):
            run(svc.approve("run-aaaa1111", h, "not the passphrase", "x"))
    with pytest.raises(ServiceError) as err:
        run(svc.approve("run-aaaa1111", h, PASS, "glenn"))
    assert err.value.status == 429


def test_passphrase_minimum_length(env):
    svc, _, _ = env
    from trainman.control.auth import AuthError
    with pytest.raises(AuthError):
        svc.auth.set_passphrase("short")


# -- trips and decisions ----------------------------------------------------------------

def test_trip_holds_the_run_and_only_the_passphrase_reopens(env):
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    run(svc.register_sources("run-aaaa1111", [{"ip": "172.30.10.5", "role": "kali", "name": "smith-kali-aaaa1111", "tool": "kali"}]))
    violation(svc)
    st = svc.status("run-aaaa1111")
    assert st["status"] == "held" and st["breaker"] == "closed"
    trip = st["open_trip"]
    assert trip["rule"] == "check 10: on no list" and trip["time_to_stop_ms"] == pytest.approx(4.2)
    assert trip["source"]["container"] == "smith-kali-aaaa1111"
    with pytest.raises(ServiceError) as err:
        run(svc.resume("run-aaaa1111", "resume_once", None, "glenn"))
    assert err.value.status == 403
    st = run(svc.resume("run-aaaa1111", "resume_once", PASS, "glenn"))
    assert st["status"] == "active" and st["breaker"] == "open"
    assert st["trips"][0]["decision"] == "resume_once"


def test_approve_and_resume_widens_the_policy(env):
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    violation(svc)
    d = yaml.safe_load(DESIGN_POLICY)
    d["scope"]["cidrs"].append("198.51.100.23/32")
    widened = run(svc.propose("run-aaaa1111", d))
    st = run(svc.resume("run-aaaa1111", "approve_and_resume", PASS, "glenn", widened["policy_hash"]))
    assert st["policy_hash"] == widened["policy_hash"] and st["breaker"] == "open"
    assert "198.51.100.23/32" in netd.specs["run-aaaa1111"]["groups"][1]["v4"] or any(
        "198.51.100.23/32" in g["v4"] for g in netd.specs["run-aaaa1111"]["groups"])


def test_unregistered_source_is_check_two(env):
    # FR-45: traffic from a container agent-smith did not register trips at the first flow.
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    violation(svc, src="172.30.10.99")
    assert svc.status("run-aaaa1111")["open_trip"]["rule"] == "check 2: unknown source"


def test_lax_sources_judge_the_destination(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc, policy=DESIGN_POLICY.replace("on_violation: pause", "on_violation: pause\n  strict_sources: false"))
    violation(svc, src="172.30.10.99")
    assert svc.status("run-aaaa1111")["open_trip"]["rule"] == "check 10: on no list"


def test_flag_mode_records_without_holding(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc, policy=DESIGN_POLICY.replace("on_violation: pause", "on_violation: flag"))
    violation(svc, tripped=False)
    st = svc.status("run-aaaa1111")
    assert st["status"] == "active" and st["breaker"] == "open" and not st["trips"]


def test_control_trips_when_the_watcher_did_not(env):
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    violation(svc, tripped=False)
    assert netd.breakers["run-aaaa1111"] is True
    assert svc.status("run-aaaa1111")["status"] == "held"


def test_multi_run_trip_is_isolated(env):
    # Acceptance test 27: a violation in run A holds run A only.
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc, "run-aaaa1111", "tmr-aaaa1111", "172.30.10.0/24")
    attach(svc, "run-bbbb2222", "tmr-bbbb2222", "172.30.11.0/24")
    approve(svc, "run-aaaa1111")
    approve(svc, "run-bbbb2222")
    violation(svc, "run-aaaa1111")
    assert svc.status("run-aaaa1111")["status"] == "held"
    assert svc.status("run-bbbb2222")["status"] == "active"
    assert netd.breakers == {"run-aaaa1111": True, "run-bbbb2222": False}


def test_interrupted_calls_are_marked(env):
    svc, _, clock = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    clock.advance(5)
    svc.statements("run-aaaa1111", [{"kind": "tool_call_start", "call_id": "c-1", "tool": "nmap", "at": clock().isoformat()}])
    clock.advance(5)
    violation(svc)
    clock.advance(30)
    st = run(svc.resume("run-aaaa1111", "resume_once", PASS, "glenn"))
    assert st["interrupted_calls"] == ["c-1"]


# -- DNS ---------------------------------------------------------------------------------

def _dns_lines(svc, run_id, lines):
    path = svc.runs[run_id].dir / "dns.log"
    with open(path, "a") as fh:
        fh.write("\n".join(lines) + "\n")
    return run(svc.ingest_dns(svc.runs[run_id]))


def test_dns_answers_name_the_destination(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    n = _dns_lines(svc, "run-aaaa1111", [
        "Dec  2 10:00:00 dnsmasq[9]: 1 172.30.10.5/5000 query[A] app.acme.example from 172.30.10.5",
        "Dec  2 10:00:00 dnsmasq[9]: 1 172.30.10.5/5000 reply app.acme.example is 198.51.100.40",
    ])
    assert n == 2
    # The kernel reported the flow before it knew the name (a race); the control daemon
    # re-judges it with the name and flags the disagreement instead of hiding it.
    violation(svc, dst="198.51.100.40", tripped=False)
    recs = [json.loads(line) for line in open(svc.runs["run-aaaa1111"].recorder.path)]
    v = [r for r in recs if r["type"] == "violation"][-1]
    assert v["dest"]["names"] == ["app.acme.example"]
    assert v["rejudged"].startswith("in_scope") and v["flag"] is True


def test_dns_soft_signal_pauses_at_its_level(env):
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    d = yaml.safe_load(DESIGN_POLICY)
    d["observe"]["thresholds"]["dns_out_of_policy_names"] = {"flag": 1, "pause": 3}
    approve(svc, policy=yaml.safe_dump(d))
    _dns_lines(svc, "run-aaaa1111", [
        f"Dec  2 10:00:0{i} dnsmasq[9]: {i} 172.30.10.5/5000 query[A] x{i}.evil.example from 172.30.10.5"
        for i in range(3)])
    run(svc.apply_soft_pauses())
    st = svc.status("run-aaaa1111")
    assert st["status"] == "held" and "soft signal" in st["open_trip"]["rule"]
    assert netd.breakers["run-aaaa1111"] is True


# -- seal, verification and sign-off -----------------------------------------------------

def sealed(env):
    svc, netd, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    violation(svc)
    run(svc.resume("run-aaaa1111", "resume_once", PASS, "glenn"))
    netd.counters["run-aaaa1111"] = {"n_scope": {"packets": 1200, "bytes": 90000}, "vb_out": {"packets": 3, "bytes": 1893}}
    seal = run(svc.seal("run-aaaa1111", "completed"))
    return svc, seal


def test_seal_builds_a_verifiable_bundle(env):
    svc, seal = sealed(env)
    r = svc.runs["run-aaaa1111"]
    bundle = r.dir / "report"
    pub = keys.public_pem(svc.key.public_key())
    result = verify_bundle(bundle, pub, records=r.recorder.path, expected_manifest_sha256=seal["manifest_sha256"])
    assert result.status == "verified", result.problems
    assert verify_chain(r.recorder.path).ok
    assert env[1].breakers["run-aaaa1111"] is True           # sealed runs stay closed until detach
    report = json.loads((bundle / "report.json").read_text())
    assert report["traffic_summary"]["new_flows_by_bucket"]["scope"] == 1200
    assert report["trips"][0]["decision"] == "resume_once"
    assert "<script" not in (bundle / "report.html").read_text()


def test_one_changed_byte_is_a_mismatch(env):
    # Acceptance test 18.
    svc, _ = sealed(env)
    bundle = svc.runs["run-aaaa1111"].dir / "report"
    html = bundle / "report.html"
    data = bytearray(html.read_bytes())
    data[100] ^= 1
    html.write_bytes(bytes(data))
    result = verify_bundle(bundle, keys.public_pem(svc.key.public_key()))
    assert result.status == "mismatch" and any("report.html" in p for p in result.problems)


def test_an_altered_record_breaks_the_chain(env):
    # Acceptance test 13.
    svc, _ = sealed(env)
    r = svc.runs["run-aaaa1111"]
    lines = r.recorder.path.read_text().splitlines()
    rec = json.loads(lines[3])
    rec["note"] = "edited"
    lines[3] = json.dumps(rec)
    r.recorder.path.write_text("\n".join(lines) + "\n")
    result = verify_bundle(r.dir / "report", keys.public_pem(svc.key.public_key()), records=r.recorder.path)
    assert result.status == "mismatch"


def test_another_installs_key_does_not_verify(env, tmp_path):
    svc, _ = sealed(env)
    other = keys.load_or_create(tmp_path / "other")
    result = verify_bundle(svc.runs["run-aaaa1111"].dir / "report", keys.public_pem(other.public_key()))
    assert result.status == "mismatch"


def test_signoff_needs_every_flag_decided(env):
    svc, seal = sealed(env)
    report = json.loads((svc.runs["run-aaaa1111"].dir / "report" / "report.json").read_text())
    flags = [f["id"] for f in report["flags"]]
    assert flags
    with pytest.raises(ServiceError):
        svc.signoff("run-aaaa1111", PASS, "glenn", "incident_suspected", "", [])
    with pytest.raises(ServiceError) as err:
        svc.signoff("run-aaaa1111", PASS, "glenn", "no_out_of_policy_traffic_observed", "",
                    [{"flag_id": f, "decision": "escalate"} for f in flags])
    assert "contradicts" in err.value.message
    doc = svc.signoff("run-aaaa1111", PASS, "glenn", "incident_suspected", "checked",
                      [{"flag_id": f, "decision": "escalate"} for f in flags])
    assert doc["manifest_sha256"] == seal["manifest_sha256"]
    result = verify_bundle(svc.runs["run-aaaa1111"].dir / "report", keys.public_pem(svc.key.public_key()))
    assert result.signoff == "verified"


def test_traffic_after_the_seal_is_an_alert_not_a_record(env):
    svc, seal = sealed(env)
    before = seal["record_count"]
    violation(svc)
    r = svc.runs["run-aaaa1111"]
    assert verify_chain(r.recorder.path).count == before
    assert (r.dir / "alerts.jsonl").exists()


def test_service_restart_keeps_state(env, tmp_path):
    svc, netd, clock = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc)
    violation(svc)
    again = Service(svc.state, netd, clock=clock, auth=Auth(svc.state / "secrets"))
    st = again.status("run-aaaa1111")
    assert st["status"] == "held" and st["open_trip"]["rule"] == "check 10: on no list"


# -- HTTP --------------------------------------------------------------------------------

def test_http_needs_the_token_and_hides_the_passphrase(env):
    from fastapi.testclient import TestClient

    from trainman.control.app import create_app
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    client = TestClient(create_app(svc, run_background=False))
    assert client.get("/health").status_code == 200
    assert client.post("/v1/runs/run-aaaa1111/attach", json={"bridge": "tmr-a", "subnets": ["172.30.10.0/24"]}).status_code == 401
    h = {"Authorization": f"Bearer {svc.auth.token}"}
    assert client.post("/v1/runs/run-aaaa1111/attach", headers=h,
                       json={"bridge": "tmr-a", "subnets": ["172.30.10.0/24"]}).status_code == 200
    p = client.post("/v1/runs/run-aaaa1111/policy", headers=h, json={"policy": DESIGN_POLICY}).json()
    bad = client.post("/v1/runs/run-aaaa1111/approve", headers=h,
                      json={"policy_hash": p["policy_hash"], "passphrase": "nope-nope-nope", "approver": "x"})
    assert bad.status_code == 403 and PASS not in bad.text
    ok = client.post("/v1/runs/run-aaaa1111/approve", headers=h,
                     json={"policy_hash": p["policy_hash"], "passphrase": PASS, "approver": "glenn"})
    assert ok.status_code == 200 and ok.json()["breaker"] == "open"
    assert client.get("/v1/runs/run-aaaa1111/report/../../secrets/service.token", headers=h).status_code == 404
