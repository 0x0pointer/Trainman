"""Quarantine one source (FR-19), register the run's OOB domain (FR-40), auto-pause (FR-25)."""
import json

import pytest
import yaml

from trainman.control.service import ServiceError
from trainman.enforcer.watcher import RunSpec, render_base, render_remove, render_run, run_objects

from .conftest import DESIGN_POLICY
from .test_control import PASS, approve, attach, env, run, violation  # noqa: F401 - env is a fixture

RUN = "run-aaaa1111"


def records(svc):
    return [json.loads(line) for line in open(svc.runs[RUN].recorder.path)]


def started(svc, policy=DESIGN_POLICY):
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc, policy=policy)


# -- quarantine ----------------------------------------------------------------------------

def test_quarantine_reaches_the_kernel_and_only_the_passphrase_releases(env):
    svc, netd, _ = env
    started(svc)
    st = run(svc.quarantine(RUN, "172.30.10.5", "beaconing after its call ended", "glenn"))
    assert "172.30.10.5" in st["quarantined"] and st["breaker"] == "open"       # the rest of the run keeps going
    assert netd.specs[RUN]["quarantined"] == ["172.30.10.5"]
    with pytest.raises(ServiceError) as err:
        run(svc.release(RUN, "172.30.10.5", "wrong passphrase!", "glenn"))
    assert err.value.status == 403 and netd.specs[RUN]["quarantined"] == ["172.30.10.5"]
    run(svc.release(RUN, "172.30.10.5", PASS, "glenn"))
    assert netd.specs[RUN]["quarantined"] == []
    actions = [r["action"] for r in records(svc) if r["type"] == "control"]
    assert "source_quarantined" in actions and "source_released" in actions


def test_quarantine_only_takes_addresses_of_the_run(env):
    svc, _, _ = env
    started(svc)
    with pytest.raises(ServiceError) as err:
        run(svc.quarantine(RUN, "10.9.9.9", "x", "glenn"))
    assert err.value.status == 400
    with pytest.raises(ServiceError):
        run(svc.quarantine(RUN, "not-an-ip", "x", "glenn"))


def test_the_kernel_rules_drop_both_directions_ahead_of_everything():
    base = render_base()
    assert "breaker_fwd iifname vmap @quar_src" in base and "breaker_fwd oifname vmap @quar_dst" in base
    assert "breaker_in iifname vmap @quar_src" in base and "breaker_out oifname vmap @quar_dst" in base
    spec = RunSpec.from_dict({"run_id": RUN, "bridge": "tmr-a", "sources": ["172.30.10.5"],
                              "quarantined": ["172.30.10.5", "fd00:10::5"]}, idx=3)
    text = render_run(spec)
    assert "add element inet trainman r3_q4 { 172.30.10.5 }" in text
    assert "add element inet trainman r3_q6 { fd00:10::5 }" in text
    assert 'add rule inet trainman r3_qsrc ip saddr @r3_q4 counter name "r3_qblk" drop' in text
    assert 'add rule inet trainman r3_qdst ip6 daddr @r3_q6 counter name "r3_qblk" drop' in text
    assert 'add element inet trainman quar_src { "tmr-a" : jump r3_qsrc }' in text
    sets, chains, counters = run_objects(spec)
    removal = render_remove(3, "tmr-a", sets, chains, counters, breaker_closed=False)
    assert 'delete element inet trainman quar_dst { "tmr-a" }' in removal and "delete chain inet trainman r3_qsrc" in removal
    with pytest.raises(ValueError):
        RunSpec.from_dict({"run_id": RUN, "bridge": "tmr-a", "quarantined": ["1.2.3.4; flush ruleset"]}, idx=3)


# -- OOB registration -----------------------------------------------------------------------

def test_a_minted_domain_under_the_provider_is_recorded_without_approval(env):
    svc, _, _ = env
    started(svc)
    assert svc.register_oob(RUN, "c58bduhe008dovpvhvugcfemp9yyyyyyn.oast.fun", "c-9")["registered"]
    (rec,) = [r for r in records(svc) if r.get("kind") == "oob_registered"]
    assert rec["flag"] is True and rec["third_party"] is True and rec["call_id"] == "c-9"
    svc.register_oob(RUN, "c58bduhe008dovpvhvugcfemp9yyyyyyn.oast.fun")      # once is enough
    assert len([r for r in records(svc) if r.get("kind") == "oob_registered"]) == 1
    with pytest.raises(ServiceError) as err:
        svc.register_oob(RUN, "abc.attacker-oast.example")
    assert err.value.status == 422
    with pytest.raises(ServiceError):
        svc.register_oob(RUN, "bad name with spaces")


# -- auto-pause ---------------------------------------------------------------------------------

def test_monitor_mode_pauses_at_the_auto_pause_limit(env):
    svc, netd, _ = env
    d = yaml.safe_load(DESIGN_POLICY)
    d["observe"]["on_violation"] = "flag"
    d["defaults"]["auto_pause"] = 3
    started(svc, policy=yaml.safe_dump(d))
    for i in range(2):
        violation(svc, dst=f"198.51.100.{20 + i}", tripped=False)
    assert svc.status(RUN)["status"] == "active" and netd.breakers[RUN] is False
    violation(svc, dst="198.51.100.30", tripped=False)
    st = svc.status(RUN)
    assert st["status"] == "held" and netd.breakers[RUN] is True and "FR-25" in st["open_trip"]["rule"]


def test_without_auto_pause_monitor_mode_never_holds(env):
    svc, netd, _ = env
    d = yaml.safe_load(DESIGN_POLICY)
    d["observe"]["on_violation"] = "flag"
    started(svc, policy=yaml.safe_dump(d))
    for i in range(10):
        violation(svc, dst=f"198.51.100.{40 + i}", tripped=False)
    assert svc.status(RUN)["status"] == "active"


def test_http_routes(env):
    from fastapi.testclient import TestClient

    from trainman.control.app import create_app
    svc, _, _ = env
    started(svc)
    c = TestClient(create_app(svc, run_background=False))
    h = {"Authorization": f"Bearer {svc.auth.token}"}
    assert c.post(f"/v1/runs/{RUN}/quarantine", json={"ip": "172.30.10.5"}).status_code == 401
    assert c.post(f"/v1/runs/{RUN}/quarantine", headers=h, json={"ip": "172.30.10.5"}).status_code == 200
    assert c.post(f"/v1/runs/{RUN}/release", headers=h, json={"ip": "172.30.10.5", "passphrase": PASS,
                                                              "approver": "glenn"}).status_code == 200
    assert c.post(f"/v1/runs/{RUN}/oob", headers=h, json={"domain": "x1.oast.pro"}).status_code == 200
