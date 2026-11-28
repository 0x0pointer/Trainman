"""The flags the design lists that are not violations, and the dashboard's run status."""
import json

import yaml

from .conftest import DESIGN_POLICY
from .test_control import PASS, _dns_lines, approve, attach, env, run, violation  # noqa: F401 - env is a fixture

RUN = "run-aaaa1111"


def records(svc):
    return [json.loads(line) for line in open(svc.runs[RUN].recorder.path)]


def report(svc):
    return json.loads((svc.runs[RUN].dir / "report" / "report.json").read_text())


def started(svc, policy=DESIGN_POLICY):
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc, policy=policy)


def test_an_interrupted_call_not_run_again_is_flagged_at_the_seal(env):
    svc, _, clock = env
    started(svc)
    svc.statements(RUN, [{"kind": "tool_call_start", "call_id": "c1", "tool": "nmap", "at": "2026-12-02T09:59:00Z"},
                         {"kind": "tool_call_start", "call_id": "c2", "tool": "nuclei", "at": "2026-12-02T09:59:30Z"}])
    violation(svc)                                   # the breaker closes while both run
    clock.advance(60)
    run(svc.resume(RUN, "resume_once", PASS, "glenn"))
    svc.statements(RUN, [{"kind": "tool_call_start", "call_id": "c3", "tool": "nmap", "rerun_of": "c1",
                          "at": "2026-12-02T10:05:00Z"}])
    run(svc.seal(RUN, "completed"))
    (flag,) = [r for r in records(svc) if r.get("action") == "call_not_rerun"]
    assert flag["call_id"] == "c2" and flag["flag"] is True
    assert any("c2 (nuclei) was interrupted and not run again" in f["summary"] for f in report(svc)["flags"])


def test_only_long_out_of_policy_names_are_flags_of_their_own(env):
    svc, _, _ = env
    started(svc)
    long_label = "a" * 45
    _dns_lines(svc, RUN, [
        "Dec  2 10:00:00 dnsmasq[9]: 1 172.30.10.5/5000 query[A] cdn.unrelated.example from 172.30.10.5",
        f"Dec  2 10:00:01 dnsmasq[9]: 2 172.30.10.5/5001 query[TXT] {long_label}.exfil.example from 172.30.10.5",
    ])
    queries = {r["name"]: r for r in records(svc) if r["type"] == "dns" and r.get("kind") == "query"}
    assert queries["cdn.unrelated.example"]["verdict"] == "violation" and not queries["cdn.unrelated.example"].get("flag")
    assert queries[f"{long_label}.exfil.example"]["flag"] is True
    assert "unusually long" in queries[f"{long_label}.exfil.example"]["rule"]


def test_a_widened_policy_and_monitor_mode_are_flagged(env):
    svc, _, _ = env
    d = yaml.safe_load(DESIGN_POLICY)
    d["observe"]["on_violation"] = "flag"
    started(svc, policy=yaml.safe_dump(d))
    assert svc.status(RUN)["containment"]["state"] == "monitor_mode"
    d["scope"]["cidrs"].append("198.51.100.0/24")
    p = run(svc.propose(RUN, yaml.safe_dump(d)))
    run(svc.approve(RUN, p["policy_hash"], PASS, "glenn"))
    kinds = [r["action"] for r in records(svc) if r["type"] == "control" and r.get("flag")]
    assert kinds.count("monitor_mode") == 2 and "policy_widened" in kinds


def test_containment_states_for_the_dashboard(env):
    svc, _, _ = env
    svc.auth.set_passphrase(PASS)
    attach(svc)
    assert svc.status(RUN)["containment"] == {"state": "pending", "profile": "observe", "with_gaps": False}
    approve(svc, register=None)
    assert svc.status(RUN)["containment"]["state"] == "waiting_for_sources"
    run(svc.register_sources(RUN, [{"ip": "172.30.10.5", "role": "scanner"}]))
    assert svc.status(RUN)["containment"]["state"] == "observing"
    violation(svc)
    assert svc.status(RUN)["containment"]["state"] == "held"
    run(svc.resume(RUN, "resume_once", PASS, "glenn"))
    run(svc.seal(RUN, "completed"))
    assert svc.status(RUN)["containment"]["state"] == "sealed_not_reviewed"
    flags = report(svc)["flags"]
    svc.signoff(RUN, PASS, "glenn", "incident_suspected", "", [{"flag_id": f["id"], "decision": "escalate"} for f in flags])
    assert svc.status(RUN)["containment"]["state"] == "incident_suspected"


def test_the_report_states_its_evidence_level(env):
    svc, _, _ = env
    started(svc)
    run(svc.seal(RUN, "completed"))
    r = report(svc)
    assert "no request or response bodies" in r["coverage"]["evidence_level"]
    assert r["sources_summary"][0]["address"] == "172.30.10.5" and r["outside_scope"] == []
    assert "Evidence level" in (svc.runs[RUN].dir / "report" / "report.html").read_text()
