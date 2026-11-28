import datetime as dt
import ipaddress

import pytest
import yaml

from trainman.policy import Context, Flow, PolicyError, evaluate, load_policy, policy_hash
from trainman.policy.lists import chatter_endpoints, phase_pack_endpoints

from .conftest import DESIGN_POLICY, T_PHASE, T_RUN


def ctx_for(policy, **kw):
    packs = {p.name: phase_pack_endpoints(p.pack, p.name) for p in policy.phases}
    return Context(chatter=chatter_endpoints(policy), phase_packs=packs, **kw)


# -- loading -----------------------------------------------------------------------

def test_design_policy_loads(policy):
    assert policy.profile == "observe"
    assert policy.engagement == "acme-web-2026-12"
    assert [h.kind for h in policy.scope.hosts] == ["exact", "wildcard"]
    assert policy.scope.tcp.is_all()
    assert policy.observe.thresholds["unexplained_flows_per_min"] == (1, 20)
    assert len(policy.oob.suffixes) == 6


def test_hash_ignores_formatting_but_not_meaning(policy_text):
    a = load_policy(policy_text)
    reformatted = yaml.safe_dump(yaml.safe_load(policy_text), sort_keys=True)
    assert policy_hash(load_policy(reformatted)) == policy_hash(a)
    changed = policy_text.replace('"203.0.113.0/24"', '"203.0.113.0/25"')
    assert policy_hash(load_policy(changed)) != policy_hash(a)


def test_profile_is_part_of_the_hash(policy_text):
    # FR-41: the profile cannot change without a new approval.
    enforce = policy_text.replace("profile: observe", "profile: enforce")
    assert policy_hash(load_policy(enforce)) != policy_hash(load_policy(policy_text))


@pytest.mark.parametrize("mutate, path", [
    (lambda d: d.pop("window"), "window"),
    (lambda d: d.update(profile="watch"), "profile"),
    (lambda d: d["scope"].update(cidrs=["not-a-cidr"]), "scope.cidrs[0]"),
    (lambda d: d["scope"].update(hosts=["bad host!"]), "scope.hosts[0]"),
    (lambda d: d["scope"].update(ports={"tcp": "0-70000"}), "scope.ports.tcp[0]"),
    (lambda d: d["window"].update(start="2026-12-01T08:00:00"), "window.start"),
    (lambda d: d["observe"].update(on_violation="ignore"), "observe.on_violation"),
    (lambda d: d["observe"]["thresholds"].update(bogus={"flag": 1}), "observe.thresholds.bogus"),
    (lambda d: d.update(surprise=1), "surprise"),
])
def test_invalid_policies_name_the_field(mutate, path):
    d = yaml.safe_load(DESIGN_POLICY)
    mutate(d)
    with pytest.raises(PolicyError) as err:
        load_policy(d)
    assert err.value.path == path


def test_unknown_chatter_list_is_an_error_not_an_empty_list(policy_text):
    p = load_policy(policy_text.replace("chatter: default", "chatter: nonexistent"))
    with pytest.raises(PolicyError):
        chatter_endpoints(p)


# -- evaluation order ---------------------------------------------------------------

def test_scope_by_cidr_and_by_name(policy):
    c = ctx_for(policy)
    v = evaluate(policy, Flow.to(T_RUN, "203.0.113.10", "tcp", 443), c)
    assert (v.decision, v.bucket, v.rule) == ("allow", "in_scope", "scope.cidrs[0]")
    v = evaluate(policy, Flow.to(T_RUN, "198.51.100.7", "tcp", 443, names=("app.acme.example",)), c)
    assert (v.decision, v.rule) == ("allow", "scope.hosts[0]")
    v = evaluate(policy, Flow.to(T_RUN, "198.51.100.8", "tcp", 443, names=("x.staging.acme.example",)), c)
    assert v.rule == "scope.hosts[1]"
    # A wildcard covers names below the domain, not the domain itself.
    v = evaluate(policy, Flow.to(T_RUN, "198.51.100.9", "tcp", 443, names=("staging.acme.example",)), c)
    assert v.decision == "violation"


def test_exclusion_wins_over_scope(policy):
    c = ctx_for(policy)
    v = evaluate(policy, Flow.to(T_RUN, "203.0.113.201", "tcp", 443), c)
    assert (v.check, v.decision, v.rule, v.hard) == ("4", "violation", "exclude.cidrs[0]", True)
    v = evaluate(policy, Flow.to(T_RUN, "203.0.113.50", "tcp", 443, names=("payments.acme.example",)), c)
    assert (v.check, v.rule) == ("4", "exclude.hosts[0]")


def test_on_no_list_is_a_hard_violation_in_observe(policy):
    v = evaluate(policy, Flow.to(T_RUN, "8.8.8.8", "tcp", 443), ctx_for(policy))
    assert (v.check, v.decision, v.hard, v.rule) == ("10", "violation", True, "check 10: on no list")


def test_outside_window_and_unknown_source(policy):
    c = ctx_for(policy)
    late = dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc)
    assert evaluate(policy, Flow.to(late, "203.0.113.10", "tcp", 80), c).check == "3"
    v = evaluate(policy, Flow.to(T_RUN, "203.0.113.10", "tcp", 80, source_known=False), c)
    assert (v.check, v.hard) == ("2", True)


def test_breaker_closed_is_check_one(policy):
    v = evaluate(policy, Flow.to(T_RUN, "203.0.113.10", "tcp", 80), ctx_for(policy, breaker_closed=True))
    assert (v.check, v.decision) == ("1", "blocked")


def test_dependency_only_from_worker_or_browser(policy):
    c = ctx_for(policy)
    dep = dict(names=("login.microsoftonline.com",))
    v = evaluate(policy, Flow.to(T_RUN, "20.190.1.1", "tcp", 443, source_role="worker", **dep), c)
    assert (v.decision, v.bucket) == ("allow", "dependency")
    v = evaluate(policy, Flow.to(T_RUN, "20.190.1.1", "tcp", 443, source_role="scanner", **dep), c)
    assert (v.check, v.decision, v.hard) == ("7", "violation", True)
    assert "reached from scanner" in v.rule
    # The dependency is approved for 443 only.
    v = evaluate(policy, Flow.to(T_RUN, "20.190.1.1", "tcp", 80, source_role="worker", **dep), c)
    assert v.decision == "violation"


def test_infrastructure_and_oob(policy):
    c = ctx_for(policy)
    v = evaluate(policy, Flow.to(T_RUN, "10.20.0.5", "tcp", 8000), c)
    assert (v.bucket, v.rule) == ("infrastructure", "infrastructure[0]")
    assert evaluate(policy, Flow.to(T_RUN, "10.20.0.5", "tcp", 22), c).decision == "violation"
    # A minted interactsh base under a provider root is covered without re-approval (FR-40).
    v = evaluate(policy, Flow.to(T_RUN, "178.128.1.1", "tcp", 443, names=("c58bduhe008dovpvhvugcfemp9yyyyyyn.oast.fun",)), c)
    assert (v.bucket, v.third_party) == ("infrastructure", True)
    v = evaluate(policy, Flow.to(T_RUN, "178.128.1.1", "tcp", 443, names=("oast.pro",)), c)
    assert v.bucket == "infrastructure"


def test_phase_is_time_boxed(policy):
    c = ctx_for(policy)
    crt = dict(names=("crt.sh",))
    assert evaluate(policy, Flow.to(T_PHASE, "91.199.212.73", "tcp", 443, **crt), c).bucket == "phase"
    assert evaluate(policy, Flow.to(T_RUN, "91.199.212.73", "tcp", 443, **crt), c).decision == "violation"


def test_fetch_and_chatter_only_in_observe(policy, policy_text):
    c = ctx_for(policy)
    v = evaluate(policy, Flow.to(T_RUN, "140.82.121.4", "tcp", 443, names=("github.com",)), c)
    assert v.bucket == "fetch"
    v = evaluate(policy, Flow.to(T_RUN, "104.16.1.1", "tcp", 443, names=("cfu.zaproxy.org",)), c)
    assert v.bucket == "chatter"
    enforce = load_policy(policy_text.replace("profile: observe", "profile: enforce"))
    v = evaluate(enforce, Flow.to(T_RUN, "140.82.121.4", "tcp", 443, names=("github.com",)), ctx_for(enforce))
    assert v.decision == "refuse"


def test_deny_list_needs_acknowledgement(policy_text):
    p = load_policy(policy_text)
    deny = (ipaddress.ip_network("203.0.113.0/28"),)
    c = ctx_for(p, deny=deny)
    v = evaluate(p, Flow.to(T_RUN, "203.0.113.5", "tcp", 443), c)
    assert (v.check, v.hard) == ("5", True)
    d = yaml.safe_load(policy_text)
    d["scope"]["acknowledge_deny"] = ["203.0.113.5"]
    acked = load_policy(d)
    assert evaluate(acked, Flow.to(T_RUN, "203.0.113.5", "tcp", 443), ctx_for(acked, deny=deny)).bucket == "in_scope"


def test_monitor_mode_downgrades_only_checks_4_5_10(policy_text):
    p = load_policy(policy_text.replace("profile: observe", "profile: enforce").replace("mode: enforce", "mode: monitor"))
    c = ctx_for(p)
    assert evaluate(p, Flow.to(T_RUN, "8.8.8.8", "tcp", 443), c).decision == "would_refuse"
    assert evaluate(p, Flow.to(T_RUN, "203.0.113.201", "tcp", 443), c).decision == "would_refuse"
    late = dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc)
    assert evaluate(p, Flow.to(late, "203.0.113.10", "tcp", 443), c).decision == "refuse"
    assert evaluate(p, Flow.to(T_RUN, "203.0.113.10", "tcp", 443), ctx_for(p, breaker_closed=True)).decision == "refuse"


def test_dns_lookup_never_hard(policy):
    v = evaluate(policy, Flow(T_RUN, "dns", names=frozenset({"evil.example"})), ctx_for(policy))
    assert (v.decision, v.hard) == ("violation", False)
    v = evaluate(policy, Flow(T_RUN, "dns", names=frozenset({"app.acme.example"})), ctx_for(policy))
    assert v.decision == "allow"


def test_scope_ports_are_respected(policy_text):
    p = load_policy(policy_text.replace('ports: {tcp: "1-65535", udp: "1-65535"}', 'ports: {tcp: "80,443", udp: "53"}'))
    c = ctx_for(p)
    assert evaluate(p, Flow.to(T_RUN, "203.0.113.10", "tcp", 443), c).bucket == "in_scope"
    assert evaluate(p, Flow.to(T_RUN, "203.0.113.10", "tcp", 22), c).decision == "violation"
    assert evaluate(p, Flow.to(T_RUN, "203.0.113.10", "icmp"), c).bucket == "in_scope"
