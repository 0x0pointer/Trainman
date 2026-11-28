import datetime as dt
import ipaddress
import socket
import struct

import pytest

from trainman.enforcer import nflog
from trainman.enforcer.watcher import (
    RunSpec, SpecError, render_base, render_breaker, render_remove, render_run, run_objects,
)
from trainman.policy.compile import compile_plan
from trainman.resolver.dnsmasq import host_upstreams, learning_group, parse_log_line, render_config

from .conftest import T_PHASE, T_RUN


def spec_for(policy, now=T_RUN, idx=7, **over):
    d = {
        "run_id": "run-1a2b3c4d", "bridge": "tmr-1a2b3c4d", "on_violation": "pause",
        "strict_sources": True, "sources": ["172.30.10.5", "fd00:30:10::5"], "workers": ["172.30.10.9"],
        "groups": compile_plan(policy, now).to_dict()["groups"],
    }
    d.update(over)
    return RunSpec.from_dict(d, idx, resolvers=("192.168.65.7",))


# -- compile ----------------------------------------------------------------------

def test_plan_keeps_the_evaluation_order(policy):
    plan = compile_plan(policy, T_PHASE)
    classes = [g.cls for g in plan.groups]
    assert classes[0] == "exclude"
    assert classes.index("scope") < classes.index("dependency") < classes.index("infrastructure")
    assert classes.index("infrastructure") < classes.index("phase") < classes.index("fetch") < classes.index("chatter")
    assert plan.expires == policy.phases[0].until


def test_plan_drops_ended_phases(policy):
    plan = compile_plan(policy, T_RUN)
    assert "phase" not in [g.cls for g in plan.groups]
    assert plan.expires is None


def test_plan_exclusion_learns_names_and_holds_networks(policy):
    x = compile_plan(policy, T_RUN).groups[0]
    assert x.v4 == ("203.0.113.200/29",)
    assert x.domains == ("payments.acme.example",)


def test_plan_dependency_is_role_bound_and_port_bound(policy):
    deps = [g for g in compile_plan(policy, T_RUN).groups if g.cls == "dependency"]
    assert len(deps) == 1                       # both dependencies share the port signature 443
    assert deps[0].roles == ("worker", "browser")
    assert deps[0].tcp == ((443, 443),) and deps[0].icmp is False


def test_plan_oob_is_recorded_third_party(policy):
    oob = [g for g in compile_plan(policy, T_RUN).groups if "oob" in g.labels][0]
    assert oob.record and "oast.fun" in oob.domains


# -- render -----------------------------------------------------------------------

def test_base_has_breaker_before_watch():
    base = render_base()
    assert "hook forward priority -10" in base and "hook forward priority -5" in base
    assert "add rule inet trainman breaker_fwd iifname vmap @brk_fwd_in" in base


def test_run_rules_order(policy):
    text = render_run(spec_for(policy))
    rules = [line for line in text.splitlines() if line.startswith("add rule inet trainman r7_out ")]
    assert rules[0].endswith('oifname "tmr-1a2b3c4d" return')
    assert "ip saddr != @r7_src4" in rules[1] and 'prefix "tm:7:v:2"' in rules[1]
    assert any("@r7_x_s4" in r and "tm:7:v:4" in r for r in rules[2:6])
    assert rules[-1].endswith("return") and 'prefix "tm:7:v:10"' in rules[-1]
    first_scope = next(i for i, r in enumerate(rules) if "@r7_s_s4" in r)
    first_exclude = next(i for i, r in enumerate(rules) if "@r7_x_s4" in r)
    assert first_exclude < first_scope


def test_dependency_rules_allow_worker_then_report_others(policy):
    text = render_run(spec_for(policy))
    dep = [line for line in text.splitlines() if "@r7_d0_l4" in line]
    from_worker = [line for line in dep if "ip saddr @r7_wk4" in line]
    from_others = [line for line in dep if "ip saddr @r7_wk4" not in line]
    assert from_worker and all('counter name "r7_n_dependency" return' in line for line in from_worker)
    assert from_others and all("tm:7:v:7" in line for line in from_others)
    assert dep.index(from_worker[-1]) < dep.index(from_others[0])


def test_violation_marks_counts_and_reports(policy):
    last = [line for line in render_run(spec_for(policy)).splitlines() if "r7_out" in line][-2]
    assert "ct mark set ct mark or 0x01000000" in last
    assert 'counter name "r7_n_viol"' in last
    assert 'group 1 snaplen 128 queue-threshold 1' in last


def test_learned_sets_are_never_flushed(policy):
    text = render_run(spec_for(policy))
    assert "flush set inet trainman r7_s_l4" not in text
    assert "flush set inet trainman r7_s_s4" in text


def test_stale_sets_are_deleted_last(policy):
    text = render_run(spec_for(policy), existing_sets={"r7_old_s4", "r70_s_s4"})
    lines = text.strip().splitlines()
    assert lines[-1] == "delete set inet trainman r7_old_s4"
    assert "r70_s_s4" not in text               # another run's set is never touched


def test_breaker_render():
    closed = render_breaker(7, "tmr-1a2b3c4d", True)
    assert closed.count("jump b7") == 4
    opened = render_breaker(7, "tmr-1a2b3c4d", False)
    assert opened.count("delete element") == 4


def test_remove_render(policy):
    spec = spec_for(policy)
    sets, chains, counters = run_objects(spec)
    text = render_remove(spec.idx, spec.bridge, sets, chains, counters, breaker_closed=True)
    assert "delete chain inet trainman r7_out" in text and "delete set inet trainman r7_s_s4" in text


def test_resolver_bypass_is_recorded_not_violated(policy):
    text = render_run(spec_for(policy))
    assert 'ip daddr { 192.168.65.7 } meta l4proto { tcp, udp } th dport 53 log prefix "tm:7:rs"' in text


def test_purge_removes_only_unknown_runs():
    from trainman.enforcer.watcher import render_purge
    objects = {
        "sets": {"r1_s_s4", "r2_s_s4", "r10_s_s4"},
        "chains": {"breaker_fwd", "watch_fwd", "r1_out", "b1", "r2_out", "b2"},
        "counters": {"r1_n_viol", "r2_n_viol"},
        "maps": {"run_out": {"tmr-old": "r1_out", "tmr-new": "r2_out"}, "brk_fwd_in": {"tmr-old": "b1"}},
    }
    text = render_purge(objects, keep={2})
    assert 'delete element inet trainman run_out { "tmr-old" }' in text
    assert 'delete element inet trainman brk_fwd_in { "tmr-old" }' in text
    assert "delete counter inet trainman r1_n_viol" in text and "delete set inet trainman r10_s_s4" in text
    assert "r2_" not in text and "tmr-new" not in text and "breaker_fwd" not in text and "watch_fwd" not in text
    assert render_purge(objects, keep={1, 2, 10}) == ""


@pytest.mark.parametrize("field, value", [
    ("bridge", 'x" ; flush ruleset ; "'),
    ("bridge", "a-name-longer-than-15"),
    ("run_id", "../../etc"),
    ("sources", ["1.2.3.4 } ; flush ruleset"]),
    ("groups", [{"key": "s", "cls": "scope", "check": "6", "v4": ["1.2.3.0/24 }"]}]),
    ("groups", [{"key": "s", "cls": "scope", "check": "6", "domains": ["a.example/#/"]}]),
    ("groups", [{"key": "s;x", "cls": "scope", "check": "6"}]),
    ("groups", [{"key": "s", "cls": "scope", "check": "6", "tcp": [[0, 70000]]}]),
    ("groups", [{"key": "s", "cls": "everything", "check": "6"}]),
])
def test_spec_rejects_injection(policy, field, value):
    with pytest.raises(SpecError):
        spec_for(policy, **{field: value})


# -- NFLOG ------------------------------------------------------------------------

def _nla(t, payload):
    ln = 4 + len(payload)
    return struct.pack("=HH", ln, t) + payload + b"\0" * ((-ln) % 4)


def _packet_msg(group, prefix, payload, ts=None):
    body = struct.pack("=BB", socket.AF_INET, 0) + struct.pack(">H", group)
    body += _nla(nflog.NFULA_PACKET_HDR, struct.pack(">HBB", 0x0800, 2, 0))
    body += _nla(nflog.NFULA_PREFIX, prefix.encode() + b"\0")
    body += _nla(nflog.NFULA_IFINDEX_INDEV, struct.pack(">I", 42))
    if ts:
        body += _nla(nflog.NFULA_TIMESTAMP, struct.pack(">QQ", int(ts), int((ts % 1) * 1e6)))
    body += _nla(nflog.NFULA_PAYLOAD, payload)
    mtype = (nflog.NFNL_SUBSYS_ULOG << 8) | nflog.NFULNL_MSG_PACKET
    return struct.pack("=IHHII", 16 + len(body), mtype, 0, 0, 0) + body


def _ipv4_tcp(src, dst, sport, dport):
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 60, 1, 0, 64, 6, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return hdr + struct.pack(">HH", sport, dport) + b"\0" * 16


def _ipv6_udp(src, dst, sport, dport):
    hdr = struct.pack(">IHBB16s16s", 6 << 28, 8 + 20, 17, 64,
                      ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed)
    return hdr + struct.pack(">HHHH", sport, dport, 28, 0) + b"x" * 20


def test_nflog_parses_violation_report():
    buf = _packet_msg(1, "tm:7:v:10", _ipv4_tcp("172.30.10.5", "8.8.8.8", 40000, 443), ts=1764670304.25)
    (r,) = nflog.parse_messages(buf, received=0)
    assert (r.group, r.run_idx, r.kind, r.code) == (1, 7, "v", "10")
    assert (r.proto, r.src, r.dst, r.sport, r.dport) == ("tcp", "172.30.10.5", "8.8.8.8", 40000, 443)
    assert r.ts_source == "kernel" and abs(r.ts - 1764670304.25) < 1e-3
    assert r.indev == 42 and r.length == 60


def test_nflog_parses_ipv6_and_several_messages():
    buf = (_packet_msg(3, "tm:7:r:c", _ipv6_udp("fd00:30:10::5", "2001:db8::1", 5353, 53))
           + _packet_msg(2, "tm:7:b", _ipv4_tcp("172.30.10.5", "1.1.1.1", 1, 2)))
    a, b = nflog.parse_messages(buf, received=5.0)
    assert (a.kind, a.code, a.proto, a.dport, a.family) == ("r", "c", "udp", 53, 6)
    assert (b.kind, b.ts_source, b.ts) == ("b", "received", 5.0)


def test_nflog_foreign_prefix_is_not_attributed():
    (r,) = nflog.parse_messages(_packet_msg(1, "something-else", b""), received=0)
    assert r.run_idx is None and r.kind == "?"


def test_nflog_bind_messages_shape():
    msgs = nflog.bind_messages(1, seq=1)
    length, mtype, flags, _, _ = struct.unpack_from("=IHHII", msgs[0])
    assert length == len(msgs[0]) and mtype == (4 << 8) | 1 and flags & nflog.NLM_F_ACK


# -- DNS forwarder ------------------------------------------------------------------

def test_dnsmasq_config_learns_policy_names(policy):
    cfg = render_config(spec_for(policy), "/state/dns.log", "/state/dns.pid", ["192.168.65.7"])
    assert "interface=tmr-1a2b3c4d" in cfg and "server=192.168.65.7" in cfg
    assert "nftset=/app.acme.example/4#inet#trainman#r7_s_l4,6#inet#trainman#r7_s_l6" in cfg
    assert "nftset=/payments.acme.example/4#inet#trainman#r7_x_l4" in cfg
    assert "local=" not in cfg and "address=" not in cfg     # it never answers on its own


def test_learning_group_mirrors_the_forwarders_longest_match(policy):
    groups = spec_for(policy).groups
    assert learning_group(groups, "app.acme.example").cls == "scope"
    assert learning_group(groups, "x.app.acme.example").cls == "scope"          # a name below a listed one
    assert learning_group(groups, "web.staging.acme.example").cls == "scope"
    assert learning_group(groups, "payments.acme.example").cls == "exclude"
    assert learning_group(groups, "PAYMENTS.acme.example.").cls == "exclude"
    assert learning_group(groups, "acme.example") is None
    assert learning_group(groups, "evilapp.acme.example") is None               # label boundary, not a suffix


def test_dnsmasq_rejects_bad_upstream(policy):
    with pytest.raises(ValueError):
        render_config(spec_for(policy), "/l", "/p", ["8.8.8.8\nserver=/x/1.1.1.1"])


def test_host_upstreams():
    assert host_upstreams("# c\nnameserver 192.168.65.7\nnameserver fe80::1%eth0\nsearch x\n") == [
        "192.168.65.7", "fe80::1"]


def test_dnsmasq_log_parsing():
    now = dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc)
    q = parse_log_line("Dec  2 10:14:07 dnsmasq[42]: 7 172.30.10.5/53412 query[A] App.Acme.Example from 172.30.10.5", now)
    assert (q.kind, q.name, q.qtype, q.client) == ("query", "app.acme.example", "A", "172.30.10.5")
    a = parse_log_line("Dec  2 10:14:07 dnsmasq[42]: 7 172.30.10.5/53412 reply app.acme.example is 203.0.113.10", now)
    assert (a.kind, a.address) == ("answer", "203.0.113.10")
    n = parse_log_line("Dec  2 10:14:07 dnsmasq[42]: 8 172.30.10.5/1 reply nope.example is NXDOMAIN", now)
    assert n.address is None
    assert parse_log_line("Dec  2 10:14:07 dnsmasq[42]: started, version 2.90", now) is None
