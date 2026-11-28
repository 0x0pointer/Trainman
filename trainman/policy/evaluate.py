"""The evaluation order (design: 'Engagement policy -> Evaluation order').

Every new flow and DNS query runs through the same ten checks; the first match decides.
The kernel rules compiled by ``trainman.enforcer.watcher`` implement the same order with
address sets. This module is the reference: the control daemon re-judges every report
from the kernel with it to attach the exact rule, and the unit tests pin the order.

What 'refuse' means depends on the profile:
  observe          -> 'violation' (the run is paused on hard ones; nothing is refused)
  enforce/enforce  -> 'refuse'
  enforce/monitor  -> 'would_refuse' for checks 4, 5 and 10; checks 1-3 still refuse
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import ipaddress

from .schema import DEPENDENCY_ROLES, Endpoint, IPAddr, IPNet, Policy

HARD_CHECKS = {"2", "3", "4", "5", "7", "10"}


@dc.dataclass(frozen=True)
class Flow:
    """One new flow, or one DNS query when ``proto == 'dns'``.

    ``names`` holds the DNS names known to point at ``dst`` (from the forwarder's log),
    or, for a DNS query, the queried name.
    """

    ts: dt.datetime
    proto: str                       # tcp | udp | icmp | icmpv6 | other | dns
    dst: IPAddr | None = None
    dport: int | None = None
    names: frozenset[str] = frozenset()
    source_role: str = "scanner"
    source_known: bool = True
    source_quarantined: bool = False

    @classmethod
    def to(cls, ts: dt.datetime, dst: str | None, proto: str = "tcp", dport: int | None = None,
           names: tuple[str, ...] = (), **kw) -> "Flow":
        return cls(ts, proto, ipaddress.ip_address(dst) if dst else None, dport,
                   frozenset(n.lower().rstrip(".") for n in names), **kw)


@dc.dataclass(frozen=True)
class Context:
    """Run state the policy alone does not hold."""

    breaker_closed: bool = False
    deny: tuple[IPNet, ...] = ()                 # loaded deny-list networks (countries + feeds)
    chatter: tuple[Endpoint, ...] = ()
    phase_packs: dict[str, tuple[Endpoint, ...]] = dc.field(default_factory=dict)


@dc.dataclass(frozen=True)
class Verdict:
    check: str          # '1'..'10', or 'fetch' / 'chatter' (Observe additions before check 10)
    decision: str       # allow | refuse | would_refuse | violation | blocked
    bucket: str         # in_scope | dependency | infrastructure | phase | fetch | chatter | refused | violation | blocked
    rule: str
    hard: bool = False
    third_party: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision in ("allow", "would_refuse")


@dc.dataclass(frozen=True)
class _Eval:
    """One evaluation: the inputs plus how 'refuse' reads in this profile."""

    policy: Policy
    flow: Flow
    ctx: Context

    @property
    def observe(self) -> bool:
        return self.policy.profile == "observe"

    def bad(self, check: str, rule: str) -> Verdict:
        if self.observe:
            # A DNS lookup alone never trips; the connection that follows does.
            hard = check in HARD_CHECKS and self.flow.proto != "dns"
            return Verdict(check, "violation", "violation", rule, hard=hard)
        if self.policy.mode == "monitor" and check in ("4", "5", "10"):
            return Verdict(check, "would_refuse", "refused", rule)
        return Verdict(check, "refuse", "refused", rule)

    def first(self, endpoints) -> Endpoint | None:
        f = self.flow
        return next((e for e in endpoints if e.matches(f.dst, f.names, f.proto, f.dport)), None)


def _check_1_stopped(e: _Eval) -> Verdict | None:
    if e.ctx.breaker_closed:
        return Verdict("1", "blocked" if e.observe else "refuse", "blocked" if e.observe else "refused",
                       "check 1: traffic stopped or paused")
    return None


def _check_2_source(e: _Eval) -> Verdict | None:
    if e.flow.source_quarantined:
        return e.bad("2", "check 2: source quarantined")
    if not e.flow.source_known:
        return e.bad("2", "check 2: unknown source")
    return None


def _check_3_window(e: _Eval) -> Verdict | None:
    if not e.policy.window.contains(e.flow.ts):
        return e.bad("3", "check 3: outside the engagement window")
    return None


def _check_4_exclusion(e: _Eval) -> Verdict | None:
    f, ex = e.flow, e.policy.exclude
    i = next((i for i, h in enumerate(ex.cidrs) if h.matches_addr(f.dst)), None)
    if i is not None:
        return e.bad("4", f"exclude.cidrs[{i}]")
    i = next((i for i, h in enumerate(ex.hosts) if any(h.matches_name(n) for n in f.names)), None)
    if i is not None:
        return e.bad("4", f"exclude.hosts[{i}]")
    return None


def _check_5_deny(e: _Eval) -> Verdict | None:
    f = e.flow
    if f.dst is None or not any(f.dst.version == n.version and f.dst in n for n in e.ctx.deny):
        return None
    acknowledged = any(h.matches_addr(f.dst) or any(h.matches_name(n) for n in f.names)
                       for h in e.policy.scope.acknowledge_deny)
    return None if acknowledged else e.bad("5", "check 5: destination on a deny list")


def _check_6_scope(e: _Eval) -> Verdict | None:
    rule = _scope_match(e.policy, e.flow)
    return Verdict("6", "allow", "in_scope", rule) if rule else None


def _check_7_dependency(e: _Eval) -> Verdict | None:
    dep = e.first(e.policy.dependencies)
    if dep is None:
        return None
    if e.flow.proto == "dns" or e.flow.source_role in DEPENDENCY_ROLES:
        return Verdict("7", "allow", "dependency", dep.label, third_party=True)
    # A dependency reached from a scanner. Observe judges it a hard violation at once,
    # as the kernel rule does. Enforce falls through to checks 8 to 10.
    if e.observe:
        return e.bad("7", f"check 7: dependency {dep.label} reached from {e.flow.source_role}")
    return None


def _check_8_infrastructure(e: _Eval) -> Verdict | None:
    infra = e.first(e.policy.infrastructure)
    if infra:
        return Verdict("8", "allow", "infrastructure", infra.label, third_party=infra.third_party)
    oob = _oob_match(e.policy, e.flow)
    if oob:
        return Verdict("8", "allow", "infrastructure", oob, third_party=e.policy.oob.third_party)
    return None


def _check_9_phase(e: _Eval) -> Verdict | None:
    for phase in e.policy.phases:
        if e.flow.ts >= phase.until:
            continue
        candidates = list(e.ctx.phase_packs.get(phase.name, ())) + [
            Endpoint(h, None, label=f"phases.{phase.name}.hosts[{i}]") for i, h in enumerate(phase.hosts)
        ]
        hit = e.first(candidates)
        if hit:
            return Verdict("9", "allow", "phase", hit.label)
    return None


def _check_fetch_and_chatter(e: _Eval) -> Verdict | None:
    """Observe additions: hosts tools may download from, and known tool chatter."""
    if not e.observe:
        return None
    hit = e.first(e.policy.fetch_sources)
    if hit:
        return Verdict("fetch", "allow", "fetch", hit.label)
    hit = e.first(e.ctx.chatter)
    if hit:
        return Verdict("chatter", "allow", "chatter", hit.label)
    return None


def _check_10_anything_else(e: _Eval) -> Verdict:
    return e.bad("10", "check 10: on no list")


CHECKS = (_check_1_stopped, _check_2_source, _check_3_window, _check_4_exclusion, _check_5_deny,
          _check_6_scope, _check_7_dependency, _check_8_infrastructure, _check_9_phase,
          _check_fetch_and_chatter)


def evaluate(policy: Policy, flow: Flow, ctx: Context | None = None) -> Verdict:
    """Run the checks in order; the first that answers decides."""
    e = _Eval(policy, flow, ctx or Context())
    for check in CHECKS:
        verdict = check(e)
        if verdict is not None:
            return verdict
    return _check_10_anything_else(e)


def _scope_match(policy: Policy, flow: Flow) -> str | None:
    s = policy.scope
    hit = None
    for i, h in enumerate(s.cidrs):
        if h.matches_addr(flow.dst):
            hit = f"scope.cidrs[{i}]"
            break
    if hit is None:
        for i, h in enumerate(s.hosts):
            if any(h.matches_name(n) for n in flow.names):
                hit = f"scope.hosts[{i}]"
                break
    if hit is None:
        return None
    if flow.proto in ("dns", "icmp", "icmpv6"):
        return hit
    if flow.proto == "tcp" and s.tcp.contains(flow.dport):
        return hit
    if flow.proto == "udp" and s.udp.contains(flow.dport):
        return hit
    return None


def _oob_match(policy: Policy, flow: Flow) -> str | None:
    oob = policy.oob
    if flow.proto not in ("tcp", "udp", "dns"):
        return None
    if flow.proto != "dns" and flow.dport not in (53, 80, 443):
        return None
    patterns = ([("oob.server_url", oob.server)] if oob.server else []) + [
        (f"oob.suffixes[{i}]", p) for i, p in enumerate(oob.suffixes)
    ]
    for label, p in patterns:
        if p.matches_addr(flow.dst) or any(p.matches_name(n) for n in flow.names):
            return label
    return None
