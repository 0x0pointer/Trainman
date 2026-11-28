"""Compile a policy into the address plan the kernel rules are built from.

The plan is plain data (lists of networks, DNS domains and port ranges), so the
privileged watcher never parses the policy itself: it receives a plan, validates every
value again, and renders it. Groups keep the evaluation order of ``evaluate``.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt

from .lists import chatter_endpoints, phase_pack_endpoints
from .schema import IPNet, Endpoint, HostPattern, Policy, PortSet

# Ports the OOB client uses to reach its provider: DNS, HTTP and HTTPS.
OOB_PORTS = PortSet(((53, 53), (80, 80), (443, 443)))


@dc.dataclass(frozen=True)
class Group:
    key: str                                   # short id used in kernel object names
    cls: str                                   # exclude | deny | ack | scope | dependency | infrastructure | phase | fetch | chatter
    check: str                                 # evaluation check this group answers
    v4: tuple[str, ...] = ()
    v6: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()              # learned into the group's address sets by the DNS forwarder
    tcp: tuple[tuple[int, int], ...] | None = None   # None with udp None: any protocol and port
    udp: tuple[tuple[int, int], ...] | None = None
    icmp: bool = True
    roles: tuple[str, ...] | None = None       # dependency: only these source roles may reach it
    record: bool = False                       # record each new flow (chatter, third-party infrastructure)
    labels: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return dc.asdict(self)


@dc.dataclass(frozen=True)
class Plan:
    groups: tuple[Group, ...]
    # Earliest time at which the plan changes (a phase ends). The control daemon
    # re-applies the run then.
    expires: dt.datetime | None

    def to_dict(self) -> dict:
        return {"groups": [g.to_dict() for g in self.groups],
                "expires": self.expires.isoformat() if self.expires else None}


def compile_plan(policy: Policy, now: dt.datetime, deny: tuple[IPNet, ...] = ()) -> Plan:
    groups: list[Group] = []

    # Check 4: exclusions.
    groups.append(_from_patterns("x", "exclude", "4", list(policy.exclude.cidrs) + list(policy.exclude.hosts),
                                 labels=("exclude",)))
    # Check 5: deny lists, and the scope targets acknowledged despite them.
    if deny:
        groups.append(Group(
            key="dn", cls="deny", check="5",
            v4=tuple(str(n) for n in deny if n.version == 4), v6=tuple(str(n) for n in deny if n.version == 6),
            labels=("deny",)))
        if policy.scope.acknowledge_deny:
            groups.append(_from_patterns("ak", "ack", "5", list(policy.scope.acknowledge_deny), labels=("ack",)))
    # Check 6: scope.
    s = policy.scope
    groups.append(_from_patterns(
        "s", "scope", "6", list(s.cidrs) + list(s.hosts),
        tcp=s.tcp.ranges, udp=s.udp.ranges, icmp=True, labels=("scope",)))
    # Check 7: dependencies, from the worker or a browser only.
    groups += _endpoint_groups("d", "dependency", "7", policy.dependencies, roles=("worker", "browser"))
    # Check 8: named infrastructure and the OOB provider.
    groups += _endpoint_groups("i", "infrastructure", "8", policy.infrastructure)
    oob_patterns = ([policy.oob.server] if policy.oob.server else []) + list(policy.oob.suffixes)
    if oob_patterns:
        groups.append(_from_patterns("o", "infrastructure", "8", oob_patterns,
                                     tcp=OOB_PORTS.ranges, udp=((53, 53),), icmp=False,
                                     record=policy.oob.third_party, labels=("oob",)))
    # Check 9: active phases.
    expires = None
    for n, phase in enumerate(policy.phases):
        if now >= phase.until:
            continue
        expires = phase.until if expires is None else min(expires, phase.until)
        eps = list(phase_pack_endpoints(phase.pack, phase.name)) + [
            Endpoint(h, None, label=f"phases.{phase.name}") for h in phase.hosts
        ]
        groups += _endpoint_groups(f"p{n}_", "phase", "9", tuple(eps))
    if policy.profile == "observe":
        groups += _endpoint_groups("f", "fetch", "fetch", policy.fetch_sources)
        groups += _endpoint_groups("c", "chatter", "chatter", chatter_endpoints(policy), record=True)
    return Plan(tuple(g for g in groups if g.v4 or g.v6 or g.domains), expires)


def _from_patterns(key: str, cls: str, check: str, patterns: list[HostPattern], *, tcp=None, udp=None,
                   icmp: bool = True, roles=None, record: bool = False, labels=()) -> Group:
    v4, v6, domains = [], [], []
    for p in patterns:
        if p.kind == "network":
            (v4 if p.network.version == 4 else v6).append(str(p.network))
        elif p.learn_domain:
            domains.append(p.learn_domain)
    return Group(key, cls, check, tuple(dict.fromkeys(v4)), tuple(dict.fromkeys(v6)), tuple(dict.fromkeys(domains)),
                 tcp, udp, icmp, roles, record, tuple(labels))


def _endpoint_groups(prefix: str, cls: str, check: str, endpoints, *, roles=None, record=False) -> list[Group]:
    """One group per distinct port signature, so the kernel needs few sets."""
    by_sig: dict[tuple, list[Endpoint]] = {}
    for e in endpoints:
        sig = (e.ports.ranges if e.ports else None, e.third_party)
        by_sig.setdefault(sig, []).append(e)
    out = []
    for i, ((ranges, third_party), eps) in enumerate(by_sig.items()):
        out.append(_from_patterns(
            f"{prefix}{i}", cls, check, [e.pattern for e in eps],
            tcp=ranges, udp=ranges, icmp=ranges is None, roles=roles,
            record=record or third_party, labels=tuple(e.label for e in eps)))
    return out
