"""Render the Observe profile's kernel rules: Trainman's own nftables table.

Design: 'Observe components -> Watcher' and 'Technical notes for Observe'.

* The rules live in a table of their own (``inet trainman``). Docker's chains are never
  edited, so the rules do not depend on Docker's firewall back end.
* Judging happens per new flow. A run's outbound chain returns early for every
  destination on an allow list and counts it; only a flow on no list reaches the last
  rule, which marks the connection, counts it and reports it to user space over NFLOG.
  A scan that stays in policy produces no reports, however large it is.
* The breaker is a verdict-map element per run bridge, in base chains that run before
  everything else at the forward, input and output hooks. Closing it is one atomic
  element add; nothing then leaves or reaches the run network, DNS included.

This module only renders text. It receives plain data, validates every value again
(it runs with network privilege and must not trust its caller), and never parses
traffic content.
"""
from __future__ import annotations

import dataclasses as dc
import ipaddress
import re

from trainman.policy.schema import NAME_RE

FAMILY_TABLE = "inet trainman"
VIOLATION_MARK = 0x01000000
NFLOG_VIOLATION = 1
NFLOG_BREAKER = 2
NFLOG_RECORD = 3
BREAKER_PRIORITY = -10
WATCH_PRIORITY = -5

IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
CLASSES = ("exclude", "deny", "ack", "scope", "dependency", "infrastructure", "phase", "fetch", "chatter")
ALLOW_CLASSES = ("scope", "dependency", "infrastructure", "phase", "fetch", "chatter")
CHECKS = ("4", "5", "6", "7", "8", "9", "fetch", "chatter")
# One-letter codes for NFLOG prefixes; the prefix must stay short.
CLASS_CODE = {"scope": "s", "dependency": "d", "infrastructure": "i", "phase": "p", "fetch": "f", "chatter": "c"}
CODE_CLASS = {v: k for k, v in CLASS_CODE.items()}
COUNTERS = tuple(f"n_{c}" for c in ALLOW_CLASSES) + (
    "n_viol", "n_cb_scope", "n_cb_other", "n_dns", "n_resolver", "vb_out", "vb_in", "blk", "qblk")
# Quarantine (FR-19): the bridge jumps to the run's quarantine chains, ahead of everything
# else, at the breaker's priority. Traffic from or to a quarantined address is dropped.
QUARANTINE_MAPS = {"quar_src": "qsrc", "quar_dst": "qdst"}


class SpecError(ValueError):
    pass


@dc.dataclass(frozen=True)
class GroupSpec:
    key: str
    cls: str
    check: str
    v4: tuple[str, ...]
    v6: tuple[str, ...]
    domains: tuple[str, ...]
    tcp: tuple[tuple[int, int], ...] | None
    udp: tuple[tuple[int, int], ...] | None
    icmp: bool
    roles: tuple[str, ...] | None
    record: bool

    @property
    def any_proto(self) -> bool:
        return self.tcp is None and self.udp is None


@dc.dataclass(frozen=True)
class RunSpec:
    """Everything the watcher needs for one run, validated."""

    run_id: str
    idx: int
    bridge: str
    on_violation: str
    strict_sources: bool
    sources4: tuple[str, ...]
    sources6: tuple[str, ...]
    workers4: tuple[str, ...]
    workers6: tuple[str, ...]
    resolvers4: tuple[str, ...]
    resolvers6: tuple[str, ...]
    groups: tuple[GroupSpec, ...]
    quarantined4: tuple[str, ...] = ()
    quarantined6: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, d: dict, idx: int, resolvers: tuple[str, ...] = ()) -> "RunSpec":
        if not isinstance(d, dict):
            raise SpecError("run spec must be an object")
        run_id = d.get("run_id")
        if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
            raise SpecError("bad run_id")
        bridge = d.get("bridge")
        if not isinstance(bridge, str) or not IFNAME_RE.match(bridge):
            raise SpecError("bad bridge interface name")
        if not isinstance(idx, int) or not 0 < idx < 1_000_000:
            raise SpecError("bad run index")
        on_violation = d.get("on_violation", "pause")
        if on_violation not in ("pause", "flag"):
            raise SpecError("bad on_violation")
        src4, src6 = _addrs(d.get("sources", []), "sources")
        wk4, wk6 = _addrs(d.get("workers", []), "workers")
        rs4, rs6 = _addrs(list(resolvers), "resolvers")
        q4, q6 = _addrs(d.get("quarantined", []), "quarantined")
        groups, keys = [], set()
        for g in d.get("groups", []):
            gs = _group(g)
            if gs.key in keys:
                raise SpecError(f"duplicate group key {gs.key}")
            keys.add(gs.key)
            groups.append(gs)
        return cls(run_id, idx, bridge, on_violation, bool(d.get("strict_sources", True)),
                   src4, src6, wk4, wk6, rs4, rs6, tuple(groups), q4, q6)


def _addrs(raw: object, what: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if not isinstance(raw, (list, tuple)):
        raise SpecError(f"{what} must be a list")
    v4, v6 = [], []
    for a in raw:
        try:
            ip = ipaddress.ip_address(str(a))
        except ValueError:
            raise SpecError(f"bad address in {what}") from None
        (v4 if ip.version == 4 else v6).append(str(ip))
    return tuple(dict.fromkeys(v4)), tuple(dict.fromkeys(v6))


def _nets(raw: object, version: int) -> tuple[str, ...]:
    out = []
    for n in raw or ():
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            raise SpecError("bad network in group") from None
        if net.version != version:
            raise SpecError("network in the wrong address family")
        out.append(str(net))
    return tuple(dict.fromkeys(out))


def _ranges(raw: object) -> tuple[tuple[int, int], ...] | None:
    if raw is None:
        return None
    out = []
    for r in raw:
        lo, hi = int(r[0]), int(r[1])
        if not 1 <= lo <= hi <= 65535:
            raise SpecError("bad port range")
        out.append((lo, hi))
    if not out:
        raise SpecError("empty port list")
    return tuple(out)


def _group(g: object) -> GroupSpec:
    if not isinstance(g, dict):
        raise SpecError("group must be an object")
    key = g.get("key")
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise SpecError("bad group key")
    if g.get("cls") not in CLASSES or str(g.get("check")) not in CHECKS:
        raise SpecError("bad group class or check")
    domains = []
    for name in g.get("domains") or ():
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise SpecError("bad domain in group")
        domains.append(name)
    roles = g.get("roles")
    if roles is not None and (not isinstance(roles, (list, tuple)) or not all(isinstance(r, str) for r in roles)):
        raise SpecError("bad roles")
    return GroupSpec(key, g["cls"], str(g["check"]), _nets(g.get("v4"), 4), _nets(g.get("v6"), 6),
                     tuple(domains), _ranges(g.get("tcp")), _ranges(g.get("udp")), bool(g.get("icmp", True)),
                     tuple(roles) if roles is not None else None, bool(g.get("record", False)))


# -- names -------------------------------------------------------------------------

def set_name(idx: int, key: str, kind: str) -> str:
    """kind: s4/s6 static networks, l4/l6 learned by DNS, tcp/udp port ranges."""
    return f"r{idx}_{key}_{kind}"


def counter_name(idx: int, name: str) -> str:
    return f"r{idx}_{name}"


def run_prefix(idx: int) -> str:
    return f"r{idx}_"


# -- rendering ---------------------------------------------------------------------

def render_base() -> str:
    """The table, its verdict maps and its base chains. Idempotent."""
    t = FAMILY_TABLE
    maps = ("run_out", "run_in", "run_host", "run_vc_out", "run_vc_in",
            "brk_fwd_in", "brk_fwd_out", "brk_in", "brk_out", *QUARANTINE_MAPS)
    lines = [f"add table {t}"]
    lines += [f"add map {t} {m} {{ type ifname : verdict; }}" for m in maps]
    chains = {
        "breaker_fwd": f"type filter hook forward priority {BREAKER_PRIORITY}; policy accept;",
        "breaker_in": f"type filter hook input priority {BREAKER_PRIORITY}; policy accept;",
        "breaker_out": f"type filter hook output priority {BREAKER_PRIORITY}; policy accept;",
        "watch_fwd": f"type filter hook forward priority {WATCH_PRIORITY}; policy accept;",
        "watch_in": f"type filter hook input priority {WATCH_PRIORITY}; policy accept;",
    }
    for name, spec in chains.items():
        lines += [f"add chain {t} {name} {{ {spec} }}", f"flush chain {t} {name}"]
    mark = f"0x{VIOLATION_MARK:08x}"
    lines += [
        f"add rule {t} breaker_fwd iifname vmap @brk_fwd_in",
        f"add rule {t} breaker_fwd oifname vmap @brk_fwd_out",
        f"add rule {t} breaker_in iifname vmap @brk_in",
        f"add rule {t} breaker_out oifname vmap @brk_out",
        f"add rule {t} breaker_fwd iifname vmap @quar_src",
        f"add rule {t} breaker_fwd oifname vmap @quar_dst",
        f"add rule {t} breaker_in iifname vmap @quar_src",
        f"add rule {t} breaker_out oifname vmap @quar_dst",
        # Count every packet of a flow already judged a violation: the bytes that left.
        f"add rule {t} watch_fwd ct mark and {mark} == {mark} iifname vmap @run_vc_out",
        f"add rule {t} watch_fwd ct mark and {mark} == {mark} oifname vmap @run_vc_in",
        f"add rule {t} watch_fwd ct state != new accept",
        f"add rule {t} watch_fwd iifname vmap @run_out",
        f"add rule {t} watch_fwd oifname vmap @run_in",
        f"add rule {t} watch_in ct state != new accept",
        f"add rule {t} watch_in iifname vmap @run_host",
    ]
    return "\n".join(lines) + "\n"


def _log(group: int, prefix: str) -> str:
    return f'log prefix "{prefix}" group {group} snaplen 128 queue-threshold 1'


def _violation(idx: int, code: str) -> str:
    mark = f"0x{VIOLATION_MARK:08x}"
    return (f"ct mark set ct mark or {mark} counter name \"{counter_name(idx, 'n_viol')}\" "
            f"{_log(NFLOG_VIOLATION, f'tm:{idx}:v:{code}')} return")


def _allow(idx: int, g: GroupSpec) -> str:
    counter = f'counter name "{counter_name(idx, "n_" + g.cls)}"'
    if g.record:
        return f"{_log(NFLOG_RECORD, f'tm:{idx}:r:{CLASS_CODE[g.cls]}')} {counter} return"
    return f"{counter} return"


def _dst_rules(idx: int, g: GroupSpec, fam: int, setref: str, action: str, src: str = "") -> list[str]:
    ip = "ip" if fam == 4 else "ip6"
    icmp = "icmp" if fam == 4 else "icmpv6"
    base = f"{src}{ip} daddr @{setref}"
    if g.any_proto:
        return [f"{base} {action}"]
    rules = []
    if g.tcp:
        rules.append(f"{base} meta l4proto tcp th dport @{set_name(idx, g.key, 'tcp')} {action}")
    if g.udp:
        rules.append(f"{base} meta l4proto udp th dport @{set_name(idx, g.key, 'udp')} {action}")
    if g.icmp:
        rules.append(f"{base} meta l4proto {icmp} {action}")
    return rules


def _group_sets(idx: int, g: GroupSpec, fam: int) -> list[str]:
    sets = [set_name(idx, g.key, f"s{fam}")]
    if g.domains:
        sets.append(set_name(idx, g.key, f"l{fam}"))
    return sets


def run_objects(spec: RunSpec) -> tuple[list[str], list[str], list[str]]:
    """Names of the sets, chains and counters a run owns."""
    i = spec.idx
    sets = [f"r{i}_src4", f"r{i}_src6", f"r{i}_wk4", f"r{i}_wk6", f"r{i}_q4", f"r{i}_q6"]
    for g in spec.groups:
        for fam in (4, 6):
            sets += _group_sets(i, g, fam)
        if g.tcp:
            sets.append(set_name(i, g.key, "tcp"))
        if g.udp:
            sets.append(set_name(i, g.key, "udp"))
    chains = [f"r{i}_out", f"r{i}_in", f"r{i}_host", f"r{i}_vc_out", f"r{i}_vc_in", f"b{i}",
              *(f"r{i}_{c}" for c in QUARANTINE_MAPS.values())]
    counters = [counter_name(i, c) for c in COUNTERS]
    return sets, chains, counters


def _ip(fam: int) -> str:
    return "ip" if fam == 4 else "ip6"


def _set_lines(name: str, typ: str, interval: bool, elems, flush: bool = True) -> list[str]:
    t = FAMILY_TABLE
    flags = " flags interval; auto-merge;" if interval else ""
    out = [f"add set {t} {name} {{ type {typ};{flags} }}"]
    if flush:
        out.append(f"flush set {t} {name}")
    if elems:
        out.append(f"add element {t} {name} {{ {', '.join(elems)} }}")
    return out


def _render_sets(spec: RunSpec) -> list[str]:
    """Static sets are flushed and refilled; learned sets (the forwarder's) are kept."""
    i = spec.idx
    out = []
    for name, typ, elems in ((f"r{i}_src4", "ipv4_addr", spec.sources4), (f"r{i}_src6", "ipv6_addr", spec.sources6),
                             (f"r{i}_wk4", "ipv4_addr", spec.workers4), (f"r{i}_wk6", "ipv6_addr", spec.workers6),
                             (f"r{i}_q4", "ipv4_addr", spec.quarantined4),
                             (f"r{i}_q6", "ipv6_addr", spec.quarantined6)):
        out += _set_lines(name, typ, False, elems)
    for g in spec.groups:
        out += _set_lines(set_name(i, g.key, "s4"), "ipv4_addr", True, g.v4)
        out += _set_lines(set_name(i, g.key, "s6"), "ipv6_addr", True, g.v6)
        if g.domains:
            out += _set_lines(set_name(i, g.key, "l4"), "ipv4_addr", False, (), flush=False)
            out += _set_lines(set_name(i, g.key, "l6"), "ipv6_addr", False, (), flush=False)
        for proto, ranges in (("tcp", g.tcp), ("udp", g.udp)):
            if ranges:
                out += _set_lines(set_name(i, g.key, proto), "inet_service", True,
                                  [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges])
    return out


def _allow_rules(i: int, g: GroupSpec) -> list[str]:
    """Checks 6 to 9, fetch and chatter. A role-bound group (dependencies) allows its own
    roles and judges every other source a violation of its check."""
    out = []
    for fam in (4, 6):
        for s in _group_sets(i, g, fam):
            if g.roles is None:
                out += _dst_rules(i, g, fam, s, _allow(i, g))
                continue
            out += _dst_rules(i, g, fam, s, _allow(i, g), src=f"{_ip(fam)} saddr @r{i}_wk{fam} ")
            out += _dst_rules(i, g, fam, s, _violation(i, g.check))
    return out


def _render_out(spec: RunSpec, by_cls: dict[str, list[GroupSpec]]) -> list[str]:
    """Outbound: the evaluation order, ending in check 10."""
    i = spec.idx
    rules = [f'oifname "{spec.bridge}" return']           # traffic between containers of the run
    if spec.strict_sources:
        rules += [f"ip saddr != @r{i}_src4 {_violation(i, '2')}", f"ip6 saddr != @r{i}_src6 {_violation(i, '2')}"]
    for g in by_cls.get("exclude", []):                   # check 4
        rules += [f"{_ip(fam)} daddr @{s} {_violation(i, '4')}" for fam in (4, 6) for s in _group_sets(i, g, fam)]
    ack = by_cls.get("ack", [])
    for g in by_cls.get("deny", []):                      # check 5
        for fam in (4, 6):
            not_ack = "".join(f"{_ip(fam)} daddr != @{s} " for a in ack for s in _group_sets(i, a, fam))
            rules += [f"{_ip(fam)} daddr @{s} {not_ack}{_violation(i, '5')}" for s in _group_sets(i, g, fam)]
    for g in spec.groups:                                 # checks 6 to 9, fetch, chatter
        if g.cls in ALLOW_CLASSES:
            rules += _allow_rules(i, g)
    # DNS that bypassed the forwarder, to the host's own resolvers: recorded as a soft
    # signal instead of tripping, because Docker's resolver uses these by default.
    rs = f'{_log(NFLOG_RECORD, f"tm:{i}:rs")} counter name "{counter_name(i, "n_resolver")}" return'
    for fam, resolvers in ((4, spec.resolvers4), (6, spec.resolvers6)):
        if resolvers:
            rules.append(f"{_ip(fam)} daddr {{ {', '.join(resolvers)} }} meta l4proto {{ tcp, udp }} th dport 53 {rs}")
    rules.append(_violation(i, "10"))                     # check 10: on no list
    return rules


def _render_in(spec: RunSpec, scope: list[GroupSpec]) -> list[str]:
    """Inbound: callbacks reach listeners from any source; unknown sources are recorded."""
    i = spec.idx
    cb = f"counter name \"{counter_name(i, 'n_cb_scope')}\" return"
    return ([f'iifname "{spec.bridge}" return']
            + [f"{_ip(fam)} saddr @{s} {cb}" for g in scope for fam in (4, 6) for s in _group_sets(i, g, fam)]
            + [f"limit rate 20/second burst 40 packets {_log(NFLOG_RECORD, f'tm:{i}:cb')}",
               f"counter name \"{counter_name(i, 'n_cb_other')}\" return"])


def _render_host(spec: RunSpec, scope: list[GroupSpec]) -> list[str]:
    """The host itself, reached from the run network: only DNS to the forwarder is expected."""
    i = spec.idx
    rules = ["meta pkttype != host return",
             f"meta l4proto {{ tcp, udp }} th dport 53 counter name \"{counter_name(i, 'n_dns')}\" return",
             "meta l4proto { icmp, icmpv6 } return"]
    for g in scope:
        for fam in (4, 6):
            for s in _group_sets(i, g, fam):
                rules += _dst_rules(i, g, fam, s, _allow(i, g))
    return rules + [_violation(i, "h")]


def _render_small_chains(i: int) -> list[tuple[str, str]]:
    """The violation byte counters, the breaker's drop chain, and the quarantine chains."""
    qblk = f"counter name \"{counter_name(i, 'qblk')}\" drop"
    return [(f"r{i}_vc_out", f"counter name \"{counter_name(i, 'vb_out')}\" return"),
            (f"r{i}_vc_in", f"counter name \"{counter_name(i, 'vb_in')}\" return"),
            (f"b{i}", f"limit rate 20/second burst 40 packets {_log(NFLOG_BREAKER, f'tm:{i}:b')}"),
            (f"b{i}", f"counter name \"{counter_name(i, 'blk')}\" drop")] + [
        (f"r{i}_{direction}", f"{ip} {addr} @r{i}_q{fam} {qblk}")
        for direction, addr in (("qsrc", "saddr"), ("qdst", "daddr")) for fam, ip in ((4, "ip"), (6, "ip6"))]


def render_run(spec: RunSpec, existing_sets: set[str] | frozenset[str] = frozenset()) -> str:
    """Create or update one run in place.

    Static sets and chains are flushed and refilled in the same transaction. Learned
    sets (filled by the DNS forwarder) and counters are kept, so a widened policy does
    not forget names already resolved or reset the counts. Sets of groups that left
    the policy are deleted at the end, after no rule refers to them any more.
    """
    t, i = FAMILY_TABLE, spec.idx
    sets, chains, counters = run_objects(spec)
    out = _render_sets(spec)
    out += [f"add counter {t} {c}" for c in counters]
    for c in chains:
        out += [f"add chain {t} {c}", f"flush chain {t} {c}"]
    by_cls: dict[str, list[GroupSpec]] = {}
    for g in spec.groups:
        by_cls.setdefault(g.cls, []).append(g)
    scope = by_cls.get("scope", [])
    for chain, rules in ((f"r{i}_out", _render_out(spec, by_cls)), (f"r{i}_in", _render_in(spec, scope)),
                         (f"r{i}_host", _render_host(spec, scope))):
        out += [f"add rule {t} {chain} {r}" for r in rules]
    out += [f"add rule {t} {chain} {r}" for chain, r in _render_small_chains(i)]
    br = f'"{spec.bridge}"'
    for m, c in (("run_out", f"r{i}_out"), ("run_in", f"r{i}_in"), ("run_host", f"r{i}_host"),
                 ("run_vc_out", f"r{i}_vc_out"), ("run_vc_in", f"r{i}_vc_in"),
                 *((m, f"r{i}_{c}") for m, c in QUARANTINE_MAPS.items())):
        out.append(f"add element {t} {m} {{ {br} : jump {c} }}")
    out += [f"delete set {t} {stale}" for stale in sorted(set(existing_sets) - set(sets))
            if stale.startswith(run_prefix(i))]
    return "\n".join(out) + "\n"


BREAKER_MAPS = ("brk_fwd_in", "brk_fwd_out", "brk_in", "brk_out")
_OBJ_IDX = re.compile(r"^(?:r(\d+)_|b(\d+)$)")


def object_idx(name: str) -> int | None:
    """The run index a table object belongs to (r<N>_..., b<N>), or None."""
    m = _OBJ_IDX.match(name or "")
    return int(m.group(1) or m.group(2)) if m else None


def render_purge(objects: dict, keep: set[int]) -> str:
    """Remove every run object whose index is not in ``keep``.

    The kernel table outlives the watcher's container. Without this, a watcher that
    starts fresh (a new volume, no saved runs) would hand out run index 1 again and
    silently inherit another run's counters, sets and breaker."""
    t = FAMILY_TABLE
    stale = lambda name: object_idx(name) is not None and object_idx(name) not in keep
    out = []
    for m, elems in sorted(objects.get("maps", {}).items()):
        for key, target in sorted(elems.items()):
            if target and stale(target) and IFNAME_RE.match(key):
                out.append(f'delete element {t} {m} {{ "{key}" }}')
    chains = sorted(c for c in objects.get("chains", ()) if stale(c))
    out += [f"flush chain {t} {c}" for c in chains] + [f"delete chain {t} {c}" for c in chains]
    out += [f"delete set {t} {s}" for s in sorted(objects.get("sets", ())) if stale(s)]
    out += [f"delete counter {t} {c}" for c in sorted(objects.get("counters", ())) if stale(c)]
    return "\n".join(out) + "\n" if out else ""


def render_breaker(idx: int, bridge: str, closed: bool) -> str:
    """Close: the bridge jumps to the run's drop chain at every hook. Open: remove that."""
    if not IFNAME_RE.match(bridge):
        raise SpecError("bad bridge interface name")
    t = FAMILY_TABLE
    if closed:
        return "\n".join(f'add element {t} {m} {{ "{bridge}" : jump b{idx} }}' for m in BREAKER_MAPS) + "\n"
    return "\n".join(f'delete element {t} {m} {{ "{bridge}" }}' for m in BREAKER_MAPS) + "\n"


def render_remove(spec_idx: int, bridge: str, sets: list[str], chains: list[str], counters: list[str],
                  breaker_closed: bool) -> str:
    """Remove a run's objects. Used after the seal; the seal closes the breaker first."""
    t = FAMILY_TABLE
    out = [f'delete element {t} {m} {{ "{bridge}" }}'
           for m in ("run_out", "run_in", "run_host", "run_vc_out", "run_vc_in", *QUARANTINE_MAPS)]
    if breaker_closed:
        out.append(render_breaker(spec_idx, bridge, closed=False).strip())
    out += [f"flush chain {t} {c}" for c in chains]
    out += [f"delete chain {t} {c}" for c in chains]
    out += [f"delete set {t} {s}" for s in sets]
    out += [f"delete counter {t} {c}" for c in counters]
    return "\n".join(out) + "\n"
