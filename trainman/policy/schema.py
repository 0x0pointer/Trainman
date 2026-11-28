"""Typed form of the engagement policy (design: 'Engagement policy', version 3)."""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import ipaddress
import re

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address

PROFILES = ("observe", "enforce")
MODES = ("enforce", "monitor")
ON_VIOLATION = ("pause", "flag")
# Roles a source container can have. Only 'worker' and 'browser' may reach dependencies.
SOURCE_ROLES = ("worker", "browser", "scanner", "kali", "metasploit", "mobsf", "zap", "other")
DEPENDENCY_ROLES = ("worker", "browser")

THRESHOLD_NAMES = (
    "upload_mb_per_destination",
    "unexplained_flows_per_min",
    "dns_out_of_policy_names",
    "dns_names_per_domain_per_min",
    "capture_loss_percent",
)
DEFAULT_THRESHOLDS: dict[str, tuple[float | None, float | None]] = {
    "upload_mb_per_destination": (50, None),
    "unexplained_flows_per_min": (1, 20),
    "dns_out_of_policy_names": (1, 25),
    "dns_names_per_domain_per_min": (100, 1000),
    "capture_loss_percent": (0.1, 2),
}

_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
NAME_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")


class PolicyError(ValueError):
    """A policy that cannot be loaded. ``path`` points at the offending field."""

    def __init__(self, path: str, msg: str):
        super().__init__(f"{path}: {msg}")
        self.path = path
        self.msg = msg


@dc.dataclass(frozen=True)
class HostPattern:
    """One entry of a host list.

    kind:
      exact    -- one DNS name
      wildcard -- '*.example.com': every name below example.com, not example.com itself
      suffix   -- 'example.com' and every name below it (used for OOB provider roots)
      network  -- an address or CIDR
    """

    raw: str
    kind: str
    name: str | None = None
    network: IPNet | None = None

    @classmethod
    def parse(cls, raw: object, path: str, *, suffix: bool = False) -> "HostPattern":
        if not isinstance(raw, str) or not raw.strip():
            raise PolicyError(path, "expected a host name, '*.domain', an address or a CIDR")
        text = raw.strip()
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            net = None
        if net is not None:
            return cls(raw=text, kind="network", network=net)
        name = text.lower().rstrip(".")
        kind = "suffix" if suffix else "exact"
        if name.startswith("*."):
            name = name[2:]
            kind = "wildcard"
        if "*" in name or not NAME_RE.match(name):
            raise PolicyError(path, f"'{text}' is not a valid host name pattern")
        return cls(raw=text, kind=kind, name=name)

    def matches_name(self, name: str) -> bool:
        if self.name is None:
            return False
        n = name.lower().rstrip(".")
        if self.kind == "exact":
            return n == self.name
        if self.kind == "wildcard":
            return n.endswith("." + self.name)
        return n == self.name or n.endswith("." + self.name)  # suffix

    def matches_addr(self, addr: IPAddr | None) -> bool:
        return (
            addr is not None
            and self.network is not None
            and addr.version == self.network.version
            and addr in self.network
        )

    @property
    def learn_domain(self) -> str | None:
        """Domain whose subtree the DNS forwarder learns into the address sets.

        The forwarder matches a domain and everything below it, so an exact name also
        learns its subdomains and a wildcard also learns its bare domain. The control
        daemon re-judges every DNS answer with exact semantics and flags the difference.
        """
        return self.name


@dc.dataclass(frozen=True)
class PortSet:
    """Merged, sorted port ranges. An empty tuple matches nothing."""

    ranges: tuple[tuple[int, int], ...]

    @classmethod
    def parse(cls, raw: object, path: str) -> "PortSet":
        items: list[object]
        if isinstance(raw, bool):
            raise PolicyError(path, "expected ports")
        if isinstance(raw, int):
            items = [raw]
        elif isinstance(raw, str):
            items = [p for p in raw.replace(" ", "").split(",") if p]
        elif isinstance(raw, (list, tuple)):
            items = list(raw)
        else:
            raise PolicyError(path, "expected a port, a list of ports or a string like '1-1024,8080'")
        ranges: list[tuple[int, int]] = []
        for i, item in enumerate(items):
            lo, hi = cls._one(item, f"{path}[{i}]")
            ranges.append((lo, hi))
        if not ranges:
            raise PolicyError(path, "empty port list")
        return cls(tuple(_merge(ranges)))

    @staticmethod
    def _one(item: object, path: str) -> tuple[int, int]:
        if isinstance(item, bool):
            raise PolicyError(path, "not a port")
        if isinstance(item, int):
            lo = hi = item
        elif isinstance(item, str) and "-" in item:
            a, _, b = item.partition("-")
            if not (a.isdigit() and b.isdigit()):
                raise PolicyError(path, f"'{item}' is not a port range")
            lo, hi = int(a), int(b)
        elif isinstance(item, str) and item.isdigit():
            lo = hi = int(item)
        else:
            raise PolicyError(path, f"'{item}' is not a port")
        if not (1 <= lo <= hi <= 65535):
            raise PolicyError(path, f"port range {lo}-{hi} is outside 1-65535")
        return lo, hi

    def contains(self, port: int | None) -> bool:
        return port is not None and any(lo <= port <= hi for lo, hi in self.ranges)

    def is_all(self) -> bool:
        return self.ranges == ((1, 65535),)

    def to_list(self) -> list[str]:
        return [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in self.ranges]


ALL_PORTS = PortSet(((1, 65535),))


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


@dc.dataclass(frozen=True)
class Endpoint:
    """A destination on one of the allow lists: dependency, infrastructure, fetch source,
    phase source or known chatter. ``ports`` None means any port and protocol."""

    pattern: HostPattern
    ports: PortSet | None
    label: str
    name: str | None = None
    third_party: bool = False

    def matches(self, addr: IPAddr | None, names: frozenset[str], proto: str, port: int | None) -> bool:
        hit = self.pattern.matches_addr(addr) or any(self.pattern.matches_name(n) for n in names)
        if not hit:
            return False
        if self.ports is None or proto == "dns":
            return True
        return proto in ("tcp", "udp") and self.ports.contains(port)


@dc.dataclass(frozen=True)
class Window:
    start: dt.datetime
    end: dt.datetime

    def contains(self, ts: dt.datetime) -> bool:
        return self.start <= ts < self.end


@dc.dataclass(frozen=True)
class Scope:
    hosts: tuple[HostPattern, ...]
    cidrs: tuple[HostPattern, ...]
    tcp: PortSet
    udp: PortSet
    pivot: tuple[IPNet, ...]
    acknowledge_deny: tuple[HostPattern, ...]


@dc.dataclass(frozen=True)
class Exclude:
    hosts: tuple[HostPattern, ...]
    cidrs: tuple[HostPattern, ...]
    urls: tuple[str, ...]


@dc.dataclass(frozen=True)
class Oob:
    mode: str
    server: HostPattern | None
    suffixes: tuple[HostPattern, ...]
    third_party: bool


@dc.dataclass(frozen=True)
class Phase:
    name: str
    until: dt.datetime
    pack: str | None
    hosts: tuple[HostPattern, ...]


@dc.dataclass(frozen=True)
class ExceptionLane:
    enabled: bool
    techniques: tuple[str, ...]


@dc.dataclass(frozen=True)
class ObserveConfig:
    on_violation: str
    chatter: str | tuple[HostPattern, ...]   # a named list ('default', 'none') or explicit hosts
    thresholds: dict[str, tuple[float | None, float | None]]
    # Every source on the run network must be a container agent-smith registered.
    strict_sources: bool


@dc.dataclass(frozen=True)
class Defaults:
    inspect: tuple[str, ...]
    rate_limit: float | None
    deny_countries: tuple[str, ...]
    deny_feeds: tuple[str, ...]
    auto_pause: int | None


@dc.dataclass(frozen=True)
class Policy:
    version: int
    engagement: str
    profile: str
    mode: str
    window: Window
    scope: Scope
    exclude: Exclude
    dependencies: tuple[Endpoint, ...]
    infrastructure: tuple[Endpoint, ...]
    oob: Oob
    fetch_sources: tuple[Endpoint, ...]
    phases: tuple[Phase, ...]
    listeners: tuple[int, ...]
    exception_lane: ExceptionLane
    observe: ObserveConfig
    defaults: Defaults
    canonical: dict = dc.field(compare=False, repr=False)
