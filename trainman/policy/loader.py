"""Load an engagement policy from YAML or a dict, validate it, and give it a stable hash.

The hash is taken over the normalised policy, not over the YAML text, so formatting and
comments do not change it. The profile is part of the normalised policy (FR-41), so the
profile cannot change without a new approval.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
from typing import Any

import yaml

from .schema import (
    DEFAULT_THRESHOLDS,
    MODES,
    ON_VIOLATION,
    PROFILES,
    THRESHOLD_NAMES,
    ALL_PORTS,
    Defaults,
    Endpoint,
    ExceptionLane,
    Exclude,
    HostPattern,
    ObserveConfig,
    Oob,
    Phase,
    Policy,
    PolicyError,
    PortSet,
    Scope,
    Window,
)

SUPPORTED_VERSIONS = (2, 3)
DEFAULT_OOB_SUFFIXES = ("oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me")
_TOP_KEYS = {
    "version", "engagement", "profile", "mode", "window", "scope", "exclude", "dependencies",
    "infrastructure", "oob", "fetch", "phases", "listeners", "exception_lane", "observe", "defaults",
}


def load_policy(source: str | bytes | dict) -> Policy:
    """Parse YAML text or an already-parsed mapping into a validated Policy."""
    if isinstance(source, (str, bytes)):
        try:
            data = yaml.safe_load(source)
        except yaml.YAMLError as exc:
            raise PolicyError("$", f"not valid YAML: {exc}") from None
    else:
        data = source
    if not isinstance(data, dict):
        raise PolicyError("$", "the policy must be a mapping")
    return _Parser(data).parse()


def canonical_json(policy: Policy) -> bytes:
    return json.dumps(policy.canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def policy_hash(policy: Policy) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(policy)).hexdigest()


class _Parser:
    def __init__(self, data: dict):
        self.d = data

    def parse(self) -> Policy:
        d = self.d
        unknown = sorted(set(d) - _TOP_KEYS)
        if unknown:
            raise PolicyError(unknown[0], "unknown field")
        version = d.get("version")
        if version not in SUPPORTED_VERSIONS:
            raise PolicyError("version", f"expected one of {SUPPORTED_VERSIONS}")
        engagement = d.get("engagement")
        if not isinstance(engagement, str) or not engagement.strip():
            raise PolicyError("engagement", "required")
        profile = d.get("profile", "observe")
        if profile not in PROFILES:
            raise PolicyError("profile", f"expected one of {PROFILES}")
        mode = d.get("mode", "enforce")
        if mode not in MODES:
            raise PolicyError("mode", f"expected one of {MODES}")

        window = self._window(d.get("window"))
        scope = self._scope(d.get("scope"))
        exclude = self._exclude(d.get("exclude") or {})
        dependencies = tuple(
            self._endpoint(e, f"dependencies[{i}]") for i, e in enumerate(_list(d.get("dependencies"), "dependencies"))
        )
        infrastructure = tuple(
            self._endpoint(e, f"infrastructure[{i}]", named=True)
            for i, e in enumerate(_list(d.get("infrastructure"), "infrastructure"))
        )
        oob = self._oob(d.get("oob"))
        fetch_raw = d.get("fetch") or {}
        if not isinstance(fetch_raw, dict):
            raise PolicyError("fetch", "expected a mapping with 'sources'")
        fetch_sources = tuple(
            Endpoint(HostPattern.parse(h, f"fetch.sources[{i}]", suffix=True), PortSet(((80, 80), (443, 443))),
                     label=f"fetch.sources[{i}]")
            for i, h in enumerate(_list(fetch_raw.get("sources"), "fetch.sources"))
        )
        phases = self._phases(d.get("phases") or {})
        listeners = tuple(_port(p, f"listeners[{i}]") for i, p in enumerate(_list(d.get("listeners"), "listeners")))
        exception_lane = self._exception_lane(d.get("exception_lane") or {})
        observe = self._observe(d.get("observe") or {})
        defaults = self._defaults(d.get("defaults") or {})

        canonical: dict[str, Any] = {
            "version": version,
            "engagement": engagement.strip(),
            "profile": profile,
            "mode": mode,
            "window": {"start": _iso(window.start), "end": _iso(window.end)},
            "scope": {
                "hosts": [h.raw for h in scope.hosts],
                "cidrs": [str(h.network) for h in scope.cidrs],
                "ports": {"tcp": scope.tcp.to_list(), "udp": scope.udp.to_list()},
                "pivot": [str(n) for n in scope.pivot],
                "acknowledge_deny": [h.raw for h in scope.acknowledge_deny],
            },
            "exclude": {
                "hosts": [h.raw for h in exclude.hosts],
                "cidrs": [str(h.network) for h in exclude.cidrs],
                "urls": list(exclude.urls),
            },
            "dependencies": [_endpoint_dict(e) for e in dependencies],
            "infrastructure": [_endpoint_dict(e) for e in infrastructure],
            "oob": {
                "mode": oob.mode,
                "server_url": oob.server.raw if oob.server else None,
                "suffixes": [s.raw for s in oob.suffixes],
                "third_party": oob.third_party,
            },
            "fetch": {"sources": [e.pattern.raw for e in fetch_sources]},
            "phases": {
                p.name: {"until": _iso(p.until), "pack": p.pack, "hosts": [h.raw for h in p.hosts]} for p in phases
            },
            "listeners": list(listeners),
            "exception_lane": {"enabled": exception_lane.enabled, "techniques": list(exception_lane.techniques)},
            "observe": {
                "on_violation": observe.on_violation,
                "chatter": observe.chatter if isinstance(observe.chatter, str) else [h.raw for h in observe.chatter],
                "thresholds": {k: {"flag": v[0], "pause": v[1]} for k, v in sorted(observe.thresholds.items())},
                "strict_sources": observe.strict_sources,
            },
            "defaults": {
                "inspect": list(defaults.inspect),
                "rate_limit": defaults.rate_limit,
                "deny_countries": list(defaults.deny_countries),
                "deny_feeds": list(defaults.deny_feeds),
                "auto_pause": defaults.auto_pause,
            },
        }
        return Policy(
            version=version,
            engagement=engagement.strip(),
            profile=profile,
            mode=mode,
            window=window,
            scope=scope,
            exclude=exclude,
            dependencies=dependencies,
            infrastructure=infrastructure,
            oob=oob,
            fetch_sources=fetch_sources,
            phases=phases,
            listeners=listeners,
            exception_lane=exception_lane,
            observe=observe,
            defaults=defaults,
            canonical=canonical,
        )

    # -- sections -----------------------------------------------------------------
    def _window(self, raw: object) -> Window:
        if not isinstance(raw, dict):
            raise PolicyError("window", "required: a mapping with 'start' and 'end'")
        start = _datetime(raw.get("start"), "window.start")
        end = _datetime(raw.get("end"), "window.end")
        if end <= start:
            raise PolicyError("window.end", "must be after window.start")
        return Window(start, end)

    def _scope(self, raw: object) -> Scope:
        if not isinstance(raw, dict):
            raise PolicyError("scope", "required")
        hosts, cidrs = [], []
        for i, h in enumerate(_list(raw.get("hosts"), "scope.hosts")):
            p = HostPattern.parse(h, f"scope.hosts[{i}]")
            # An address in the hosts list is accepted and treated as a CIDR entry.
            (cidrs if p.kind == "network" else hosts).append(p)
        for i, c in enumerate(_list(raw.get("cidrs"), "scope.cidrs")):
            p = HostPattern.parse(c, f"scope.cidrs[{i}]")
            if p.kind != "network":
                raise PolicyError(f"scope.cidrs[{i}]", "expected an address or CIDR")
            cidrs.append(p)
        if not hosts and not cidrs:
            raise PolicyError("scope", "needs at least one host or CIDR")
        ports = raw.get("ports") or {}
        if not isinstance(ports, dict):
            raise PolicyError("scope.ports", "expected {tcp: ..., udp: ...}")
        tcp = PortSet.parse(ports["tcp"], "scope.ports.tcp") if "tcp" in ports else ALL_PORTS
        udp = PortSet.parse(ports["udp"], "scope.ports.udp") if "udp" in ports else ALL_PORTS
        pivot = tuple(_network(n, f"scope.pivot[{i}]") for i, n in enumerate(_list(raw.get("pivot"), "scope.pivot")))
        ack = tuple(
            HostPattern.parse(h, f"scope.acknowledge_deny[{i}]")
            for i, h in enumerate(_list(raw.get("acknowledge_deny"), "scope.acknowledge_deny"))
        )
        return Scope(tuple(hosts), tuple(cidrs), tcp, udp, pivot, ack)

    def _exclude(self, raw: object) -> Exclude:
        if not isinstance(raw, dict):
            raise PolicyError("exclude", "expected a mapping")
        hosts, cidrs = [], []
        for i, h in enumerate(_list(raw.get("hosts"), "exclude.hosts")):
            p = HostPattern.parse(h, f"exclude.hosts[{i}]")
            (cidrs if p.kind == "network" else hosts).append(p)
        for i, c in enumerate(_list(raw.get("cidrs"), "exclude.cidrs")):
            p = HostPattern.parse(c, f"exclude.cidrs[{i}]")
            if p.kind != "network":
                raise PolicyError(f"exclude.cidrs[{i}]", "expected an address or CIDR")
            cidrs.append(p)
        urls = tuple(str(u) for u in _list(raw.get("urls"), "exclude.urls"))
        return Exclude(tuple(hosts), tuple(cidrs), urls)

    def _endpoint(self, raw: object, path: str, *, named: bool = False) -> Endpoint:
        if isinstance(raw, str):
            raw = {"host": raw}
        if not isinstance(raw, dict):
            raise PolicyError(path, "expected {host: ..., ports: [...]}")
        pattern = HostPattern.parse(raw.get("host"), f"{path}.host")
        ports = PortSet.parse(raw["ports"], f"{path}.ports") if raw.get("ports") is not None else None
        name = raw.get("name")
        if named and name is not None and not isinstance(name, str):
            raise PolicyError(f"{path}.name", "expected a string")
        return Endpoint(pattern, ports, label=path, name=name, third_party=bool(raw.get("third_party", False)))

    def _oob(self, raw: object) -> Oob:
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise PolicyError("oob", "expected a mapping")
        mode = raw.get("mode", "interactsh")
        if mode not in ("interactsh", "http"):
            raise PolicyError("oob.mode", "expected 'interactsh' or 'http'")
        server = None
        if raw.get("server_url"):
            text = str(raw["server_url"]).strip()
            for scheme in ("https://", "http://"):
                if text.startswith(scheme):
                    text = text[len(scheme):]
            text = text.split("/")[0].split(":")[0]
            server = HostPattern.parse(text, "oob.server_url", suffix=True)
        if "suffixes" in raw:
            suffixes = tuple(
                HostPattern.parse(s, f"oob.suffixes[{i}]", suffix=True)
                for i, s in enumerate(_list(raw.get("suffixes"), "oob.suffixes"))
            )
        elif server is not None:
            suffixes = ()
        else:
            suffixes = tuple(HostPattern.parse(s, "oob.suffixes", suffix=True) for s in DEFAULT_OOB_SUFFIXES)
        return Oob(mode, server, suffixes, bool(raw.get("third_party", server is None)))

    def _phases(self, raw: object) -> tuple[Phase, ...]:
        if not isinstance(raw, dict):
            raise PolicyError("phases", "expected a mapping of phase name to settings")
        out = []
        for name, body in raw.items():
            path = f"phases.{name}"
            if not isinstance(body, dict):
                raise PolicyError(path, "expected {until: ..., pack: ...}")
            until = _datetime(body.get("until"), f"{path}.until")
            pack = body.get("pack")
            if pack is not None and not isinstance(pack, str):
                raise PolicyError(f"{path}.pack", "expected a pack name")
            hosts = tuple(
                HostPattern.parse(h, f"{path}.hosts[{i}]", suffix=True)
                for i, h in enumerate(_list(body.get("hosts"), f"{path}.hosts"))
            )
            out.append(Phase(str(name), until, pack, hosts))
        return tuple(out)

    def _exception_lane(self, raw: object) -> ExceptionLane:
        if not isinstance(raw, dict):
            raise PolicyError("exception_lane", "expected a mapping")
        return ExceptionLane(
            bool(raw.get("enabled", False)),
            tuple(str(t) for t in _list(raw.get("techniques"), "exception_lane.techniques")),
        )

    def _observe(self, raw: object) -> ObserveConfig:
        if not isinstance(raw, dict):
            raise PolicyError("observe", "expected a mapping")
        on_violation = raw.get("on_violation", "pause")
        if on_violation not in ON_VIOLATION:
            raise PolicyError("observe.on_violation", f"expected one of {ON_VIOLATION}")
        chatter_raw = raw.get("chatter", "default")
        if isinstance(chatter_raw, str):
            chatter: str | tuple[HostPattern, ...] = chatter_raw
        else:
            chatter = tuple(
                HostPattern.parse(h, f"observe.chatter[{i}]", suffix=True)
                for i, h in enumerate(_list(chatter_raw, "observe.chatter"))
            )
        thresholds = dict(DEFAULT_THRESHOLDS)
        for key, val in (raw.get("thresholds") or {}).items():
            if key not in THRESHOLD_NAMES:
                raise PolicyError(f"observe.thresholds.{key}", "unknown threshold")
            if not isinstance(val, dict):
                raise PolicyError(f"observe.thresholds.{key}", "expected {flag: ..., pause: ...}")
            thresholds[key] = (
                _num(val.get("flag"), f"observe.thresholds.{key}.flag"),
                _num(val.get("pause"), f"observe.thresholds.{key}.pause"),
            )
        return ObserveConfig(on_violation, chatter, thresholds, bool(raw.get("strict_sources", True)))

    def _defaults(self, raw: object) -> Defaults:
        if not isinstance(raw, dict):
            raise PolicyError("defaults", "expected a mapping")
        return Defaults(
            inspect=tuple(str(x) for x in _list(raw.get("inspect", ["http-worker"]), "defaults.inspect")),
            rate_limit=_num(raw.get("rate_limit"), "defaults.rate_limit"),
            deny_countries=tuple(str(c).upper() for c in _list(raw.get("deny_countries"), "defaults.deny_countries")),
            deny_feeds=tuple(str(f) for f in _list(raw.get("deny_feeds"), "defaults.deny_feeds")),
            auto_pause=int(raw["auto_pause"]) if raw.get("auto_pause") is not None else None,
        )


# -- helpers ----------------------------------------------------------------------
def _list(raw: object, path: str) -> list:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PolicyError(path, "expected a list")
    return raw


def _datetime(raw: object, path: str) -> dt.datetime:
    if isinstance(raw, dt.datetime):
        value = raw
    elif isinstance(raw, str):
        try:
            value = dt.datetime.fromisoformat(raw)
        except ValueError:
            raise PolicyError(path, f"'{raw}' is not an ISO 8601 date-time") from None
    else:
        raise PolicyError(path, "expected an ISO 8601 date-time with a time zone")
    if value.tzinfo is None:
        raise PolicyError(path, "needs a time zone, e.g. +01:00 or Z")
    return value.astimezone(dt.timezone.utc)


def _iso(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _network(raw: object, path: str):
    try:
        return ipaddress.ip_network(str(raw), strict=False)
    except ValueError:
        raise PolicyError(path, f"'{raw}' is not an address or CIDR") from None


def _port(raw: object, path: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 65535:
        raise PolicyError(path, "expected a port between 1 and 65535")
    return raw


def _num(raw: object, path: str) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < 0:
        raise PolicyError(path, "expected a non-negative number or null")
    return float(raw)


def _endpoint_dict(e: Endpoint) -> dict:
    return {
        "host": e.pattern.raw,
        "ports": e.ports.to_list() if e.ports else None,
        "name": e.name,
        "third_party": e.third_party,
    }
