"""Maintained lists the policy refers to by name: known tool chatter and phase source packs.

The lists live in ``trainman/data/*.yaml`` so they can be reviewed and updated without
touching code. An unknown list name is an error, never an empty list.
"""
from __future__ import annotations

import functools
from importlib import resources

import yaml

from .schema import Endpoint, HostPattern, Policy, PolicyError, PortSet

_WEB = PortSet(((80, 80), (443, 443)))


@functools.cache
def _data(name: str) -> dict:
    text = resources.files("trainman").joinpath("data", f"{name}.yaml").read_text()
    return yaml.safe_load(text) or {}


def chatter_endpoints(policy: Policy) -> tuple[Endpoint, ...]:
    """Known tool chatter: recorded and reported, never trips (FR-46)."""
    spec = policy.observe.chatter
    if isinstance(spec, tuple):
        return tuple(Endpoint(p, _WEB, label=f"observe.chatter[{i}]") for i, p in enumerate(spec))
    if spec == "none":
        return ()
    lists = _data("chatter").get("lists", {})
    if spec not in lists:
        raise PolicyError("observe.chatter", f"unknown chatter list '{spec}'")
    out = []
    for entry in lists[spec]:
        pattern = HostPattern.parse(entry["host"], "chatter", suffix=True)
        out.append(Endpoint(pattern, _WEB, label=f"chatter:{entry['host']}", name=entry.get("tool")))
    return tuple(out)


def phase_pack_endpoints(pack: str | None, phase: str) -> tuple[Endpoint, ...]:
    if pack is None:
        return ()
    packs = _data("phase_packs").get("packs", {})
    if pack not in packs:
        raise PolicyError(f"phases.{phase}.pack", f"unknown pack '{pack}'")
    return tuple(
        Endpoint(HostPattern.parse(h, f"phases.{phase}.pack", suffix=True), _WEB, label=f"phases.{phase}:{h}")
        for h in packs[pack]
    )
