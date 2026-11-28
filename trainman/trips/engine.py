"""Trip logic for the Observe profile (design: FR-45, FR-46; 'Trip logic' component).

Hard violations need no threshold: the first flow trips (or flags, when the policy says
``on_violation: flag``). That decision is deterministic and is applied by the watcher
itself. This module handles the soft signals, each judged against two levels from the
policy: flag at the first, pause at the second. Plain counters, no model.
"""
from __future__ import annotations

import collections
import dataclasses as dc
import datetime as dt

WINDOW = dt.timedelta(minutes=1)


@dc.dataclass(frozen=True)
class Signal:
    name: str           # threshold name, e.g. dns_out_of_policy_names
    level: str          # flag | pause
    value: float
    key: str            # what the value is about: a domain, a destination, 'run'
    detail: str


def registrable_domain(name: str) -> str:
    """Approximation without a public-suffix list: the last two labels, or three when the
    second-to-last label is a common second-level suffix such as co.uk."""
    labels = name.lower().rstrip(".").split(".")
    if len(labels) >= 3 and labels[-2] in {"co", "com", "net", "org", "gov", "ac", "edu"} and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class SoftSignals:
    def __init__(self, thresholds: dict[str, tuple[float | None, float | None]]):
        self.t = thresholds
        self._fired: dict[tuple[str, str], str] = {}
        self._oop_names: set[str] = set()
        self._per_domain: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self._unexplained: collections.deque = collections.deque()
        self._upload: dict[str, float] = collections.defaultdict(float)

    def _judge(self, name: str, key: str, value: float, detail: str) -> list[Signal]:
        flag, pause = self.t.get(name, (None, None))
        level = None
        if pause is not None and value >= pause:
            level = "pause"
        elif flag is not None and value >= flag:
            level = "flag"
        prev = self._fired.get((name, key))
        if level is None:
            self._fired.pop((name, key), None)     # re-arm once the value falls back
            return []
        if prev == level or (prev == "pause" and level == "flag"):
            return []
        self._fired[(name, key)] = level
        return [Signal(name, level, value, key, detail)]

    def dns_query(self, ts: dt.datetime, name: str, in_policy: bool) -> list[Signal]:
        out: list[Signal] = []
        if not in_policy:
            self._oop_names.add(name)
            out += self._judge("dns_out_of_policy_names", "run", len(self._oop_names),
                               f"{len(self._oop_names)} distinct names outside the policy, latest {name}")
        domain = registrable_domain(name)
        q = self._per_domain[domain]
        q.append((ts, name))
        while q and ts - q[0][0] > WINDOW:
            q.popleft()
        distinct = len({n for _, n in q})
        out += self._judge("dns_names_per_domain_per_min", domain, distinct,
                           f"{distinct} distinct names under {domain} in one minute")
        return out

    def unexplained_flow(self, ts: dt.datetime) -> list[Signal]:
        self._unexplained.append(ts)
        while self._unexplained and ts - self._unexplained[0] > WINDOW:
            self._unexplained.popleft()
        n = len(self._unexplained)
        return self._judge("unexplained_flows_per_min", "run", n, f"{n} flows in one minute that no tool call explains")

    def upload(self, destination: str, nbytes: int) -> list[Signal]:
        self._upload[destination] += nbytes / 1_000_000
        mb = self._upload[destination]
        return self._judge("upload_mb_per_destination", destination, mb, f"{mb:.1f} MB sent to {destination}")

    def capture_loss(self, percent: float) -> list[Signal]:
        return self._judge("capture_loss_percent", "run", percent, f"capture loss {percent:.2f}%")
