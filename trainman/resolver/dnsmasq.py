"""The DNS forwarder of the Observe profile: dnsmasq in forward-and-log mode.

One forwarder per run network, listening on the run bridge. It forwards every query to
the resolvers the host uses and never refuses (FR-42). Two things come out of it:

* a log of every query and answer with the asking container's address, which the control
  daemon turns into ``dns`` records and into the name -> address map used for judging;
* the learned-address sets: for policy names, dnsmasq writes each answer into the run's
  nftables set *before* replying, so the flow that follows is judged with the name known.

Rendering lives here; the privileged watcher starts the process. Parsing the log happens
in the unprivileged control daemon, because DNS names are content from the target side.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import ipaddress
import re

from trainman.enforcer.watcher import IFNAME_RE, RunSpec, set_name
from trainman.policy.schema import NAME_RE


def render_config(spec: RunSpec, log_path: str, pid_path: str, upstreams: list[str]) -> str:
    """dnsmasq configuration for one run. Values come from a validated RunSpec."""
    if not IFNAME_RE.match(spec.bridge):
        raise ValueError("bad bridge")
    ups = []
    for u in upstreams:
        ipaddress.ip_address(u)          # raises on anything that is not an address
        ups.append(u)
    lines = [
        f"# Trainman DNS forwarder for {spec.run_id}. Forwards and logs; never refuses.",
        f"interface={spec.bridge}",
        "bind-dynamic",                  # follows the bridge's addresses as they appear
        "except-interface=lo",
        "no-resolv",
        "no-hosts",
        "no-poll",
        "port=53",
        "cache-size=0",                  # every answer passes through, so every answer is learned
        "log-queries=extra",
        f"log-facility={log_path}",
        f"pid-file={pid_path}",
    ]
    lines += [f"server={u}" for u in ups]
    for g in spec.groups:
        if not g.domains:
            continue
        sets = f"4#inet#trainman#{set_name(spec.idx, g.key, 'l4')},6#inet#trainman#{set_name(spec.idx, g.key, 'l6')}"
        for d in g.domains:
            if not NAME_RE.match(d):
                raise ValueError("bad domain")
            lines.append(f"nftset=/{d}/{sets}")
    return "\n".join(lines) + "\n"


def learning_group(groups, name: str):
    """The group whose sets the forwarder writes the answers for ``name`` into, or None.

    This mirrors dnsmasq: the longest listed domain that is ``name`` or a parent of it
    wins, and on a tie (one domain listed twice) the later line wins. dnsmasq matches the
    name that was asked, so an address that arrives behind a CNAME is learned for the
    name in the question, not for the CNAME target."""
    name = name.lower().rstrip(".")
    best, best_len = None, -1
    for g in groups:
        for d in g.domains:
            if (name == d or name.endswith("." + d)) and len(d) >= best_len:
                best, best_len = g, len(d)
    return best


def host_upstreams(resolv_conf: str) -> list[str]:
    out = []
    for line in resolv_conf.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                out.append(str(ipaddress.ip_address(parts[1].split("%")[0])))
            except ValueError:
                continue
    return out


# -- log parsing (control daemon) ------------------------------------------------------

# "Nov 28 12:00:00 dnsmasq[42]: 7 172.30.10.5/53412 query[A] app.acme.example from 172.30.10.5"
_LINE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) dnsmasq\[\d+\]: "
    r"(?P<serial>\d+) (?P<client>[0-9a-fA-F.:]+)/(?P<cport>\d+) (?P<rest>.*)$")
_QUERY = re.compile(r"^query\[(?P<qtype>[A-Z0-9]+)\] (?P<name>\S+) from (?P<client>\S+)$")
_REPLY = re.compile(r"^(?P<kind>reply|cached|config) (?P<name>\S+) is (?P<answer>.+)$")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


@dc.dataclass
class DnsEvent:
    ts: dt.datetime
    serial: int
    client: str
    kind: str                 # query | answer
    name: str
    qtype: str | None = None
    answer: str | None = None # an address, or NXDOMAIN / NODATA / <CNAME> ...

    @property
    def address(self) -> str | None:
        try:
            return str(ipaddress.ip_address(self.answer)) if self.answer else None
        except ValueError:
            return None


def parse_log_line(line: str, now: dt.datetime) -> DnsEvent | None:
    m = _LINE.match(line.strip())
    if not m:
        return None
    month = _MONTHS.get(m["mon"])
    if month is None:
        return None
    hh, mm, ss = (int(x) for x in m["time"].split(":"))
    year = now.year - 1 if (month == 12 and now.month == 1) else now.year
    ts = dt.datetime(year, month, int(m["day"]), hh, mm, ss, tzinfo=dt.timezone.utc)
    rest, serial, client = m["rest"], int(m["serial"]), m["client"]
    q = _QUERY.match(rest)
    if q:
        return DnsEvent(ts, serial, client, "query", q["name"].lower().rstrip("."), qtype=q["qtype"])
    r = _REPLY.match(rest)
    if r:
        return DnsEvent(ts, serial, client, "answer", r["name"].lower().rstrip("."), answer=r["answer"].strip())
    return None
