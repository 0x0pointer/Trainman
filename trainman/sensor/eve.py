"""Suricata's EVE JSON lines, reduced to the few fields Trainman records.

The lines describe target-side traffic, so every string is treated as hostile: names are
normalised and bounded, URLs lose their query values, and anything that does not parse is
skipped. Field names were checked against Suricata 7.0.10's output in the O3 spike.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import ipaddress
import json

from trainman.policy.schema import NAME_RE

MAX_LINE = 1 << 16
KINDS = ("flow", "tls", "http", "ssh", "quic", "alert", "stats")
_TS = "%Y-%m-%dT%H:%M:%S.%f%z"


@dc.dataclass
class EveEvent:
    kind: str
    ts: dt.datetime
    flow_id: int | None = None
    src: str | None = None
    sport: int | None = None
    dst: str | None = None
    dport: int | None = None
    proto: str | None = None
    app_proto: str | None = None
    name: str | None = None            # TLS or QUIC server name, HTTP host; None when absent
    name_invalid: bool = False         # a name was sent but is not a valid DNS name
    detail: dict = dc.field(default_factory=dict)


def parse_ts(s: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(s, _TS)
    except (TypeError, ValueError):
        return None


def _addr(v) -> str | None:
    try:
        return str(ipaddress.ip_address(v))
    except (TypeError, ValueError):
        return None


def _port(v) -> int | None:
    return v if isinstance(v, int) and 0 <= v <= 65535 else None


def _int(v) -> int:
    return v if isinstance(v, int) and v >= 0 else 0


def _text(v, limit: int = 200) -> str | None:
    if not isinstance(v, str):
        return None
    return v[:limit].encode("ascii", "backslashreplace").decode("ascii")


def server_name(raw) -> tuple[str | None, bool]:
    """(name, invalid). An HTTP host loses its port; an address literal is no name."""
    if not isinstance(raw, str) or not raw:
        return None, False
    name = raw.strip().lower()
    if name.startswith("["):                     # [v6]:port
        return None, False
    if name.count(":") == 1:
        name = name.split(":", 1)[0]
    name = name.rstrip(".")
    if _addr(name):
        return None, False
    if len(name) > 253 or not NAME_RE.match(name):
        return _text(raw, 80), True
    return name, False


def mask_query(url: str | None) -> str | None:
    if url is None:
        return None
    path, sep, query = url.partition("?")
    if not sep:
        return path[:512]
    keys = [kv.split("=", 1)[0][:40] for kv in query.split("&") if kv][:20]
    return f"{path[:512]}?" + "&".join(f"{k}=***" for k in keys)


def parse_line(line: bytes | str) -> EveEvent | None:
    if len(line) > MAX_LINE:
        return None
    try:
        e = json.loads(line)
    except ValueError:
        return None
    if not isinstance(e, dict) or e.get("event_type") not in KINDS:
        return None
    ts = parse_ts(e.get("timestamp"))
    if ts is None:
        return None
    kind = e["event_type"]
    if kind == "stats":
        return _stats(e.get("stats"), ts)
    ev = EveEvent(kind, ts, flow_id=e.get("flow_id") if isinstance(e.get("flow_id"), int) else None,
                  src=_addr(e.get("src_ip")), sport=_port(e.get("src_port")), dst=_addr(e.get("dest_ip")),
                  dport=_port(e.get("dest_port")), proto=(_text(e.get("proto"), 10) or "").lower() or None,
                  app_proto=_text(e.get("app_proto"), 20))
    if ev.src is None or ev.dst is None:
        return None
    body = e.get(kind) if isinstance(e.get(kind), dict) else {}
    if kind == "flow":
        ev.detail = {"pkts_out": _int(body.get("pkts_toserver")), "pkts_in": _int(body.get("pkts_toclient")),
                     "bytes_out": _int(body.get("bytes_toserver")), "bytes_in": _int(body.get("bytes_toclient")),
                     "start": body.get("start") if parse_ts(body.get("start")) else e["timestamp"],
                     "end": body.get("end") if parse_ts(body.get("end")) else e["timestamp"],
                     "state": _text(body.get("state"), 20)}
    elif kind in ("tls", "quic"):
        ev.name, ev.name_invalid = server_name(body.get("sni"))
        ev.detail = {"version": _text(body.get("version"), 20)}
    elif kind == "http":
        ev.name, ev.name_invalid = server_name(body.get("hostname"))
        ev.detail = {"method": _text(body.get("http_method"), 16), "url": mask_query(_text(body.get("url"), 2048)),
                     "status": body.get("status") if isinstance(body.get("status"), int) else None,
                     "length": _int(body.get("length")), "user_agent": _text(body.get("http_user_agent"), 120)}
    elif kind == "ssh":
        client = body.get("client") if isinstance(body.get("client"), dict) else {}
        server = body.get("server") if isinstance(body.get("server"), dict) else {}
        ev.detail = {"client": _text(client.get("software_version"), 60), "server": _text(server.get("software_version"), 60)}
    elif kind == "alert":
        ev.detail = {"signature": _text(body.get("signature"), 200), "signature_id": body.get("signature_id"),
                     "severity": body.get("severity"), "category": _text(body.get("category"), 80)}
    return ev


def _stats(s, ts: dt.datetime) -> EveEvent | None:
    if not isinstance(s, dict):
        return None
    cap = s.get("capture") if isinstance(s.get("capture"), dict) else {}
    flow = s.get("flow") if isinstance(s.get("flow"), dict) else {}
    # The kernel's packet count includes the packets it dropped (PACKET_STATISTICS).
    return EveEvent("stats", ts, detail={
        "packets": _int(cap.get("kernel_packets")), "drops": _int(cap.get("kernel_drops")),
        "uptime": _int(s.get("uptime")), "emergency": _int(flow.get("emerg_mode_entered")),
        "memcap_pressure_max": _int(s.get("memcap_pressure_max"))})
