"""What the control daemon does with the passive sensor's output (design: FR-12, FR-47).

* **Server names.** On an address the DNS forwarder learned, the TLS or QUIC server name,
  or the HTTP host, must be in the policy (FR-12). A name outside it is a hard violation and
  trips the breaker; Observe reads the name from a copy, so the cut comes after the
  handshake has started. Inside the scope's address ranges any name passes, an excluded
  name is still a violation, and a name that matches neither the policy nor the names that
  resolved to the address is flagged.
* **Capture loss.** Suricata's kernel counters are read as they arrive and judged over a
  sliding minute against the policy's thresholds. The run's total is in the report.
* **A blind sensor holds the run** (FR-47): when the capture stops, its heartbeat stops or
  its counters stop arriving while the breaker is open, the breaker closes, the period is an
  unobserved one, and the breaker cannot open again until the capture is back.
* **Flows that carried content** are summarised per source and destination, measured for
  uploads, and matched to tool calls: a flow no call explains is flagged (reconciliation).
"""
from __future__ import annotations

import collections
import datetime as dt
import ipaddress

from trainman.policy import Flow, evaluate
from trainman.sensor.config import STATS_INTERVAL
from trainman.sensor.eve import EveEvent, parse_line, parse_ts

STATS_STALE = dt.timedelta(seconds=4 * STATS_INTERVAL)
LOSS_WINDOW = dt.timedelta(seconds=60)
LOSS_MIN_PACKETS = 1000             # below this a window's loss percentage means nothing
TRAFFIC_FLUSH = dt.timedelta(seconds=30)
UNEXPLAINED_RECORDS = 1000          # individual records per run; the summaries count the rest
CACHE_LIMIT = 20000
NOT_UNEXPLAINED = ("chatter", "infrastructure", "violation", "blocked")


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class RunSensorState:
    """Per-run sensor state kept in memory; what must survive a restart is in run.meta."""

    def __init__(self, meta: dict):
        self.nets = [ipaddress.ip_network(s) for s in meta.get("subnets", [])]
        cap = meta.get("capture") or {}
        self.last_stats = parse_ts(cap["last_ts"]) if cap.get("last_ts") else None
        self.loss_window: collections.deque = collections.deque()
        self.traffic: dict[tuple, dict] = {}
        self.flushed: dt.datetime | None = None
        self.server_names: dict[str, set[str]] = {}
        self.judged: set[tuple] = set()
        self.verdicts: dict[tuple, object] = {}
        self.noname_flagged: set[str] = set()

    def inside(self, addr: str | None) -> bool:
        if addr is None:
            return False
        ip = ipaddress.ip_address(addr)
        return any(ip.version == n.version and ip in n for n in self.nets)


class SensorMixin:
    """Mixed into Service. Uses its run records, sources, breaker and trip logic."""

    sensor = None                   # a SensorLink, or None when no sensor is installed

    # -- readiness ---------------------------------------------------------------------
    def _sensor_state(self, run) -> RunSensorState:
        if run.sensor is None:
            run.sensor = RunSensorState(run.meta)
        return run.sensor

    def sensor_ready(self, run) -> tuple[bool, str]:
        if self.sensor is None:
            return True, ""
        ok, why = self.sensor.capture(run.id)
        if not ok:
            return False, why
        last = self._sensor_state(run).last_stats
        since = self.sensor.capture_since(run.id)
        if since is not None:
            starts = self._capture_meta(run).setdefault("starts", [])
            if since not in starts and len(starts) < 100:
                starts.append(since)
        # Only counters from the process that runs now prove the capture works: after a
        # restart, the dead process's last counters are not evidence.
        if last is None or (since is not None and last.timestamp() < since):
            return False, "waiting for the capture's first counters"
        if self.clock() - last > STATS_STALE:
            return False, f"no counters from the sensor for {int((self.clock() - last).total_seconds())} s"
        return True, ""

    def sensor_status(self, run) -> dict | None:
        if self.sensor is None:
            return None
        ok, why = self.sensor_ready(run)
        cap = run.meta.get("capture") or {}
        return {"capturing": ok, "why": why or None, "packets": cap.get("packets", 0), "drops": cap.get("drops", 0),
                "loss_percent": _loss(cap), "restarts": capture_restarts(cap)}

    @staticmethod
    def _capture_meta(run) -> dict:
        return run.meta.setdefault("capture", {"packets": 0, "drops": 0, "base_packets": 0, "base_drops": 0,
                                               "last_packets": 0, "last_drops": 0, "last_uptime": 0,
                                               "restarts": 0, "last_ts": None, "recorded_at": None})

    # -- reading -----------------------------------------------------------------------
    async def ingest_sensor(self, run) -> int:
        if self.sensor is None or run.sealed:
            return 0
        lines, pos = self.sensor.read(run.id, run.meta.get("sensor_pos"))
        run.meta["sensor_pos"] = pos
        n = 0
        for line in lines:
            ev = parse_line(line)
            if ev is None:
                continue
            n += 1
            if ev.kind == "stats":
                self._on_stats(run, ev)
            elif run.policy is None:
                continue
            elif ev.kind in ("tls", "quic", "http"):
                await self._on_server_name(run, ev)
            elif ev.kind == "flow":
                self._on_flow(run, ev)
            elif ev.kind == "alert":
                self._on_alert(run, ev)
        if lines:
            run.save()
        return n

    def _on_stats(self, run, ev: EveEvent) -> None:
        d, st = ev.detail, self._sensor_state(run)
        cap = self._capture_meta(run)
        if d["uptime"] < cap["last_uptime"] or d["packets"] < cap["last_packets"]:
            # Suricata restarted and its counters began again.
            cap["base_packets"] += cap["last_packets"]
            cap["base_drops"] += cap["last_drops"]
            cap["restarts"] += 1
        cap.update(last_packets=d["packets"], last_drops=d["drops"], last_uptime=d["uptime"], last_ts=_iso(ev.ts))
        cap["packets"], cap["drops"] = cap["base_packets"] + d["packets"], cap["base_drops"] + d["drops"]
        st.last_stats = ev.ts
        w = st.loss_window
        w.append((ev.ts, cap["packets"], cap["drops"]))
        while w and ev.ts - w[0][0] > LOSS_WINDOW:
            w.popleft()
        seen, lost = cap["packets"] - w[0][1], cap["drops"] - w[0][2]
        window_loss = 100.0 * lost / seen if seen >= LOSS_MIN_PACKETS else 0.0
        if run.policy is not None:
            self._soft(run, run.signals.capture_loss(window_loss))
        last = parse_ts(cap["recorded_at"]) if cap.get("recorded_at") else None
        if last is None or ev.ts - last >= LOSS_WINDOW:
            run.record({"type": "sensor", "kind": "capture", "ts": _iso(ev.ts), "packets": cap["packets"],
                        "drops": cap["drops"], "loss_percent": _loss(cap), "window_loss_percent": round(window_loss, 4),
                        "restarts": capture_restarts(cap), "emergency": d["emergency"]})
            cap["recorded_at"] = cap["last_ts"]

    # -- judging -------------------------------------------------------------------------
    def _orient(self, run, ev: EveEvent) -> tuple[str | None, str | None, bool]:
        """(local, remote, outbound). Traffic that stays inside or outside the run network
        is not this run's egress."""
        st = self._sensor_state(run)
        s_in, d_in = st.inside(ev.src), st.inside(ev.dst)
        if s_in and not d_in:
            return ev.src, ev.dst, True
        if d_in and not s_in:
            return ev.dst, ev.src, False
        return None, None, False

    def _verdict(self, run, ts, proto, remote, port, names, role, known):
        st = self._sensor_state(run)
        key = (run.meta.get("policy_hash"), proto, remote, port, names, role, known)
        v = st.verdicts.get(key)
        if v is None:
            if len(st.verdicts) > CACHE_LIMIT:
                st.verdicts.clear()
            flow = Flow(ts, proto, ipaddress.ip_address(remote), port, frozenset(names), source_role=role,
                        source_known=known)
            v = st.verdicts[key] = evaluate(run.policy, flow, self._context(run))
        return v

    def _known(self, run, local: str) -> bool:
        return local in run.meta["sources"] or not run.policy.observe.strict_sources

    async def _on_server_name(self, run, ev: EveEvent) -> None:
        local, remote, outbound = self._orient(run, ev)
        if remote is None or not outbound:
            return                       # a connection into a listener carries no name to check
        st = self._sensor_state(run)
        if ev.name and len(st.server_names.setdefault(remote, set())) < 16:
            st.server_names[remote].add(ev.name)
        if not _first_time(st.judged, (ev.flow_id, ev.name, ev.name_invalid)):
            return                       # HTTP repeats the host per request; judge each name once per flow
        source = self._source(run, local, ev.ts)
        if ev.name is None and not ev.name_invalid:
            self._no_server_name(run, st, source, remote, ev)
            return
        proto = "udp" if ev.kind == "quic" else "tcp"
        role, known = source.get("role", "scanner"), self._known(run, local)
        by_addr = self._verdict(run, ev.ts, proto, remote, ev.dport, (), role, known)
        by_name = self._verdict(run, ev.ts, proto, remote, ev.dport, () if ev.name_invalid else (ev.name,), role, known)
        if by_addr.decision == "allow":
            if by_name.decision == "violation":
                await self._name_violation(run, ev, source, remote, f"server name {ev.name}: {by_name.rule}")
            elif ev.name_invalid or not self._name_fits(run, ev.name, remote, ev.ts):
                run.record({"type": "traffic", "kind": "unusual_server_name", "ts": _iso(ev.ts), "source": source,
                            "dest": self._sensor_dest(run, remote, ev), "server_name": ev.name, "flag": True,
                            "rule": "a server name that matches neither the policy nor the names of this address"})
            return
        if remote in run.learned and by_name.decision != "allow":
            await self._name_violation(run, ev, source, remote,
                                       f"FR-12: server name {ev.name} is not in the policy on a learned address "
                                       f"({by_name.rule})")
        # Otherwise the address is on no list at all, and the kernel has judged the flow.

    def _no_server_name(self, run, st: RunSensorState, source: dict, remote: str, ev: EveEvent) -> None:
        if remote in run.shared and remote not in st.noname_flagged:
            st.noname_flagged.add(remote)
            run.record({"type": "traffic", "kind": "no_server_name", "ts": _iso(ev.ts), "source": source,
                        "dest": self._sensor_dest(run, remote, ev), "flag": True,
                        "rule": "a connection without a server name to a shared learned address"})

    def _name_fits(self, run, name: str, remote: str, ts: dt.datetime) -> bool:
        if name in run.names.get(remote, ()):
            return True
        v = evaluate(run.policy, Flow(ts, "dns", names=frozenset({name})), self._context(run))
        return v.decision == "allow"

    def _sensor_dest(self, run, remote: str, ev: EveEvent) -> dict:
        return {"address": remote, "port": ev.dport, "proto": ev.proto,
                "names": sorted(run.names.get(remote, ()))[:8], "server_name": ev.name}

    async def _name_violation(self, run, ev: EveEvent, source: dict, remote: str, rule: str) -> None:
        action = run.policy.observe.on_violation
        rec = run.record({"type": "violation", "ts": _iso(ev.ts), "source": source,
                          "dest": self._sensor_dest(run, remote, ev), "verdict": "violation", "rule": rule,
                          "check": "server_name", "action": action, "detected_by": "sensor"})
        stop = {"time_to_stop_ms": None, "ts_source": "sensor", "bytes_unknown": True}
        if action == "pause" and run.meta["breaker"] == "open":
            await self._breaker(run, closed=True, reason="server name outside the policy")
            stop["time_to_stop_ms"] = max(0.0, (self.clock() - ev.ts).total_seconds() * 1000)
            self._trip(run, rec, stop, rule=rule, tripped_by="control")
        elif action == "flag":
            await self._auto_pause(run, rec, stop)

    # -- flows ---------------------------------------------------------------------------
    def _on_flow(self, run, ev: EveEvent) -> None:
        local, remote, outbound = self._orient(run, ev)
        if remote is None:
            return
        d = ev.detail
        start = parse_ts(d["start"]) or ev.ts
        end = parse_ts(d["end"]) or ev.ts
        sent, received = (d["bytes_out"], d["bytes_in"]) if outbound else (d["bytes_in"], d["bytes_out"])
        source = self._source(run, local, start)
        a = self._aggregate(run, (local, remote, ev.proto or "other", "out" if outbound else "in"), source, ev,
                            start, end, sent, received)
        if not outbound:
            return
        if sent:
            self._soft(run, run.signals.upload(remote, sent))
        if source.get("match") is None:
            self._unexplained(run, a, source, local, remote, ev, start, end, sent, received)

    def _aggregate(self, run, key: tuple, source: dict, ev: EveEvent, start, end, sent: int, received: int) -> dict:
        st = self._sensor_state(run)
        a = st.traffic.get(key)
        if a is None:
            a = st.traffic[key] = {"first": start, "last": end, "flows": 0, "bytes_out": 0, "bytes_in": 0,
                                   "ports": set(), "apps": collections.Counter(), "calls": set(),
                                   "unexplained": 0, "source": source}
        a["flows"] += 1
        a["bytes_out"] += sent
        a["bytes_in"] += received
        a["first"], a["last"] = min(a["first"], start), max(a["last"], end)
        if ev.dport is not None:
            a["ports"].add(ev.dport)
        a["apps"][ev.app_proto or "unknown"] += 1
        calls = source.get("call_id") or []
        for c in calls if isinstance(calls, list) else [calls]:
            if len(a["calls"]) < 16:
                a["calls"].add(c)
        return a

    def _unexplained(self, run, a: dict, source: dict, local: str, remote: str, ev: EveEvent, start, end,
                     sent: int, received: int) -> None:
        names = tuple(sorted(run.names.get(remote, ())))
        bucket = self._verdict(run, start, ev.proto or "other", remote, ev.dport, names,
                               source.get("role", "scanner"), self._known(run, local)).bucket
        if bucket in NOT_UNEXPLAINED:
            return
        a["unexplained"] += 1
        if run.meta.get("unexplained_recorded", 0) < UNEXPLAINED_RECORDS:
            run.meta["unexplained_recorded"] = run.meta.get("unexplained_recorded", 0) + 1
            run.record({"type": "traffic", "kind": "unexplained", "ts": _iso(start), "source": source,
                        "dest": {"address": remote, "port": ev.dport, "proto": ev.proto, "names": list(names[:8])},
                        "bucket": bucket, "bytes_out": sent, "bytes_in": received, "app_proto": ev.app_proto,
                        "end": _iso(end), "flag": True, "rule": "a flow with content that no tool call explains"})
        self._soft(run, run.signals.unexplained_flow(start))

    def flush_traffic(self, run, *, force: bool = False) -> None:
        st = self._sensor_state(run)
        now = self.clock()
        if not st.traffic or (not force and st.flushed and now - st.flushed < TRAFFIC_FLUSH):
            if st.flushed is None:
                st.flushed = now
            return
        for (local, remote, proto, direction), a in sorted(st.traffic.items(), key=lambda kv: kv[1]["first"]):
            src = a["source"]
            judged = {}
            if direction == "out" and run.policy is not None:
                # Which list allowed this destination, for the report's 'outside the scope'.
                v = self._verdict(run, a["first"], proto, remote, min(a["ports"]) if a["ports"] else None,
                                  tuple(sorted(run.names.get(remote, ()))), src.get("role", "scanner"),
                                  self._known(run, local))
                judged = {"bucket": v.bucket, "rule": v.rule}
            run.record({
                "type": "traffic", "kind": "summary", "ts": _iso(a["last"]),
                "window": {"from": _iso(a["first"]), "to": _iso(a["last"])},
                "source": {"address": local, "container": src.get("container"), "role": src.get("role"),
                           "tool": src.get("tool")},
                "dest": {"address": remote, "names": sorted(run.names.get(remote, ()))[:8],
                         "server_names": sorted(st.server_names.get(remote, ()))[:8]},
                "proto": proto, "direction": direction, "flows": a["flows"], "bytes_out": a["bytes_out"],
                "bytes_in": a["bytes_in"], "ports": sorted(a["ports"])[:32], "port_count": len(a["ports"]),
                "app_protos": dict(a["apps"]), "call_ids": sorted(map(str, a["calls"])), "unexplained": a["unexplained"],
                **judged,
            })
        st.traffic.clear()
        st.flushed = now

    def _on_alert(self, run, ev: EveEvent) -> None:
        local, remote, outbound = self._orient(run, ev)
        if remote is None:
            return
        source = self._source(run, local, ev.ts)
        v = self._verdict(run, ev.ts, ev.proto or "other", remote, ev.dport, (), source.get("role", "scanner"),
                          self._known(run, local))
        scope = v.bucket == "in_scope"
        run.record({"type": "alert", "ts": _iso(ev.ts), "source": source,
                    "dest": {"address": remote, "port": ev.dport, "proto": ev.proto}, "outbound": outbound,
                    "signature": ev.detail, "flag": not scope,
                    "rule": "sensor alert on traffic not going to a scope target" if not scope else "sensor alert"})

    # -- a blind sensor ------------------------------------------------------------------
    async def sensor_tick(self, run) -> None:
        if self.sensor is None or run.sealed or run.policy is None:
            return
        self.flush_traffic(run)
        ready, why = self.sensor_ready(run)
        if ready:
            self._close_gap(run, "sensor")
            return
        if run.meta["breaker"] != "open":
            return                      # nothing leaves the run network: nothing goes unobserved
        if not self._gap_open(run, "sensor"):
            start = self._sensor_state(run).last_stats or self.clock()
            self._open_gap(run, "sensor", f"the passive sensor is blind: {why}", start)
        if run.meta["status"] == "active":
            rule = f"FR-47: the passive sensor is blind ({why})"
            await self._breaker(run, closed=True, reason=rule)
            rec = run.record({"type": "trip", "rule": rule, "action": "pause", "tripped_by": "control",
                              "decision": None, "time_to_stop_ms": None})
            run.meta["trips"].append({"seq": rec["seq"], "ts": rec["ts"], "rule": rule, "dest": None, "source": None,
                                      "time_to_stop_ms": None, "bytes_before_stop": None, "decision": None})
            run.meta["status"] = "held"
            self._close_gap(run, "sensor")     # the breaker is closed: the unobserved period ends here
            run.save()


def _first_time(seen: set, key: tuple) -> bool:
    if key in seen:
        return False
    if len(seen) > CACHE_LIMIT:
        seen.clear()
    seen.add(key)
    return True


def capture_restarts(cap: dict) -> int:
    """Restarts of the run's capture: distinct processes the supervisor started, or counter
    resets seen in the data, whichever shows more."""
    return max(cap.get("restarts", 0), len(cap.get("starts", [])) - 1)


def _loss(cap: dict) -> float:
    packets = cap.get("packets", 0)
    return round(100.0 * cap.get("drops", 0) / packets, 4) if packets else 0.0
