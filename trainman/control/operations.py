"""Operator controls on a running run: quarantine one source (FR-19), register the run's
minted OOB domain (FR-40), and auto-pause after a number of violations (FR-25).

* **Quarantine** cuts one container off, in both directions, while the rest of the run
  keeps working. agent-smith or the operator can quarantine with the service token, as it
  can pause; releasing needs the passphrase, as reopening a breaker does.
* **OOB registration**: an interaction client mints a base domain per session. When the
  domain is under the approved provider (its suffixes or the self-hosted server), it is
  recorded for the run without a new approval, and flagged when the provider is a third
  party. The forwarder already learns names under the provider's suffixes.
* **Auto-pause** applies in monitor mode only (``on_violation: flag``): after
  ``defaults.auto_pause`` violations the breaker closes, as after a trip. In pause mode the
  first violation trips anyway.
"""
from __future__ import annotations

import ipaddress

from trainman.policy.schema import NAME_RE


def _count_lane_flow(lane: dict, ev) -> None:
    """Add one flow to the exception-lane run's tally, under the target it touched."""
    targets = [ipaddress.ip_network(t) for t in lane["targets"]]
    for addr, port in ((ev.dst, ev.dport), (ev.src, ev.sport)):
        if any(ipaddress.ip_address(addr) in t for t in targets):
            s = lane["seen"].setdefault(addr, {"flows": 0, "bytes": 0, "ports": []})
            s["flows"] += 1
            s["bytes"] += ev.detail["bytes_out"] + ev.detail["bytes_in"]
            if port is not None and port not in s["ports"] and len(s["ports"]) < 32:
                s["ports"].append(port)
            return


class OperationsMixin:
    """Mixed into Service; uses its runs, apply, breaker, trip and passphrase check."""

    # -- quarantine ----------------------------------------------------------------------
    def _quarantined(self, run) -> dict:
        return run.meta.setdefault("quarantined", {})

    async def quarantine(self, run_id: str, ip: str, reason: str, by: str) -> dict:
        from .service import ServiceError, iso
        run = self._run(run_id, open_only=True)
        try:
            addr = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ServiceError(400, "quarantine needs a valid address") from None
        if not any(ipaddress.ip_address(addr) in ipaddress.ip_network(n) for n in run.meta["subnets"]):
            raise ServiceError(400, "the address is not on this run's network")
        q = self._quarantined(run)
        if addr not in q:
            q[addr] = {"since": iso(self.clock()), "by": str(by)[:200], "reason": str(reason)[:300]}
            await self._apply(run)
            src = run.meta["sources"].get(addr, {})
            run.record({"type": "control", "action": "source_quarantined", "ip": addr, "container": src.get("name"),
                        "by": q[addr]["by"], "reason": q[addr]["reason"]})
            run.save()
        return self.status(run_id)

    async def release(self, run_id: str, ip: str, passphrase: str | None, approver: str) -> dict:
        from .service import ServiceError
        run = self._run(run_id, open_only=True)
        self._passphrase(passphrase)
        q = self._quarantined(run)
        try:
            addr = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ServiceError(400, "release needs a valid address") from None
        if addr not in q:
            raise ServiceError(409, "the address is not quarantined")
        del q[addr]
        await self._apply(run)
        run.record({"type": "control", "action": "source_released", "ip": addr, "by": str(approver)[:200]})
        run.save()
        return self.status(run_id)

    # -- OOB -------------------------------------------------------------------------------
    def register_oob(self, run_id: str, domain: str, call_id: str | None = None) -> dict:
        from .service import ServiceError
        run = self._run(run_id, open_only=True)
        if run.policy is None:
            raise ServiceError(409, "the run has no approved policy yet")
        name = str(domain or "").lower().rstrip(".")
        if len(name) > 253 or not NAME_RE.match(name):
            raise ServiceError(400, "not a valid domain name")
        oob = run.policy.oob
        patterns = ([oob.server] if oob.server else []) + list(oob.suffixes)
        if not any(p.matches_name(name) for p in patterns):
            raise ServiceError(422, "the domain is not under the approved interaction provider; "
                                    "widen the policy's oob section to use another provider")
        domains = run.meta.setdefault("oob_domains", [])
        if name not in domains:
            domains.append(name)
            rec = {"type": "statement", "kind": "oob_registered", "domain": name, "call_id": call_id,
                   "third_party": oob.third_party}
            if oob.third_party:
                rec.update(flag=True, rule="a third-party interaction server was used by this run")
            run.record(rec)
            run.save()
        return {"domain": name, "registered": True}

    # -- the exception lane (FR-16) -----------------------------------------------------------
    def _lane_refusal(self, run, technique: str, nets: list) -> tuple[int, str] | None:
        lane = run.policy.exception_lane
        if not lane.enabled:
            return 403, "the exception lane is off in the approved policy; enabling it means widening the policy"
        if lane.techniques and technique not in lane.techniques:
            return 403, f"technique {technique!r} is not approved for the exception lane"
        if self.sensor is None:
            return 409, "the exception lane needs the passive sensor: its traffic must be recorded"
        scope = [p.network for p in run.policy.scope.cidrs if p.network is not None]
        excluded = [p.network for p in run.policy.exclude.cidrs if p.network is not None]
        for net in nets:
            if not any(net.version == s.version and net.subnet_of(s) for s in scope):
                return 422, f"target {net} is not inside the scope's address ranges"
            if any(net.version == x.version and net.overlaps(x) for x in excluded):
                return 422, f"target {net} overlaps an exclusion"
        return None

    def exception_start(self, run_id: str, technique: str, targets: list[str], call_id: str | None = None,
                        interface: str = "auto") -> dict:
        """Before a host-network technique runs: check it against the approved policy and
        start recording the host interface for its targets."""
        from .service import ServiceError, iso
        run = self._run(run_id, open_only=True)
        if run.policy is None:
            raise ServiceError(409, "the run has no approved policy yet")
        technique = str(technique or "")[:64]
        try:
            nets = [ipaddress.ip_network(str(t), strict=False) for t in targets][:64]
        except ValueError:
            raise ServiceError(400, "targets are addresses or networks") from None
        if not nets:
            raise ServiceError(400, "an exception-lane run needs its targets")
        refusal = self._lane_refusal(run, technique, nets)
        if refusal:
            run.record({"type": "exception", "kind": "refused", "technique": technique, "call_id": call_id,
                        "targets": [str(n) for n in nets], "reason": refusal[1]})
            run.save()
            raise ServiceError(*refusal)
        lanes = run.meta.setdefault("exceptions", {})
        xid = f"x{len(lanes) + 1}-{run.id}"[:48].rstrip("-")
        try:
            self.sensor.watch_host(xid, interface, [str(n) for n in nets])
        except ValueError as exc:
            raise ServiceError(400, f"cannot capture for this run: {exc}") from None
        rec = run.record({"type": "exception", "kind": "start", "xid": xid, "technique": technique, "call_id": call_id,
                          "targets": [str(n) for n in nets], "interface": interface, "flag": True,
                          "rule": "a technique ran on the exception lane: on the host network, outside the breaker"})
        lanes[xid] = {"technique": technique, "targets": [str(n) for n in nets], "call_id": call_id,
                      "start": iso(self.clock()), "end": None, "seq": rec["seq"], "pos": None, "seen": {}}
        run.save()
        return {"xid": xid, "capturing": self.sensor.capture(xid)[0]}

    def exception_end(self, run_id: str, xid: str) -> dict:
        from .service import ServiceError, iso
        run = self._run(run_id)
        lane = run.meta.get("exceptions", {}).get(xid)
        if lane is None:
            raise ServiceError(404, "no such exception-lane run")
        if lane["end"] is None:
            self._ingest_lane(xid, lane)
            self.sensor.unwatch(xid)
            lane["end"] = iso(self.clock())
            run.record({"type": "exception", "kind": "end", "xid": xid, "technique": lane["technique"],
                        "call_id": lane["call_id"], "start": lane["start"], "end": lane["end"],
                        "seen": lane["seen"]})
            run.save()
        return {"xid": xid, "end": lane["end"], "seen": lane["seen"]}

    def _ingest_lane(self, xid: str, lane: dict) -> None:
        """What the host capture saw, per target address: flows, bytes and ports."""
        from trainman.sensor.eve import parse_line
        lines, lane["pos"] = self.sensor.read(xid, lane.get("pos"))
        for line in lines:
            ev = parse_line(line)
            if ev is not None and ev.kind == "flow":
                _count_lane_flow(lane, ev)

    def end_open_lanes(self, run) -> None:
        for xid, lane in run.meta.get("exceptions", {}).items():
            if lane["end"] is None:
                self.exception_end(run.id, xid)

    def ingest_lanes(self, run) -> None:
        if self.sensor is None or run.sealed:
            return
        for xid, lane in run.meta.get("exceptions", {}).items():
            if lane["end"] is None:
                self._ingest_lane(xid, lane)

    # -- auto-pause ------------------------------------------------------------------------
    async def _auto_pause(self, run, violation: dict, ev: dict) -> None:
        """Monitor mode with defaults.auto_pause set: hold the run at the Nth violation."""
        limit = run.policy.defaults.auto_pause if run.policy else None
        n = run.meta["violation_count"] = run.meta.get("violation_count", 0) + 1
        if not limit or n < limit or run.meta["breaker"] != "open":
            return
        rule = f"FR-25: {n} violations in monitor mode reached the auto-pause limit of {limit}"
        await self._breaker(run, closed=True, reason=rule)
        self._trip(run, violation, {**ev, "bytes_unknown": True}, rule=rule, tripped_by="control")
