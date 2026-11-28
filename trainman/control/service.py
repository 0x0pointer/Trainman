"""Run lifecycle in the control daemon (Observe profile).

attach -> pending (breaker closed) -> propose -> approve with the passphrase -> active
(breaker open) -> [violation -> trip -> held -> operator decides with the passphrase] ->
seal (breaker closed, report built and signed) -> sign-off with the passphrase.

The control daemon holds no network privilege. It asks the watcher (netd) to load rules
and to close or open a run's breaker, and it receives the watcher's reports. Every state
change is a record in the run's hash-chained stream.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import json
import os
import re
from pathlib import Path

from trainman.policy import Context, Flow, PolicyError, evaluate, load_policy, policy_hash
from trainman.policy.compile import compile_plan
from trainman.policy.feeds import list_info
from trainman.policy.lists import chatter_endpoints, phase_pack_endpoints
from trainman.policy.schema import DEPENDENCY_ROLES, SOURCE_ROLES, Policy
from trainman.recorder.chain import Recorder, read_records
from trainman.report import keys
from trainman.report.builder import build_report
from trainman.report.manifest import build_manifest, manifest_sha256
from trainman.resolver.dnsmasq import learning_group, parse_log_line
from trainman.review.signoff import SignoffError, build_signoff
from trainman.trips.engine import Signal, SoftSignals, registrable_domain

from .auth import Auth, AuthError
from .netd_client import Netd, NetdError
from .operations import OperationsMixin
from .reviewing import ReviewMixin
from .sensing import SensorMixin

RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
START_PATHS = ("wizard", "client")
HEARTBEAT_GAP = dt.timedelta(seconds=3)
RUN_DIR_MODE = 0o2770      # group-writable, new files inherit the group
WAITING_FOR_SOURCES = "waiting_for_sources"
WATCHED_STATUSES = ("active", "held", WAITING_FOR_SOURCES)    # approved and not sealed
SHARED_RULE = ("a learned address also answered for another domain or for a name outside the policy; "
               "every host on that address is reachable until the run ends")
KERNEL_CHECK_RULE = {
    "2": "check 2: unknown source", "4": "check 4: exclusion", "5": "check 5: deny list",
    "7": "check 7: dependency reached from a scanner", "10": "check 10: on no list",
    "h": "check 10: host service reached from the run network",
}


class ServiceError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_iso(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


LONG_LABEL, LONG_NAME = 40, 100


def _long_name(name: str) -> bool:
    """A name that can carry data out: a label of 40 or more characters, or 100 in all."""
    return len(name) >= LONG_NAME or any(len(label) >= LONG_LABEL for label in name.split("."))


class Run:
    """One run's state: persisted metadata, the approved policy and its record stream."""

    def __init__(self, directory: Path, meta: dict):
        self.dir = directory
        self.meta = meta
        self.policy: Policy | None = load_policy(meta["policy"]) if meta.get("policy") else None
        self.names: dict[str, set[str]] = {}        # address -> the names asked for it
        self.learned: dict[str, set[str]] = {}      # address -> the groups the forwarder learned it into
        self.shared: set[str] = set()               # addresses already flagged as shared
        self.questions: dict[int, str] = {}         # forwarder serial -> the name asked
        self.learning: tuple | None = None          # the plan groups whose names the forwarder learns
        self.sensor = None                          # the passive sensor's per-run state (sensing.py)
        self.signals = SoftSignals(self.policy.observe.thresholds if self.policy else {})
        self.recorder = Recorder(directory / "records.jsonl", engagement=meta.get("engagement") or meta["run_id"],
                                 session=meta["run_id"], profile="observe")
        if not self.sealed:
            self._reload_dns()

    def _reload_dns(self) -> None:
        """Rebuild what the DNS records taught, so a restart keeps judging with names."""
        for r in read_records(self.recorder.path):
            if r.get("type") != "dns":
                continue
            if r.get("kind") == "shared_address":
                self.shared.add(r["address"])
            elif r.get("kind") == "answer":
                try:
                    addr = str(ipaddress.ip_address(r.get("answer") or ""))
                except ValueError:
                    continue
                self.names.setdefault(addr, set()).add(r.get("question") or r["name"])
                if r.get("learned_into"):
                    self.learned.setdefault(addr, set()).add(r["learned_into"])

    def remember_question(self, serial: int, name: str) -> None:
        self.questions[serial] = name
        if len(self.questions) > 4096:              # answers follow their query within a second
            for old in list(self.questions)[:1024]:
                del self.questions[old]

    @property
    def id(self) -> str:
        return self.meta["run_id"]

    @property
    def sealed(self) -> bool:
        return self.meta.get("seal") is not None

    def save(self) -> None:
        tmp = self.dir / "run.json.tmp"
        tmp.write_text(json.dumps(self.meta, indent=2, sort_keys=True))
        os.replace(tmp, self.dir / "run.json")

    def record(self, rec: dict) -> dict:
        return self.recorder.append(rec)


class Service(SensorMixin, ReviewMixin, OperationsMixin):
    def __init__(self, state_dir: Path, netd: Netd, *, image_digest: str = "unknown", clock=utcnow,
                 auth: Auth | None = None, sensor=None):
        self.sensor = sensor                        # a SensorLink, or None: no passive sensor installed
        self.state = Path(state_dir)
        (self.state / "runs").mkdir(parents=True, exist_ok=True)
        os.chmod(self.state / "runs", RUN_DIR_MODE)
        self.key = keys.load_or_create(self.state / "keys")
        self.auth = auth or Auth(self.state / "secrets")
        self.netd = netd
        self.clock = clock
        self.image_digest = image_digest
        self.netd_seen: dt.datetime | None = None
        self.netd_overruns = 0
        self.runs: dict[str, Run] = {}
        for meta_path in sorted((self.state / "runs").glob("*/run.json")):
            meta = json.loads(meta_path.read_text())
            self.runs[meta["run_id"]] = Run(meta_path.parent, meta)

    # -- helpers -----------------------------------------------------------------------
    def _run(self, run_id: str, *, open_only: bool = False) -> Run:
        run = self.runs.get(run_id)
        if run is None:
            raise ServiceError(404, f"unknown run {run_id}")
        if open_only and run.sealed:
            raise ServiceError(409, "the run is sealed")
        return run

    def _passphrase(self, passphrase: str | None) -> None:
        try:
            self.auth.check_passphrase(passphrase)
        except AuthError as exc:
            raise ServiceError(exc.status, exc.message) from None

    async def _netd(self, op: str, **kw) -> dict:
        try:
            return await self.netd.call(op, **kw)
        except NetdError as exc:
            raise ServiceError(503, f"the watcher is not available: {exc}") from None

    def deny_networks(self, policy: Policy) -> tuple[tuple, list[str]]:
        """Load the deny lists the policy names. A list that is not installed is reported,
        never silently treated as empty."""
        nets, missing = [], []
        sources = [("feeds", f) for f in policy.defaults.deny_feeds] + [("geo", c) for c in policy.defaults.deny_countries]
        for kind, name in sources:
            path = self.state / kind / f"{name}.txt"
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) or not path.exists():
                missing.append(f"{kind}/{name}")
                continue
            for line in path.read_text().splitlines():
                line = line.split(";")[0].split("#")[0].strip()
                if line:
                    try:
                        nets.append(ipaddress.ip_network(line, strict=False))
                    except ValueError:
                        continue
        return tuple(nets), missing

    def deny_list_info(self, policy: Policy) -> dict:
        """Which version of each deny list the run uses: its hash, size and source."""
        named = [("feeds", f) for f in policy.defaults.deny_feeds] + [("geo", c) for c in policy.defaults.deny_countries]
        return {f"{kind}/{name}": list_info(self.state / kind / f"{name}.txt") for kind, name in named
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) and (self.state / kind / f"{name}.txt").exists()}

    def _context(self, run: Run, breaker_closed: bool = False) -> Context:
        p = run.policy
        deny, _ = self.deny_networks(p)
        packs = {ph.name: phase_pack_endpoints(ph.pack, ph.name) for ph in p.phases}
        return Context(breaker_closed=breaker_closed, deny=deny, chatter=chatter_endpoints(p), phase_packs=packs)

    def _spec(self, run: Run) -> dict:
        m = run.meta
        live = {ip: s for ip, s in m["sources"].items() if not s.get("until")}
        spec = {
            "run_id": run.id, "bridge": m["bridge"],
            "on_violation": run.policy.observe.on_violation if run.policy else "pause",
            "strict_sources": run.policy.observe.strict_sources if run.policy else True,
            "sources": sorted(live),
            "workers": sorted(ip for ip, s in live.items() if s["role"] in DEPENDENCY_ROLES),
            "quarantined": sorted(m.get("quarantined", {})),
            "groups": [],
        }
        if run.policy:
            deny, missing = self.deny_networks(run.policy)
            plan = compile_plan(run.policy, self.clock(), deny)
            spec["groups"] = plan.to_dict()["groups"]
            run.learning = plan.groups
            m["deny_lists"] = self.deny_list_info(run.policy)
            m["plan_expires"] = iso(plan.expires) if plan.expires else None
            m["deny_missing"] = missing
        return spec

    async def _apply(self, run: Run) -> None:
        await self._netd("apply", run=self._spec(run))

    async def _breaker(self, run: Run, closed: bool, reason: str) -> None:
        if (run.meta["breaker"] == "closed") == closed:
            return
        await self._netd("breaker", run_id=run.id, closed=closed)
        self._breaker_changed(run, closed, reason)

    def _breaker_changed(self, run: Run, closed: bool, reason: str) -> None:
        now = iso(self.clock())
        periods = run.meta["periods"]
        if periods and periods[-1]["to"] is None:
            periods[-1]["to"] = now
        periods.append({"state": "closed" if closed else "open", "from": now, "to": None, "reason": reason})
        run.meta["breaker"] = "closed" if closed else "open"
        if not closed:
            run.meta.pop("waiting_for_sensor", None)
        run.record({"type": "control", "action": "breaker_closed" if closed else "breaker_opened", "reason": reason})
        run.save()

    # -- lifecycle ---------------------------------------------------------------------
    async def attach(self, run_id: str, bridge: str, subnets: list[str], *, target: str = "",
                     start_path: str = "wizard", client: str | None = None, model: str | None = None) -> dict:
        if not RUN_ID_RE.match(run_id or ""):
            raise ServiceError(400, "bad run id")
        if not IFNAME_RE.match(bridge or ""):
            raise ServiceError(400, "bad bridge interface name")
        if start_path not in START_PATHS:
            raise ServiceError(400, f"start_path must be one of {START_PATHS}")
        try:
            nets = [str(ipaddress.ip_network(s, strict=False)) for s in subnets]
        except ValueError:
            raise ServiceError(400, "bad subnet") from None
        if run_id in self.runs:
            run = self.runs[run_id]
            if run.meta["bridge"] != bridge:
                raise ServiceError(409, "the run is already attached to another network")
            return self.status(run_id)
        directory = self.state / "runs" / run_id
        directory.mkdir(parents=True, exist_ok=True)
        # The watcher (root without DAC_OVERRIDE, in our group) writes the run's DNS log here.
        os.chmod(directory, RUN_DIR_MODE)
        now = iso(self.clock())
        meta = {
            "run_id": run_id, "bridge": bridge, "subnets": nets, "target": str(target)[:2048],
            "start_path": start_path, "client": client, "model": model, "created": now,
            "status": "pending", "breaker": "closed",
            "periods": [{"state": "closed", "from": now, "to": None, "reason": "attached; waiting for approval"}],
            "approvals": [], "trips": [], "sources": {}, "calls": {}, "gaps": [], "interrupted": [],
            "blocked": 0, "seal": None, "policy": None, "policy_hash": None, "pending": None, "pending_hash": None,
            "engagement": None, "deny_missing": [],
        }
        run = Run(directory, meta)
        self.runs[run_id] = run
        run.record({"type": "control", "action": "attached", "bridge": bridge, "subnets": nets,
                    "start_path": start_path, "breaker": "closed"})
        run.save()
        # Fail closed: the breaker is closed before anything else is set up.
        await self._netd("apply", run=self._spec(run))
        await self._netd("breaker", run_id=run_id, closed=True)
        if self.sensor is not None:
            # The capture starts now, so it is running by the time the policy is approved.
            try:
                self.sensor.watch(run_id, bridge, nets)
            except (OSError, ValueError) as exc:
                raise ServiceError(503, f"the passive sensor cannot be told to watch this run: {exc}") from None
        return self.status(run_id)

    async def propose(self, run_id: str, policy_doc: str | dict, source: str = "wizard") -> dict:
        run = self._run(run_id, open_only=True)
        try:
            policy = load_policy(policy_doc)
            chatter_endpoints(policy)
            for ph in policy.phases:
                phase_pack_endpoints(ph.pack, ph.name)
        except PolicyError as exc:
            raise ServiceError(400, f"policy rejected at {exc.path}: {exc.msg}") from None
        if policy.profile != "observe":
            raise ServiceError(422, "the Enforce profile is not built yet (delivery track B); use profile: observe")
        h = policy_hash(policy)
        run.meta.update(pending=policy.canonical, pending_hash=h)
        run.record({"type": "control", "action": "policy_proposed", "policy_hash": h, "source": source})
        run.save()
        _, missing = self.deny_networks(policy)
        return {"policy_hash": h, "policy": policy.canonical, "deny_lists_missing": missing}

    async def approve(self, run_id: str, policy_hash_: str, passphrase: str | None, approver: str) -> dict:
        run = self._run(run_id, open_only=True)
        self._passphrase(passphrase)
        await self._activate(run, policy_hash_, approver)
        if run.meta["status"] in ("pending", WAITING_FOR_SOURCES):
            run.meta["status"] = "active"
            run.save()
            await self._open_if_in_window(run, "policy approved")
        return self.status(run_id)

    async def _activate(self, run: Run, policy_hash_: str, approver: str) -> None:
        if not run.meta.get("pending_hash"):
            raise ServiceError(409, "there is no proposed policy to approve")
        if run.meta["pending_hash"] != policy_hash_:
            raise ServiceError(409, "the proposed policy has changed since it was shown; review it again")
        kind = "widen" if run.meta.get("policy_hash") else "approve"
        run.meta.update(policy=run.meta["pending"], policy_hash=policy_hash_, pending=None, pending_hash=None)
        run.policy = load_policy(run.meta["policy"])
        run.meta["engagement"] = run.policy.engagement
        run.signals = SoftSignals(run.policy.observe.thresholds)
        run.meta["approvals"].append({"at": iso(self.clock()), "by": approver, "policy_hash": policy_hash_, "kind": kind})
        rec = {"type": "control", "action": f"policy_{kind}d" if kind == "approve" else "policy_widened",
               "policy_hash": policy_hash_, "by": approver}
        if kind == "widen":
            rec.update(flag=True, rule="the policy was widened during the scan")
        run.record(rec)
        if run.policy.observe.on_violation == "flag" or run.policy.mode == "monitor":
            # Monitor mode: violations are recorded but nothing trips. A reviewer must know.
            run.record({"type": "control", "action": "monitor_mode", "by": approver, "flag": True,
                        "rule": "monitor mode: violations are recorded but do not trip the breaker"})
        await self._apply(run)
        run.save()

    async def _open_if_in_window(self, run: Run, reason: str) -> None:
        if self._needs_sources(run):
            # With strict sources, a run that has never registered a container would trip
            # on its first flow. It waits, breaker closed, until agent-smith registers one.
            run.meta["status"] = WAITING_FOR_SOURCES
            run.record({"type": "control", "action": WAITING_FOR_SOURCES, "breaker": "closed"})
            run.save()
        elif not (ready := self.sensor_ready(run))[0]:
            # A run is never opened unobserved (FR-47); the ticker opens it once the sensor
            # captures.
            self._wait_for_sensor(run, ready[1])
        elif run.policy and run.policy.window.contains(self.clock()):
            await self._breaker(run, closed=False, reason=reason)
        else:
            run.record({"type": "control", "action": "waiting_for_window", "breaker": "closed"})

    def _wait_for_sensor(self, run: Run, why: str) -> None:
        if not run.meta.get("waiting_for_sensor"):
            run.meta["waiting_for_sensor"] = True
            run.record({"type": "control", "action": "waiting_for_sensor", "breaker": "closed", "reason": why})
            run.save()

    @staticmethod
    def _needs_sources(run: Run) -> bool:
        return bool(run.policy and run.policy.observe.strict_sources and not run.meta["sources"])

    async def register_sources(self, run_id: str, containers: list[dict], removed: list[str] = ()) -> dict:
        run = self._run(run_id, open_only=True)
        now = iso(self.clock())
        for c in containers:
            try:
                ip = str(ipaddress.ip_address(c["ip"]))
            except (KeyError, ValueError):
                raise ServiceError(400, "every container needs a valid 'ip'") from None
            role = c.get("role", "scanner")
            if role not in SOURCE_ROLES:
                raise ServiceError(400, f"role must be one of {SOURCE_ROLES}")
            entry = {"role": role, "name": str(c.get("name", ""))[:128], "tool": str(c.get("tool", ""))[:64],
                     "call_id": c.get("call_id"), "since": now, "until": None}
            run.meta["sources"][ip] = entry
            run.record({"type": "statement", "kind": "container_started", "ip": ip, **entry})
        for ip in removed:
            if ip in run.meta["sources"]:
                run.meta["sources"][ip]["until"] = now
                run.record({"type": "statement", "kind": "container_stopped", "ip": ip})
        run.save()
        await self._apply(run)              # the source is in the kernel's set before anything opens
        if run.meta["status"] == WAITING_FOR_SOURCES and run.meta["sources"]:
            run.meta["status"] = "active"
            run.save()
            await self._open_if_in_window(run, "first container registered")
        return {"sources": len([s for s in run.meta["sources"].values() if not s["until"]])}

    def statements(self, run_id: str, events: list[dict]) -> dict:
        """agent-smith's statements: tool calls and findings-ledger entries."""
        run = self._run(run_id, open_only=True)
        for e in events:
            kind = e.get("kind")
            if kind not in ("tool_call_start", "tool_call_end", "ledger"):
                raise ServiceError(400, "kind must be tool_call_start, tool_call_end or ledger")
            at = e.get("at") or iso(self.clock())
            call_id = str(e.get("call_id", ""))[:64]
            if kind == "tool_call_start":
                # rerun_of names an interrupted call this one runs again (contract step 8).
                rerun_of = str(e["rerun_of"])[:64] if e.get("rerun_of") else None
                run.meta["calls"][call_id] = {"tool": str(e.get("tool", ""))[:64], "start": at, "end": None,
                                              "container": e.get("container"), "rerun_of": rerun_of}
            elif kind == "tool_call_end" and call_id in run.meta["calls"]:
                run.meta["calls"][call_id]["end"] = at
            run.record({"type": "statement", "kind": kind, "call_id": call_id or None,
                        "detail": {k: v for k, v in e.items() if k not in ("kind",)}})
        run.save()
        return {"recorded": len(events)}

    async def pause(self, run_id: str, reason: str, by: str) -> dict:
        run = self._run(run_id, open_only=True)
        await self._breaker(run, closed=True, reason=f"paused by {by}: {reason}"[:300])
        run.meta["status"] = "held"
        run.save()
        return self.status(run_id)

    async def resume(self, run_id: str, decision: str, passphrase: str | None, approver: str,
                     policy_hash_: str | None = None) -> dict:
        run = self._run(run_id, open_only=True)
        self._passphrase(passphrase)
        if run.meta["status"] != "held":
            raise ServiceError(409, "the run is not held")
        if decision == "approve_and_resume":
            if not policy_hash_:
                raise ServiceError(400, "approve_and_resume needs the hash of the widened policy")
            await self._activate(run, policy_hash_, approver)
        elif decision != "resume_once":
            raise ServiceError(400, "decision must be approve_and_resume or resume_once")
        self._decide_open_trip(run, decision, approver)
        self._mark_interrupted(run)
        run.meta["status"] = "active"
        run.save()
        await self._open_if_in_window(run, f"resumed by {approver}: {decision}")
        return self.status(run_id)

    async def stop_incident(self, run_id: str, passphrase: str | None, approver: str) -> dict:
        run = self._run(run_id, open_only=True)
        self._passphrase(passphrase)
        self._decide_open_trip(run, "stop_as_incident", approver)
        run.save()
        return await self.seal(run_id, "incident")

    def _decide_open_trip(self, run: Run, decision: str, approver: str) -> None:
        for trip in reversed(run.meta["trips"]):
            if trip.get("decision") is None:
                trip.update(decision=decision, decided_by=approver, decided_at=iso(self.clock()))
                run.record({"type": "control", "action": "trip_decided", "trip_seq": trip["seq"],
                            "decision": decision, "by": approver})
                return

    def _mark_interrupted(self, run: Run) -> None:
        """Tool calls that ran while the breaker was closed saw a cut network: every port
        looks filtered. They are marked so agent-smith runs them again (design step 5)."""
        closed = [(parse_iso(p["from"]), parse_iso(p["to"]) if p["to"] else self.clock())
                  for p in run.meta["periods"] if p["state"] == "closed" and run.meta["approvals"]
                  and p["from"] >= run.meta["approvals"][0]["at"]]
        for call_id, c in run.meta["calls"].items():
            start = parse_iso(c["start"])
            end = parse_iso(c["end"]) if c["end"] else self.clock()
            if call_id not in run.meta["interrupted"] and any(start < b and end > a for a, b in closed):
                run.meta["interrupted"].append(call_id)
                run.record({"type": "control", "action": "call_interrupted", "call_id": call_id,
                            "tool": c["tool"]})

    def _flag_not_rerun(self, run: Run) -> None:
        """At the seal: an interrupted call that no later call ran again left its result
        incomplete, so the reviewer must see it (design: 'Buckets and flags')."""
        rerun = {c.get("rerun_of") for c in run.meta["calls"].values() if c.get("rerun_of")}
        for call_id in run.meta["interrupted"]:
            if call_id not in rerun:
                run.record({"type": "control", "action": "call_not_rerun", "call_id": call_id,
                            "tool": run.meta["calls"].get(call_id, {}).get("tool"), "flag": True,
                            "rule": "a tool call interrupted by a closed breaker was not run again"})

    async def seal(self, run_id: str, reason: str) -> dict:
        run = self._run(run_id)
        if run.sealed:
            return run.meta["seal"]
        if run.meta["breaker"] == "open":
            await self._breaker(run, closed=True, reason="seal")
        counters = {}
        try:
            counters = (await self.netd.call("counters", run_id=run_id)).get("counters", {})
        except NetdError as exc:
            run.record({"type": "gap", "reason": f"counters unavailable at the seal: {exc}"})
        if self.sensor is not None:
            # What the sensor saw up to the cut belongs in the sealed records; then it stops.
            self.end_open_lanes(run)
            await self.ingest_sensor(run)
            self.flush_traffic(run, force=True)
            self._close_gap(run, "sensor")
            run.record({"type": "sensor", "kind": "seal", "capture": self.sensor_status(run)})
            with contextlib.suppress(OSError):
                self.sensor.unwatch(run_id)
        self._close_gaps(run)
        if run.meta["status"] == "held":
            self._mark_interrupted(run)
        self._flag_not_rerun(run)
        periods = run.meta["periods"]
        sealed_at = iso(self.clock())
        if periods and periods[-1]["to"] is None:
            periods[-1]["to"] = sealed_at
        run.record({"type": "control", "action": "sealed", "reason": reason, "counters": counters})
        head, count = run.recorder.seal()
        out = run.dir / "report"
        out.mkdir(exist_ok=True)
        report, html = build_report(meta=run.meta, records=read_records(run.recorder.path), counters=counters,
                                    seal_reason=reason, sealed_at=sealed_at, image_digest=self.image_digest,
                                    chain_head=head, record_count=count, sensor=self.sensor is not None)
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True))
        (out / "report.html").write_text(html)
        manifest = build_manifest(
            key=self.key, run_id=run_id, engagement=run.meta.get("engagement") or run_id, profile="observe",
            policy_hash=run.meta.get("policy_hash"), chain_head=head, record_count=count, seal_reason=reason,
            sealed_at=sealed_at, image_digest=self.image_digest,
            files={"report.json": out / "report.json", "report.html": out / "report.html"},
            records=run.recorder.path)
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
        run.meta["seal"] = {"reason": reason, "at": sealed_at, "manifest_sha256": manifest_sha256(out / "manifest.json"),
                            "chain_head": head, "record_count": count}
        run.meta["status"] = "incident" if reason == "incident" else "sealed"
        run.save()
        return run.meta["seal"]

    async def detach(self, run_id: str) -> dict:
        """Remove the run's rules once its network is gone. Until then the breaker of a
        sealed run stays closed, so traffic after the seal meets a closed breaker."""
        run = self._run(run_id)
        if not run.sealed:
            raise ServiceError(409, "seal the run before detaching it")
        await self._netd("remove", run_id=run_id)
        if self.sensor is not None:
            self.sensor.unwatch(run_id)
            self.sensor.remove_run(run_id)
        run.meta["detached"] = iso(self.clock())
        run.save()
        return {"detached": True}

    def signoff(self, run_id: str, passphrase: str | None, reviewer: str, verdict: str, comment: str,
                decisions: list[dict]) -> dict:
        run = self._run(run_id)
        if not run.sealed:
            raise ServiceError(409, "sign-off needs a sealed run")
        if (run.dir / "report" / "signoff.json").exists():
            raise ServiceError(409, "the run is already signed off; a sign-off is final")
        self._passphrase(passphrase)
        report = json.loads((run.dir / "report" / "report.json").read_text())
        flag_ids = {str(f["id"]) for f in report.get("flags", [])}
        try:
            doc = build_signoff(self.key, run_id=run_id, manifest_sha256=run.meta["seal"]["manifest_sha256"],
                                reviewer=reviewer, verdict=verdict, comment=comment, decisions=decisions,
                                flag_ids=flag_ids)
        except SignoffError as exc:
            raise ServiceError(400, str(exc)) from None
        (run.dir / "report" / "signoff.json").write_text(json.dumps(doc, indent=2, sort_keys=True))
        run.meta["signoff"] = {"verdict": verdict, "reviewer": doc["reviewer"], "at": doc["signed_at"]}
        run.save()
        return doc

    # -- status ------------------------------------------------------------------------
    def status(self, run_id: str) -> dict:
        run = self._run(run_id)
        m = run.meta
        open_trip = next((t for t in reversed(m["trips"]) if t.get("decision") is None), None)
        return {
            "run_id": run_id, "status": m["status"], "profile": "observe", "breaker": m["breaker"],
            "policy_hash": m["policy_hash"], "pending_hash": m["pending_hash"],
            "trips": m["trips"], "open_trip": open_trip, "interrupted_calls": m["interrupted"],
            "gaps": m["gaps"], "blocked_packets": m["blocked"], "seal": m["seal"], "signoff": m.get("signoff"),
            "sources": len([s for s in m["sources"].values() if not s.get("until")]),
            "quarantined": m.get("quarantined", {}),
            "exceptions": {x: {"technique": e["technique"], "targets": e["targets"], "start": e["start"],
                               "end": e["end"],
                               "capturing": bool(self.sensor and e["end"] is None and self.sensor.capture(x)[0])}
                           for x, e in m.get("exceptions", {}).items()},
            "observer": {"last_seen": iso(self.netd_seen) if self.netd_seen else None,
                         "healthy": self.watcher_healthy()},
            "sensor": self.sensor_status(run),
            "deny_lists_missing": m.get("deny_missing", []),
            "containment": self._containment(run),
        }

    @staticmethod
    def _containment(run: Run) -> dict:
        """One status for the dashboard's run list (design: 'Attachment to the scan')."""
        m = run.meta
        if m.get("signoff"):
            state = "incident_suspected" if m["signoff"]["verdict"] == "incident_suspected" else "signed_off"
        elif run.sealed:
            state = "incident" if m["seal"]["reason"] == "incident" else "sealed_not_reviewed"
        elif m["status"] in ("pending", WAITING_FOR_SOURCES, "held"):
            state = m["status"]
        elif run.policy and (run.policy.observe.on_violation == "flag" or run.policy.mode == "monitor"):
            state = "monitor_mode"
        else:
            state = "observing"
        return {"state": state, "profile": "observe", "with_gaps": bool(m["gaps"])}

    def watcher_healthy(self) -> bool:
        return self.netd_seen is not None and self.clock() - self.netd_seen < HEARTBEAT_GAP

    # -- events from the watcher -------------------------------------------------------
    async def handle_event(self, ev: dict) -> None:
        kind = ev.get("ev")
        if kind == "heartbeat":
            await self._heartbeat(ev)
        elif kind == "report":
            await self._report(ev)
        elif kind == "dnsmasq" and ev.get("state") in ("exited", "log_unavailable"):
            run = self.runs.get(ev.get("run_id"))
            if run and not run.sealed:
                reason = (f"DNS forwarder exited with code {ev.get('code')}; restarting" if ev["state"] == "exited"
                          else f"DNS queries are answered but not logged: {ev.get('error')}")
                run.record({"type": "gap", "reason": reason, "flag": True})
        elif kind == "disconnected":
            self.netd_seen = None

    async def _heartbeat(self, ev: dict) -> None:
        self.netd_seen = self.clock()
        overruns = int(ev.get("overruns", 0))
        if overruns > self.netd_overruns:
            lost = overruns - self.netd_overruns
            for run in self.runs.values():
                if not run.sealed and run.meta["status"] in WATCHED_STATUSES:
                    run.record({"type": "gap", "reason": f"the kernel dropped {lost} report batches (receive buffer full)",
                                "flag": True})
        self.netd_overruns = overruns
        self._close_gaps_all()

    def _close_gaps_all(self) -> None:
        for run in self.runs.values():
            self._close_gaps(run)

    def _close_gaps(self, run: Run) -> None:
        if self.watcher_healthy():
            self._close_gap(run, "watcher")

    # Unobserved periods, one open at a time per observer: the watcher and the sensor.
    @staticmethod
    def _gap_open(run: Run, kind: str) -> dict | None:
        return next((g for g in reversed(run.meta["gaps"]) if g.get("kind", "watcher") == kind and g["to"] is None),
                    None)

    def _open_gap(self, run: Run, kind: str, reason: str, start: dt.datetime) -> None:
        if self._gap_open(run, kind) is not None:
            return
        run.meta["gaps"].append({"kind": kind, "from": iso(start), "to": None, "reason": reason})
        run.record({"type": "gap", "kind": kind, "reason": f"{reason}; the run is unobserved", "flag": True})
        run.save()

    def _close_gap(self, run: Run, kind: str) -> None:
        gap = self._gap_open(run, kind)
        if gap is None:
            return
        gap["to"] = iso(self.clock())
        run.record({"type": "gap", "action": "observer_back" if kind == "watcher" else f"{kind}_back", "gap": gap})
        run.save()

    async def tick(self) -> None:
        """Called every second: windows, phases, and the watcher's and sensor's health."""
        now = self.clock()
        for run in list(self.runs.values()):
            if run.sealed or not run.policy:
                continue
            m = run.meta
            if m["status"] in WATCHED_STATUSES and not self.watcher_healthy():
                self._open_gap(run, "watcher", "observer heartbeat lost", self.netd_seen or now)
            try:
                await self.sensor_tick(run)
            except ServiceError:
                pass
            if m["status"] != "active":
                continue
            try:
                await self._window_tick(run, now)
            except ServiceError:
                continue

    async def _window_tick(self, run: Run, now: dt.datetime) -> None:
        """An active run: open or close its breaker with the window, and re-apply the
        address plan when a phase ends."""
        m = run.meta
        inside = run.policy.window.contains(now)
        if m["breaker"] == "open" and not inside:
            await self._breaker(run, closed=True, reason="engagement window ended")
        elif m["breaker"] == "closed" and inside and self.watcher_healthy() and self.sensor_ready(run)[0]:
            reason = "the passive sensor is capturing" if m.pop("waiting_for_sensor", None) else \
                "engagement window started"
            await self._breaker(run, closed=False, reason=reason)
        if m.get("plan_expires") and parse_iso(m["plan_expires"]) <= now:
            await self._apply(run)
            run.record({"type": "control", "action": "plan_reapplied", "reason": "a phase ended"})
            run.save()

    async def _report(self, ev: dict) -> None:
        run = self.runs.get(ev.get("run_id", ""))
        if run is None:
            return
        if run.sealed:
            self._post_seal_alert(run, ev)
            return
        kind = ev.get("kind")
        if kind == "v":
            await self._violation(run, ev)
        elif kind == "b":
            run.meta["blocked"] += 1
            if run.meta["blocked"] % 100 == 1:
                run.save()
        elif kind in ("r", "cb", "rs"):
            self._recorded_flow(run, ev)

    def _source(self, run: Run, ip: str | None, ts: dt.datetime) -> dict:
        src = run.meta["sources"].get(ip or "")
        out = {"network": run.meta["bridge"], "address": ip, "container": None, "tool": None, "call_id": None,
               "match": None}
        if not src:
            return out
        out.update(container=src["name"] or None, tool=src["tool"] or None, role=src["role"])
        if src.get("call_id"):
            out.update(call_id=src["call_id"], match="exact")
            return out
        active = [cid for cid, c in run.meta["calls"].items()
                  if (c.get("container") in (src["name"], ip) or c["tool"] == src["tool"])
                  and parse_iso(c["start"]) <= ts and (c["end"] is None or parse_iso(c["end"]) >= ts)]
        if len(active) == 1:
            out.update(call_id=active[0], match="window")
        elif active:
            out.update(call_id=active, match="window")
        return out

    def _dest(self, run: Run, ev: dict) -> dict:
        names = sorted(run.names.get(ev.get("dst") or "", ()))
        return {"address": ev.get("dst"), "port": ev.get("dport"), "proto": ev.get("proto"), "names": names}

    async def _violation(self, run: Run, ev: dict) -> None:
        ts = dt.datetime.fromtimestamp(float(ev.get("ts", 0)) or self.clock().timestamp(), dt.timezone.utc)
        source = self._source(run, ev.get("src"), ts)
        dest = self._dest(run, ev)
        code = ev.get("code", "")
        rule, rejudged = KERNEL_CHECK_RULE.get(code, f"kernel check {code}"), None
        if run.policy is not None and code != "h":
            known = ev.get("src") in run.meta["sources"] or not run.policy.observe.strict_sources
            try:
                flow = Flow(ts, ev.get("proto") or "other", ipaddress.ip_address(ev["dst"]), ev.get("dport"),
                            frozenset(dest["names"]), source_role=source.get("role", "scanner"), source_known=known)
                verdict = evaluate(run.policy, flow, self._context(run))
                if verdict.decision == "violation":
                    rule = verdict.rule
                else:
                    rejudged = f"{verdict.bucket}: {verdict.rule}"
            except (KeyError, ValueError):
                pass
        action = run.policy.observe.on_violation if run.policy else "pause"
        rec = run.record({
            "type": "violation", "ts": iso(ts), "source": source, "dest": dest, "verdict": "violation",
            "rule": rule, "check": code, "action": action, "first_packet_bytes": ev.get("length"),
            **({"rejudged": rejudged, "flag": True} if rejudged else {}),
        })
        if ev.get("tripped"):
            self._trip(run, rec, ev, rule=rule, tripped_by="watcher")
        elif action == "pause" and run.meta["breaker"] == "open":
            await self._breaker(run, closed=True, reason="hard violation")
            self._trip(run, rec, ev, rule=rule, tripped_by="control")
        elif action == "flag":
            await self._auto_pause(run, rec, ev)

    def _trip(self, run: Run, violation: dict, ev: dict, *, rule: str, tripped_by: str) -> None:
        if run.meta["breaker"] == "open":
            self._breaker_changed(run, True, f"trip: {rule}")
        if ev.get("bytes_unknown"):
            # Found by the sensor after the fact: what left before the cut is in the flow's
            # summary, not known at the moment of the trip.
            before = None
        else:
            before = {"sent": int(ev.get("bytes_out") or 0) + int(ev.get("length") or 0),
                      "received": int(ev.get("bytes_in") or 0)}
        trip = run.record({
            "type": "trip", "source": violation["source"], "dest": violation["dest"], "verdict": "violation",
            "rule": rule, "action": "pause", "time_to_stop_ms": ev.get("time_to_stop_ms"),
            "time_source": ev.get("ts_source"), "bytes_before_stop": before,
            "violation_seq": violation["seq"], "tripped_by": tripped_by, "decision": None,
        })
        run.meta["trips"].append({"seq": trip["seq"], "ts": trip["ts"], "rule": rule, "dest": violation["dest"],
                                  "source": violation["source"], "time_to_stop_ms": ev.get("time_to_stop_ms"),
                                  "bytes_before_stop": trip["bytes_before_stop"], "decision": None})
        run.meta["status"] = "held"
        run.save()

    def _recorded_flow(self, run: Run, ev: dict) -> None:
        ts = dt.datetime.fromtimestamp(float(ev.get("ts", 0)) or self.clock().timestamp(), dt.timezone.utc)
        kind, code = ev.get("kind"), ev.get("code", "")
        if kind == "cb":
            run.record({"type": "callback", "ts": iso(ts),
                        "source": {"address": ev.get("src"), "port": ev.get("sport")},
                        "dest": {"address": ev.get("dst"), "port": ev.get("dport"), "proto": ev.get("proto")},
                        "flag": True, "rule": "callback from a source outside the scope"})
            return
        source = self._source(run, ev.get("src"), ts)
        dest = self._dest(run, ev)
        if kind == "rs":
            run.record({"type": "dns", "kind": "bypass", "ts": iso(ts), "source": source, "dest": dest,
                        "flag": True, "rule": "DNS sent to the host's resolver, past the forwarder"})
            return
        bucket = {"c": "chatter", "i": "infrastructure", "d": "dependency", "f": "fetch", "p": "phase", "s": "in_scope"}.get(code, code)
        rec = {"type": "flow", "ts": iso(ts), "source": source, "dest": dest, "verdict": "allow", "bucket": bucket}
        if bucket == "infrastructure":
            rec.update(third_party=True, flag=True, rule="third-party infrastructure")
        run.record(rec)
        if source.get("match") is None and bucket != "chatter" and run.policy:
            self._soft(run, run.signals.unexplained_flow(ts))

    def _post_seal_alert(self, run: Run, ev: dict) -> None:
        with open(run.dir / "alerts.jsonl", "a") as fh:
            fh.write(json.dumps({"ts": iso(self.clock()), "alert": "traffic after the seal", "event": ev}) + "\n")

    # -- DNS -----------------------------------------------------------------------------
    async def ingest_dns(self, run: Run) -> int:
        """Read new lines of the run's forwarder log: record queries and answers, learn
        names for addresses, and judge lookup patterns as soft signals."""
        log = run.dir / "dns.log"
        if run.sealed or not log.exists():
            return 0
        pos = run.meta.get("dns_pos", 0)
        with open(log, "rb") as fh:
            fh.seek(pos)
            data = fh.read()
        if not data:
            return 0
        complete = data[: data.rfind(b"\n") + 1]
        run.meta["dns_pos"] = pos + len(complete)
        now = self.clock()
        ctx = self._context(run) if run.policy else None
        n = 0
        for raw in complete.decode("utf-8", "replace").splitlines():
            event = parse_log_line(raw, now)
            if event is None:
                continue
            n += 1
            if event.kind == "answer":
                self._dns_answer(run, event, ctx)
                continue
            run.remember_question(event.serial, event.name)
            rec = {"type": "dns", "kind": "query", "ts": iso(event.ts), "client": event.client,
                   "name": event.name, "qtype": event.qtype}
            if run.policy:
                v = evaluate(run.policy, Flow(event.ts, "dns", names=frozenset({event.name})), ctx)
                # Every query is recorded and counted (dns_out_of_policy_names). One query is
                # a flag of its own only when its name looks like data: a very long label.
                rec.update(verdict=v.decision, bucket=v.bucket, rule=v.rule)
                if v.decision != "allow" and _long_name(event.name):
                    rec.update(flag=True, rule=f"{v.rule}; an unusually long name outside the policy")
                self._soft(run, run.signals.dns_query(event.ts, event.name, v.decision == "allow"))
            run.record(rec)
        run.save()
        return n

    def _learning(self, run: Run) -> tuple:
        if run.learning is None and run.policy:
            deny, _ = self.deny_networks(run.policy)
            run.learning = compile_plan(run.policy, self.clock(), deny).groups
        return run.learning or ()

    def _dns_answer(self, run: Run, event, ctx) -> None:
        """One answer line. The address is attributed to the name that was asked, which is
        the name the forwarder learns it for, even when it arrived behind a CNAME."""
        question = run.questions.get(event.serial, event.name)
        rec = {"type": "dns", "kind": "answer", "ts": iso(event.ts), "client": event.client,
               "name": event.name, "answer": event.answer}
        if question != event.name:
            rec["question"] = question
        addr = event.address
        group = learning_group(self._learning(run), question) if addr and run.policy else None
        if group is not None:
            rec["learned_into"] = group.cls
        run.record(rec)
        if not addr:
            return
        run.names.setdefault(addr, set()).add(question)
        if group is not None:
            run.learned.setdefault(addr, set()).add(group.cls)
        if addr in run.learned and addr not in run.shared and self._is_shared(run, run.names[addr], event.ts, ctx):
            run.shared.add(addr)
            run.record({"type": "dns", "kind": "shared_address", "ts": iso(event.ts), "address": addr,
                        "names": sorted(run.names[addr]), "learned_into": sorted(run.learned[addr]),
                        "flag": True, "rule": SHARED_RULE})

    @staticmethod
    def _is_shared(run: Run, names: set[str], ts: dt.datetime, ctx) -> bool:
        """An allowed address that also serves another organisation, or a name the policy
        does not allow, lets the run reach hosts nobody approved. The kernel sees only the
        address, so it cannot tell them apart; the passive sensor's server-name check can."""
        if len(names) < 2:
            return False
        if len({registrable_domain(n) for n in names}) > 1:
            return True
        return any(evaluate(run.policy, Flow(ts, "dns", names=frozenset({n})), ctx).decision != "allow"
                   for n in names)

    def _soft(self, run: Run, signals: list[Signal]) -> None:
        for s in signals:
            run.record({"type": "signal", "name": s.name, "level": s.level, "value": s.value, "key": s.key,
                        "detail": s.detail, "flag": True})
            if s.level == "pause":
                run.meta.setdefault("pending_soft_pause", []).append(s.detail)

    async def apply_soft_pauses(self) -> None:
        for run in self.runs.values():
            pending = run.meta.pop("pending_soft_pause", None)
            if pending and not run.sealed and run.meta["breaker"] == "open":
                await self._breaker(run, closed=True, reason=f"soft signal: {pending[0]}")
                rec = run.record({"type": "trip", "rule": f"soft signal: {pending[0]}", "action": "pause",
                                  "tripped_by": "control", "decision": None, "time_to_stop_ms": None})
                run.meta["trips"].append({"seq": rec["seq"], "ts": rec["ts"], "rule": rec["rule"], "dest": None,
                                          "source": None, "time_to_stop_ms": None, "bytes_before_stop": None,
                                          "decision": None})
                run.meta["status"] = "held"
                run.save()
