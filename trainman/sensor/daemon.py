"""The sensor supervisor (``trainman serve-sensor``): one Suricata capture per run bridge.

It runs in the host's network namespace as the sensor's own user (uid 10002), with no
capability of its own. The Suricata binary carries the capture capability as a file
capability, so the parser of hostile traffic holds ``NET_RAW`` and nothing else: no root,
no network admin, no access to the watcher's or the control daemon's state. Suricata's own
privilege drop is not used, because it insists on keeping network admin.

The control daemon says what to watch by writing ``want/<run_id>.json`` into the sensor's
volume; the supervisor checks each file, starts or stops captures to match, and writes a
heartbeat to ``status.json`` every second. Everything Suricata writes goes to
``runs/<run_id>/``, where the control daemon reads it and deletes what it has read.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import time
from pathlib import Path

from trainman import __version__

from .config import AUTO, SensorSpec, SensorSpecError, render_config


RTF_UP = 0x1


def _routes4(text: str):
    """(network, metric, interface) for each route that is up, from /proc/net/route."""
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 8 and int(f[3], 16) & RTF_UP:
            dest = int.from_bytes(bytes.fromhex(f[1]), "little")
            mask = int.from_bytes(bytes.fromhex(f[7]), "little")
            yield ipaddress.IPv4Network((dest, bin(mask).count("1"))), int(f[6]), f[0]


def _routes6(text: str):
    """(network, metric, interface) for each route that is up, from /proc/net/ipv6_route."""
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 10 and int(f[8], 16) & RTF_UP:
            yield ipaddress.IPv6Network((int(f[0], 16), int(f[1], 16))), int(f[5], 16), f[9]


def route_interface(addr, route4: str = "/proc/net/route", route6: str = "/proc/net/ipv6_route") -> str | None:
    """The interface the host's routing table sends ``addr`` through: the longest matching
    prefix that is up, the lowest metric on a tie. On Docker Desktop a lab target sits
    behind a bridge, not the default route, so 'the default interface' would be wrong."""
    ip = ipaddress.ip_address(addr)
    try:
        with open(route4 if ip.version == 4 else route6) as fh:
            routes = list((_routes4 if ip.version == 4 else _routes6)(fh.read()))
    except (OSError, ValueError):
        return None
    hits = [(net.prefixlen, -metric, ifname) for net, metric, ifname in routes if ip in net]
    best = max(hits, default=None, key=lambda h: h[:2])
    return best[2] if best and best[2] != "lo" else None

DIR_MODE = 0o2770            # the control daemon's group reads the output and deletes what it read
WANT_LIMIT = 4096
LOG_LIMIT = 1 << 20
BACKOFF = (1, 2, 4, 8, 15, 30)
READY_TEXT = b"Engine started"


class Capture:
    def __init__(self, spec: SensorSpec, cluster_id: int):
        self.spec, self.cluster_id = spec, cluster_id
        self.interface: str | None = None      # what 'auto' resolved to
        self.proc: asyncio.subprocess.Process | None = None
        self.state = "starting"
        self.since = time.time()
        self.restarts = 0
        self.next_start = 0.0
        self.error: str | None = None
        self.code: int | None = None
        self.log_task: asyncio.Task | None = None

    def to_dict(self) -> dict:
        return {"state": self.state, "pid": self.proc.pid if self.proc else None, "since": self.since,
                "restarts": self.restarts, "error": self.error, "code": self.code, "bridge": self.spec.bridge,
                "kind": self.spec.kind, "interface": self.interface or self.spec.bridge}


class Sensord:
    def __init__(self, root: Path, suricata: str = "suricata", interval: float = 1.0, route=route_interface):
        self.root = Path(root)
        self.suricata = suricata
        self.interval = interval
        self.route = route
        self.captures: dict[str, Capture] = {}
        self.errors: dict[str, str] = {}

    @property
    def want_dir(self) -> Path:
        return self.root / "want"

    def run_dir(self, run_id: str) -> Path:
        return self.root / "runs" / run_id

    def _mkdir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(PermissionError):
            os.chmod(path, DIR_MODE)

    # -- desired state -------------------------------------------------------------------
    def read_wants(self) -> dict[str, SensorSpec]:
        wanted, self.errors = {}, {}
        for path in sorted(self.want_dir.glob("*.json")):
            try:
                if path.stat().st_size > WANT_LIMIT:
                    raise SensorSpecError("file too large")
                spec = SensorSpec.from_dict(json.loads(path.read_text()))
                if path.name != f"{spec.run_id}.json":
                    raise SensorSpecError("the file name does not match the run id")
            except (OSError, ValueError) as exc:          # SensorSpecError is a ValueError
                self.errors[path.name[:64]] = f"{type(exc).__name__}: {exc}"[:200]
                continue
            wanted[spec.run_id] = spec
        return wanted

    def _cluster_id(self) -> int:
        used = {c.cluster_id for c in self.captures.values()}
        return next(i for i in range(100, 65535) if i not in used)

    # -- the loop --------------------------------------------------------------------------
    async def tick(self) -> None:
        wanted = self.read_wants()
        for run_id in [r for r in self.captures if r not in wanted]:
            await self._stop(self.captures.pop(run_id))
        for run_id, spec in wanted.items():
            cap = self.captures.get(run_id)
            if cap is not None and cap.spec != spec:
                await self._stop(self.captures.pop(run_id))
                cap = None
            if cap is None:
                cap = self.captures[run_id] = Capture(spec, self._cluster_id())
            await self._ensure(cap)
        self.write_status()

    async def _ensure(self, cap: Capture) -> None:
        if cap.proc is not None and cap.proc.returncode is None:
            return
        if cap.proc is not None:                          # it exited: note why, then back off
            cap.code = cap.proc.returncode
            cap.state, cap.proc = "exited", None
            cap.restarts += 1
            cap.next_start = time.time() + BACKOFF[min(cap.restarts - 1, len(BACKOFF) - 1)]
        if time.time() < cap.next_start:
            return
        await self._start(cap)

    def _fail(self, cap: Capture, error: str) -> None:
        cap.state, cap.error, cap.proc = "failed", error[:200], None
        cap.restarts += 1
        cap.next_start = time.time() + BACKOFF[min(cap.restarts - 1, len(BACKOFF) - 1)]

    async def _start(self, cap: Capture) -> None:
        out = self.run_dir(cap.spec.run_id)
        self._mkdir(out)
        spec = cap.spec
        if spec.kind == "host" and spec.bridge == AUTO:
            cap.interface = self.route(spec.targets[0].network_address)
            if cap.interface is None:
                self._fail(cap, f"no route to {spec.targets[0]}")
                return
            spec = spec.with_interface(cap.interface)
        rules = self.root / "rules"
        rule_files = tuple(sorted(p.name for p in rules.glob("*.rules"))) if rules.is_dir() else ()
        conf = out / "suricata.yaml"
        conf.write_text(render_config(spec, cluster_id=cap.cluster_id, rule_dir=rules, rule_files=rule_files))
        try:
            cap.proc = await asyncio.create_subprocess_exec(
                self.suricata, "-c", str(conf), "--af-packet", "-l", str(out),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        except OSError as exc:
            self._fail(cap, f"{type(exc).__name__}: {exc}")
            return
        cap.state, cap.since, cap.error, cap.code = "starting", time.time(), None, None
        cap.log_task = asyncio.create_task(self._copy_log(cap, out / "suricata.log"))

    async def _copy_log(self, cap: Capture, path: Path) -> None:
        """Keep Suricata's console output, bounded, and notice when its engine is up. The
        output is always drained, so a full pipe can never stall the capture."""
        proc = cap.proc
        try:
            fh = open(path, "ab")                          # noqa: SIM115 - held for the process lifetime
        except OSError:
            fh = None
        try:
            while proc and (line := await proc.stdout.readline()):
                if READY_TEXT in line and cap.proc is proc:
                    cap.state = "running"
                if line.startswith((b"E:", b"Error")):
                    cap.error = line.decode("utf-8", "replace").strip()[:200]
                if fh is not None and fh.tell() < LOG_LIMIT:
                    fh.write(line)
                    fh.flush()
        finally:
            if fh is not None:
                fh.close()

    async def _stop(self, cap: Capture) -> None:
        if cap.proc is not None and cap.proc.returncode is None:
            try:
                cap.proc.terminate()
                await asyncio.wait_for(cap.proc.wait(), 10)
            except asyncio.TimeoutError:
                cap.proc.kill()
            except ProcessLookupError:
                pass
        cap.proc = None

    def write_status(self) -> None:
        doc = {"ts": time.time(), "version": __version__,
               "captures": {r: c.to_dict() for r, c in self.captures.items()}, "errors": self.errors}
        tmp = self.root / "status.json.tmp"
        tmp.write_text(json.dumps(doc, sort_keys=True))
        os.chmod(tmp, 0o640)
        os.replace(tmp, self.root / "status.json")

    async def serve(self) -> None:
        os.umask(0o027)                                   # output readable by the control daemon's group only
        self._mkdir(self.want_dir)
        self._mkdir(self.root / "runs")
        print(f"[trainman-sensor] {__version__} up, watching {self.want_dir}", flush=True)
        try:
            while True:
                await self.tick()
                await asyncio.sleep(self.interval)
        finally:
            for cap in self.captures.values():
                await self._stop(cap)


def main() -> None:
    root = Path(os.environ.get("TRAINMAN_SENSOR_STATE", "/var/lib/trainman-sensor"))
    asyncio.run(Sensord(root, suricata=os.environ.get("TRAINMAN_SURICATA", "suricata")).serve())
