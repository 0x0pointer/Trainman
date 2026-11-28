"""netd: the privileged half of the observer (design: 'Watcher', 'Resolver').

Runs in the host's network namespace (on Docker Desktop: the VM's) with network admin.
It loads Trainman's own nftables table, applies run specs it receives as plain data,
opens and closes breakers, reads the kernel's NFLOG reports and supervises one DNS
forwarder per run. It never parses traffic content and never parses the policy.

Hard violations are deterministic, so netd closes the breaker on them itself, before
it tells anyone (FR-44: the stop must not depend on agent-smith, the client or the
model, and here not even on the control daemon). Soft signals and every decision belong
to the control daemon.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import re
import time
from pathlib import Path

from trainman import __version__
from trainman.resolver.dnsmasq import host_upstreams, render_config

from .nflog import NflogSocket, Report
from .nft import NftError, NftRunner
from .watcher import (
    NFLOG_BREAKER, NFLOG_RECORD, NFLOG_VIOLATION, RunSpec, SpecError, render_base, render_breaker,
    render_purge, render_remove, render_run, run_objects, run_prefix,
)

_DNSMASQ_PREFIX = re.compile(r"^dnsmasq(\[\d+\])?: ")
RUNS_FILE = "runs.json"
# The control daemon runs unprivileged in this group; it may use the socket and read the
# DNS logs, nobody else on the volume may.
SHARED_GID = int(os.environ.get("TRAINMAN_GID", "10001"))


def _share(path: Path, mode: int) -> None:
    try:
        os.chown(path, -1, SHARED_GID)
    except PermissionError:
        pass
    os.chmod(path, mode)


class RunEntry:
    def __init__(self, idx: int, raw: dict, spec: RunSpec, breaker_closed: bool):
        self.idx, self.raw, self.spec, self.breaker_closed = idx, raw, spec, breaker_closed
        self.dnsmasq: asyncio.subprocess.Process | None = None
        self.dns_config = ""
        self.viol_base = {"vb_out": 0, "vb_in": 0}
        self.log_task: asyncio.Task | None = None


class Netd:
    def __init__(self, state_dir: Path, socket_path: Path, nft: NftRunner | None = None,
                 resolv_conf: str = "/etc/resolv.conf", dnsmasq: str = "dnsmasq", nflog=True):
        self.state = Path(state_dir)
        self.dir = self.state / "netd"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.socket_path = Path(socket_path)
        self.nft = nft or NftRunner()
        self.dnsmasq_bin = dnsmasq
        self.upstreams = host_upstreams(Path(resolv_conf).read_text()) if Path(resolv_conf).exists() else []
        self.runs: dict[str, RunEntry] = {}
        self.by_idx: dict[int, str] = {}
        self.subscribers: set[asyncio.StreamWriter] = set()
        self.use_nflog = nflog
        self.nflog: NflogSocket | None = None
        self.tasks: set[asyncio.Task] = set()

    # -- persistence -------------------------------------------------------------------
    def _save(self) -> None:
        data = {rid: {"idx": e.idx, "raw": e.raw, "breaker_closed": e.breaker_closed} for rid, e in self.runs.items()}
        tmp = self.dir / f"{RUNS_FILE}.tmp"
        tmp.write_text(json.dumps(data, indent=2))
        os.replace(tmp, self.dir / RUNS_FILE)

    def _spawn(self, coro) -> asyncio.Task:
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def _next_idx(self) -> int:
        return max(self.by_idx, default=0) + 1

    # -- start ---------------------------------------------------------------------------
    async def start(self) -> None:
        self.nft.run(render_base())
        runs_file = self.dir / RUNS_FILE
        saved = json.loads(runs_file.read_text()) if runs_file.exists() else {}
        closed_now = self.nft.map_keys("brk_fwd_in")
        # Objects of runs this watcher does not know are left over from an earlier install
        # or volume. Remove them before anything is created, so no run inherits them.
        purge = render_purge(self.nft.table_objects(), keep={s["idx"] for s in saved.values()})
        if purge:
            self.nft.run(purge)
        for run_id, s in saved.items():
            # Adopt: re-apply each run as it was. A breaker that is closed in the kernel or in
            # the saved state stays closed; nothing opens on a restart.
            closed = s["breaker_closed"] or s["raw"]["bridge"] in closed_now
            await self._apply(s["raw"], idx=s["idx"], breaker_closed=closed)
        if self.use_nflog:
            self.nflog = NflogSocket((NFLOG_VIOLATION, NFLOG_BREAKER, NFLOG_RECORD))
            asyncio.get_running_loop().add_reader(self.nflog.fileno(), self._on_nflog)
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        if self.socket_path.exists():
            self.socket_path.unlink()
        self.server = await asyncio.start_unix_server(self._client, path=str(self.socket_path), limit=1 << 22)
        _share(self.socket_path, 0o660)
        self._spawn(self._heartbeat())
        self._spawn(self._supervise())

    # -- requests ------------------------------------------------------------------------
    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                try:
                    req = json.loads(line)
                except ValueError:
                    break
                if req.get("op") == "subscribe":
                    self.subscribers.add(writer)
                    await self._send(writer, {"ev": "hello", "version": __version__})
                    await reader.read()          # hold the connection until the peer closes it
                    break
                try:
                    reply = await self.handle(req)
                except Exception as exc:  # the caller must always get an answer, never a dropped connection
                    print(f"[trainman-netd] {req.get('op')} failed: {type(exc).__name__}: {exc}", flush=True)
                    reply = {"ok": False, "error": f"internal error: {type(exc).__name__}: {exc}"}
                writer.write(json.dumps({"id": req.get("id"), **reply}).encode() + b"\n")
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            self.subscribers.discard(writer)
            writer.close()

    async def handle(self, req: dict) -> dict:
        op = req.get("op")
        try:
            if op == "ping":
                return {"ok": True, "version": __version__, "runs": len(self.runs)}
            if op == "apply":
                entry = await self._apply(req["run"])
                return {"ok": True, "idx": entry.idx}
            if op == "breaker":
                changed = self._set_breaker(self._entry(req["run_id"]), bool(req["closed"]))
                return {"ok": True, "changed": changed}
            if op == "counters":
                e = self._entry(req["run_id"])
                return {"ok": True, "counters": self.nft.counters(run_prefix(e.idx))}
            if op == "remove":
                await self._remove(self._entry(req["run_id"]))
                return {"ok": True}
            return {"ok": False, "error": f"unknown op {op!r}"}
        except (KeyError, NftError, ValueError, OSError) as exc:  # SpecError is a ValueError
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def _entry(self, run_id: str) -> RunEntry:
        if run_id not in self.runs:
            raise KeyError(f"unknown run {run_id}")
        return self.runs[run_id]

    async def _apply(self, raw: dict, idx: int | None = None, breaker_closed: bool | None = None) -> RunEntry:
        run_id = raw.get("run_id") if isinstance(raw, dict) else None
        existing = self.runs.get(run_id)
        if idx is None:
            idx = existing.idx if existing else self._next_idx()
        spec = RunSpec.from_dict(raw, idx, resolvers=tuple(self.upstreams))
        if existing and existing.spec.bridge != spec.bridge:
            raise SpecError("a run cannot move to another bridge")
        sets = {s for s in self.nft.set_names() if s.startswith(run_prefix(idx))}
        self.nft.run(render_run(spec, existing_sets=sets))
        if breaker_closed is not None:
            closed = breaker_closed
        elif existing:
            closed = existing.breaker_closed
        else:
            closed = True                       # a new run starts with its breaker closed
        entry = existing or RunEntry(idx, raw, spec, closed)
        entry.raw, entry.spec = raw, spec
        self.runs[spec.run_id], self.by_idx[idx] = entry, spec.run_id
        # A new run starts with its breaker closed; an adopted one keeps its state.
        if closed and spec.bridge not in self.nft.map_keys("brk_fwd_in"):
            self.nft.run(render_breaker(idx, spec.bridge, True))
        entry.breaker_closed = closed
        self._save()
        await self._dns(entry)
        return entry

    def _set_breaker(self, e: RunEntry, closed: bool) -> bool:
        in_kernel = e.spec.bridge in self.nft.map_keys("brk_fwd_in")
        if in_kernel == closed:
            e.breaker_closed = closed
            self._save()
            return False
        self.nft.run(render_breaker(e.idx, e.spec.bridge, closed))
        e.breaker_closed = closed
        if not closed:
            c = self.nft.counters(run_prefix(e.idx))
            e.viol_base = {"vb_out": c.get("vb_out", {}).get("bytes", 0), "vb_in": c.get("vb_in", {}).get("bytes", 0)}
        self._save()
        return True

    async def _remove(self, e: RunEntry) -> None:
        await self._stop_dns(e)
        sets, chains, counters = run_objects(e.spec)
        present = self.nft.set_names()
        self.nft.run(render_remove(e.idx, e.spec.bridge, [s for s in sets if s in present], chains, counters,
                                   breaker_closed=e.spec.bridge in self.nft.map_keys("brk_fwd_in")))
        self.runs.pop(e.spec.run_id, None)
        self.by_idx.pop(e.idx, None)
        self._save()

    # -- NFLOG ---------------------------------------------------------------------------
    def _on_nflog(self) -> None:
        for r in self.nflog.read():
            self._report(r)

    def _report(self, r: Report) -> None:
        run_id = self.by_idx.get(r.run_idx) if r.run_idx is not None else None
        if run_id is None:
            return
        e = self.runs[run_id]
        ev = {"ev": "report", "run_id": run_id, **r.to_dict(), "tripped": False}
        if r.kind == "v" and e.spec.on_violation == "pause" and not e.breaker_closed:
            # The fast path: close the breaker now, then report.
            try:
                self.nft.run(render_breaker(e.idx, e.spec.bridge, True))
                closed_at = time.time()
                e.breaker_closed = True
                self._save()
                c = self.nft.counters(run_prefix(e.idx))
                ev.update(tripped=True, ts_closed=closed_at, time_to_stop_ms=max(0.0, (closed_at - r.ts) * 1000),
                          bytes_out=c.get("vb_out", {}).get("bytes", 0) - e.viol_base["vb_out"],
                          bytes_in=c.get("vb_in", {}).get("bytes", 0) - e.viol_base["vb_in"])
            except NftError as exc:
                ev["trip_error"] = str(exc)
        self._broadcast(ev)

    def _broadcast(self, ev: dict) -> None:
        data = json.dumps(ev).encode() + b"\n"
        for w in list(self.subscribers):
            if w.is_closing():
                self.subscribers.discard(w)
                continue
            w.write(data)

    async def _send(self, writer: asyncio.StreamWriter, ev: dict) -> None:
        writer.write(json.dumps(ev).encode() + b"\n")
        await writer.drain()

    async def _heartbeat(self) -> None:
        while True:
            self._broadcast({"ev": "heartbeat", "ts": time.time(), "runs": len(self.runs),
                             "overruns": self.nflog.overruns if self.nflog else 0})
            await asyncio.sleep(1)

    # -- DNS forwarders ------------------------------------------------------------------
    def _run_dir(self, run_id: str) -> Path:
        return self.state / "runs" / run_id

    async def _dns(self, e: RunEntry) -> None:
        d = self._run_dir(e.spec.run_id)
        d.mkdir(parents=True, exist_ok=True)
        config = render_config(e.spec, "-", str(self.dir / f"dnsmasq-{e.idx}.pid"), self.upstreams)
        if config == e.dns_config and e.dnsmasq and e.dnsmasq.returncode is None:
            return
        await self._stop_dns(e)
        conf_path = self.dir / f"dnsmasq-{e.idx}.conf"
        conf_path.write_text(config)
        e.dns_config = config
        try:
            e.dnsmasq = await asyncio.create_subprocess_exec(
                self.dnsmasq_bin, "--keep-in-foreground", f"--conf-file={conf_path}",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        except FileNotFoundError:
            e.dnsmasq = None
            return
        e.log_task = self._spawn(self._copy_log(e, d / "dns.log"))

    async def _copy_log(self, e: RunEntry, path: Path) -> None:
        """Copy the forwarder's log lines to the run's dns.log, with a timestamp. The
        lines are not parsed here; the control daemon parses them.

        The forwarder's output is always drained, even when the log cannot be written:
        a full pipe would stall dnsmasq, and every DNS answer of the run with it."""
        proc = e.dnsmasq
        fh = None
        try:
            fh = open(path, "a", buffering=1)   # noqa: SIM115 - held for the process lifetime
            _share(path, 0o640)
        except OSError as exc:
            self._broadcast({"ev": "dnsmasq", "run_id": e.spec.run_id, "state": "log_unavailable",
                             "error": f"{type(exc).__name__}: {exc}"})
        try:
            while proc and (line := await proc.stderr.readline()):
                if fh is None:
                    continue
                text = _DNSMASQ_PREFIX.sub("", line.decode("utf-8", "replace").rstrip("\n"))
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%b %e %H:%M:%S")
                fh.write(f"{stamp} dnsmasq[{proc.pid}]: {text}\n")
        finally:
            if fh is not None:
                fh.close()

    async def _stop_dns(self, e: RunEntry) -> None:
        # dnsmasq drops to an unprivileged user after binding, so signalling it needs the
        # KILL capability (compose.yaml grants it).
        if e.dnsmasq and e.dnsmasq.returncode is None:
            try:
                e.dnsmasq.terminate()
                await asyncio.wait_for(e.dnsmasq.wait(), 5)
            except asyncio.TimeoutError:
                e.dnsmasq.kill()
            except ProcessLookupError:
                pass
        e.dnsmasq = None

    async def _supervise(self) -> None:
        while True:
            await asyncio.sleep(2)
            for e in list(self.runs.values()):
                if e.dnsmasq is not None and e.dnsmasq.returncode is not None:
                    self._broadcast({"ev": "dnsmasq", "run_id": e.spec.run_id, "state": "exited",
                                     "code": e.dnsmasq.returncode})
                    e.dns_config = ""
                    await self._dns(e)


async def serve(state_dir: Path, socket_path: Path) -> None:
    netd = Netd(state_dir, socket_path)
    await netd.start()
    print(f"[trainman-netd] {__version__} up: {len(netd.runs)} runs adopted, upstream resolvers {netd.upstreams}",
          flush=True)
    await asyncio.Event().wait()


def main() -> None:
    state = Path(os.environ.get("TRAINMAN_STATE", "/var/lib/trainman"))
    sock = Path(os.environ.get("TRAINMAN_NETD_SOCKET", state / "sock" / "netd.sock"))
    asyncio.run(serve(state, sock))
