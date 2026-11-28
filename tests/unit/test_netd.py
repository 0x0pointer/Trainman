import asyncio
import re

import pytest

from trainman.enforcer.daemon import Netd
from trainman.enforcer.nflog import Report
from trainman.enforcer.nft import NftError
from trainman.policy.compile import compile_plan

from .conftest import T_RUN


class FakeNft:
    """Applies scripts to an in-memory model of the parts netd reads back."""

    def __init__(self):
        self.scripts, self.sets, self.breakers, self.counter_values, self.fail = [], set(), set(), {}, False

    def run(self, script):
        if self.fail:
            raise NftError("boom")
        self.scripts.append(script)
        for line in script.splitlines():
            m = re.match(r"add set inet trainman (\S+) ", line)
            if m:
                self.sets.add(m.group(1))
            m = re.match(r"delete set inet trainman (\S+)", line)
            if m:
                self.sets.discard(m.group(1))
            m = re.match(r'add element inet trainman brk_fwd_in \{ "([^"]+)"', line)
            if m:
                self.breakers.add(m.group(1))
            m = re.match(r'delete element inet trainman brk_fwd_in \{ "([^"]+)"', line)
            if m:
                self.breakers.discard(m.group(1))

    def set_names(self):
        return set(self.sets)

    def counters(self, prefix):
        return dict(self.counter_values)

    def map_keys(self, name):
        return set(self.breakers) if name == "brk_fwd_in" else set()

    def table_objects(self):
        return {"sets": set(self.sets), "chains": set(), "counters": set(),
                "maps": {"brk_fwd_in": {b: "b1" for b in self.breakers}}}


def raw_spec(policy, run_id="run-aaaa1111", bridge="tmr-aaaa1111"):
    return {"run_id": run_id, "bridge": bridge, "on_violation": "pause", "strict_sources": True,
            "sources": ["172.30.10.5"], "workers": [], "groups": compile_plan(policy, T_RUN).to_dict()["groups"]}


def make(tmp_path, nft=None):
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 192.168.65.7\n")
    return Netd(tmp_path / "state", tmp_path / "netd.sock", nft=nft or FakeNft(), resolv_conf=str(resolv),
                dnsmasq="/nonexistent/dnsmasq", nflog=False)


def report(idx, kind="v", code="10", ts=1000.0):
    return Report(group=1, prefix=f"tm:{idx}:{kind}:{code}", run_idx=idx, kind=kind, code=code, ts=ts,
                  ts_source="received", indev=1, outdev=2, mark=None, family=4, proto="tcp",
                  src="172.30.10.5", dst="198.51.100.23", sport=40000, dport=443, length=60)


def test_new_run_starts_closed(tmp_path, policy):
    netd = make(tmp_path)

    async def go():
        r = await netd.handle({"op": "apply", "run": raw_spec(policy)})
        assert r["ok"] and r["idx"] == 1
    asyncio.run(go())
    assert "tmr-aaaa1111" in netd.nft.breakers


def test_fast_path_trips_before_reporting(tmp_path, policy):
    netd = make(tmp_path)
    events = []
    netd._broadcast = events.append

    async def go():
        await netd.handle({"op": "apply", "run": raw_spec(policy)})
        await netd.handle({"op": "breaker", "run_id": "run-aaaa1111", "closed": False})
    asyncio.run(go())
    assert "tmr-aaaa1111" not in netd.nft.breakers
    netd.nft.counter_values = {"vb_out": {"bytes": 1500, "packets": 2}, "vb_in": {"bytes": 900, "packets": 1}}
    netd._report(report(1))
    assert "tmr-aaaa1111" in netd.nft.breakers
    (ev,) = events
    assert ev["tripped"] and ev["run_id"] == "run-aaaa1111" and ev["bytes_out"] == 1500
    assert ev["time_to_stop_ms"] >= 0
    netd._report(report(1))                       # a second report while closed does not trip again
    assert events[-1]["tripped"] is False


def test_flag_mode_never_trips(tmp_path, policy):
    netd = make(tmp_path)
    events = []
    netd._broadcast = events.append
    spec = {**raw_spec(policy), "on_violation": "flag"}

    async def go():
        await netd.handle({"op": "apply", "run": spec})
        await netd.handle({"op": "breaker", "run_id": "run-aaaa1111", "closed": False})
    asyncio.run(go())
    netd._report(report(1))
    assert events[0]["tripped"] is False and "tmr-aaaa1111" not in netd.nft.breakers


def test_foreign_reports_are_ignored(tmp_path, policy):
    netd = make(tmp_path)
    events = []
    netd._broadcast = events.append
    netd._report(report(99))
    assert events == []


def test_restart_adopts_and_never_reopens(tmp_path, policy):
    nft = FakeNft()
    netd = make(tmp_path, nft)

    async def go():
        await netd.handle({"op": "apply", "run": raw_spec(policy)})
        await netd.handle({"op": "apply", "run": raw_spec(policy, "run-bbbb2222", "tmr-bbbb2222")})
        await netd.handle({"op": "breaker", "run_id": "run-bbbb2222", "closed": False})
    asyncio.run(go())
    again = make(tmp_path, nft)

    async def restart():
        again.nft.run = nft.run
        from trainman.enforcer.watcher import render_base
        nft.run(render_base())
        import json
        saved = json.loads((again.dir / "runs.json").read_text())
        for run_id, s in saved.items():
            await again._apply(s["raw"], idx=s["idx"], breaker_closed=s["breaker_closed"])
    asyncio.run(restart())
    assert again.runs["run-aaaa1111"].breaker_closed is True
    assert again.runs["run-bbbb2222"].breaker_closed is False
    assert again.runs["run-aaaa1111"].idx == 1 and again.runs["run-bbbb2222"].idx == 2


def test_fresh_start_purges_a_previous_installs_runs(tmp_path, policy):
    # The kernel table outlives the watcher. A fresh watcher must not inherit run 1's
    # counters, sets or breaker from an earlier install.
    nft = FakeNft()
    nft.sets |= {"r1_s_s4", "r1_s_l4"}
    nft.breakers.add("tmr-old")
    import shutil
    import tempfile
    from pathlib import Path
    netd = make(tmp_path, nft)
    short = tempfile.mkdtemp(prefix="tm", dir="/tmp")      # unix socket paths are limited to ~104 bytes
    netd.socket_path = Path(short) / "s.sock"

    async def go():
        await netd.start()
        netd.server.close()
        for t in list(netd.tasks):
            t.cancel()
    try:
        asyncio.run(go())
    finally:
        shutil.rmtree(short, ignore_errors=True)
    purge = next(s for s in nft.scripts if "delete set" in s)
    assert "delete set inet trainman r1_s_s4" in purge
    assert 'delete element inet trainman brk_fwd_in { "tmr-old" }' in purge
    assert "tmr-old" not in nft.breakers and "r1_s_l4" not in nft.sets


def test_a_run_cannot_move_bridge(tmp_path, policy):
    netd = make(tmp_path)

    async def go():
        await netd.handle({"op": "apply", "run": raw_spec(policy)})
        return await netd.handle({"op": "apply", "run": raw_spec(policy, bridge="tmr-other")})
    r = asyncio.run(go())
    assert r["ok"] is False and "bridge" in r["error"]


def test_bad_spec_is_refused_not_rendered(tmp_path, policy):
    netd = make(tmp_path)

    async def go():
        return await netd.handle({"op": "apply", "run": {**raw_spec(policy), "bridge": "x; flush ruleset"}})
    r = asyncio.run(go())
    assert r["ok"] is False and netd.nft.scripts == []
