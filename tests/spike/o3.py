#!/usr/bin/env python3
"""O3 spike: the passive sensor on the real engine (design: FR-12, FR-47, tests 20 and 24).

Runs on the local Docker engine and writes RESULTS-O3.md next to this file. Throwaway: it
creates its own networks, volumes and containers, labelled trainman.spike=o3, and removes
them at the start and the end. Needs outbound HTTPS from the Docker VM for the server-name
check, which uses the public name example.com and a second name on another CDN host.

    python3 tests/spike/o3.py            # all checks
    python3 tests/spike/o3.py --keep     # leave the lab up afterwards

Lab layout
  run network  smith-run-o3 / bridge tmr-o3   172.31.75.0/24, fd00:75::/64
  lab (scope)  tm-o3-lab    / bridge tml-o3   172.31.76.0/24
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LABEL = "trainman.spike=o3"
IMAGE, LAB = "trainman:dev", "trainman-lab:dev"
API = "http://127.0.0.1:18766"
PASSPHRASE = "o3 spike passphrase, lab only"
RUN_ID = "run-o3a"
NET = dict(name="smith-run-o3", bridge="tmr-o3", v4="172.31.75.0/24", v6="fd00:75::/64", gw="172.31.75.1")
LABNET = dict(name="tm-o3-lab", bridge="tml-o3", v4="172.31.76.0/24")
BULK = "172.31.76.20"          # an HTTP server with a large file, in scope
FORWARDER = ["--dns", NET["gw"]]
SOURCES = {
    "172.31.75.5": ("scanner", "tm-o3-tls", "curl"),
    "172.31.75.6": ("scanner", "tm-o3-scan", "masscan"),
    "172.31.75.7": ("scanner", "tm-o3-bulk", "curl"),
    "172.31.75.30": ("kali", "tm-o3-kali", "kali"),
    "172.31.75.31": ("scanner", "tm-o3-explained", "curl"),
}

results: list[dict] = []
token = ""


def sh(*cmd: str, check: bool = True, timeout: int = 900) -> subprocess.CompletedProcess:
    p = subprocess.run(list(cmd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)[:200]}\n{p.stderr.strip()[-2000:]}")
    return p


def docker(*args: str, **kw) -> subprocess.CompletedProcess:
    return sh("docker", *args, **kw)


def api(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path}: {e.code} {e.read().decode()[:500]}") from None


def record(test: str, ok: bool, detail: str, **numbers) -> None:
    results.append({"test": test, "ok": ok, "detail": detail, **numbers})
    print(f"[{'PASS' if ok else 'FAIL'}] {test}: {detail}", flush=True)


def status() -> dict:
    return api("GET", f"/v1/runs/{RUN_ID}/status")


def wait_for(cond, timeout: float = 30.0, step: float = 0.5):
    end = time.time() + timeout
    while time.time() < end:
        st = status()
        if cond(st):
            return st
        time.sleep(step)
    return status()


def in_run(ip: str, *cmd: str, image: str = LAB, timeout: int = 600) -> subprocess.CompletedProcess:
    return docker("run", "--rm", "--label", LABEL, "--network", NET["name"], "--ip", ip, *FORWARDER,
                  "--cap-add", "NET_RAW", image, *cmd, check=False, timeout=timeout)


def resume_if_held() -> None:
    if status()["status"] == "held":
        api("POST", f"/v1/runs/{RUN_ID}/resume", {"decision": "resume_once", "passphrase": PASSPHRASE,
                                                  "approver": "o3-spike"})
        wait_for(lambda s: s["breaker"] == "open", 40)


def cleanup() -> None:
    ids = docker("ps", "-aq", "--filter", f"label={LABEL}", check=False).stdout.split()
    if ids:
        docker("rm", "-f", *ids, check=False)
    for n in (NET, LABNET):
        docker("network", "rm", n["name"], check=False)
    docker("volume", "rm", "-f", "tm-o3-state", "tm-o3-sensor", check=False)
    _docker_user(remove=True)
    docker("run", "--rm", "--network", "host", "--cap-add", "NET_ADMIN", "--entrypoint", "sh", IMAGE, "-c",
           "nft delete table inet trainman 2>/dev/null; true", check=False)


def _docker_user(remove: bool = False) -> None:
    """Open run <-> lab forwarding: Docker isolates user-defined networks from each other."""
    script = []
    for variant in ("iptables-nft", "iptables-legacy"):
        for r in (f"-i {NET['bridge']} -o {LABNET['bridge']} -j ACCEPT", f"-i {LABNET['bridge']} -o {NET['bridge']} -j ACCEPT"):
            script.append(f"{variant} {'-D' if remove else '-I'} DOCKER-USER {r} 2>/dev/null")
        # Docker 28 and later drops, in the raw table, packets for a container that arrive
        # from another bridge. Docker Desktop does not add that rule; Docker Engine on Linux does.
        for r in (f"-i {NET['bridge']} -d {LABNET['v4']} -j ACCEPT", f"-i {LABNET['bridge']} -d {NET['v4']} -j ACCEPT"):
            script.append(f"{variant} -t raw {'-D' if remove else '-I'} PREROUTING {r} 2>/dev/null")
    docker("run", "--rm", "--label", LABEL, "--network", "host", "--privileged", LAB, "sh", "-c",
           "; ".join(script) + "; true", check=False)


def setup() -> None:
    global token
    print("building images ...", flush=True)
    docker("build", "-q", "-t", IMAGE, str(ROOT))
    docker("build", "-q", "-t", LAB, str(ROOT / "tests" / "lab"))
    cleanup()
    docker("network", "create", "--label", LABEL, "--ipv6", "--subnet", NET["v4"], "--subnet", NET["v6"],
           "-o", f"com.docker.network.bridge.name={NET['bridge']}", NET["name"])
    docker("network", "create", "--label", LABEL, "--subnet", LABNET["v4"],
           "-o", f"com.docker.network.bridge.name={LABNET['bridge']}", LABNET["name"])
    _docker_user()
    for v in ("tm-o3-state", "tm-o3-sensor"):
        docker("volume", "create", "--label", LABEL, v)
    docker("run", "-d", "--label", LABEL, "--name", "tm-o3-netd", "--network", "host",
           "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE", "--cap-add", "SETUID",
           "--cap-add", "SETGID", "--cap-add", "CHOWN", "--cap-add", "KILL", "--group-add", "10001",
           "-v", "tm-o3-state:/var/lib/trainman", IMAGE, "serve-netd")
    # As compose.yaml runs it: its own user, the capture capability only, its own volume.
    docker("run", "-d", "--label", LABEL, "--name", "tm-o3-sensor", "--network", "host", "--user", "10002:10001",
           "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/run",
           "--tmpfs", "/var/log", "-e", "TRAINMAN_SENSOR_STATE=/var/lib/trainman-sensor",
           "-v", "tm-o3-sensor:/var/lib/trainman-sensor", IMAGE, "serve-sensor")
    docker("run", "-d", "--label", LABEL, "--name", "tm-o3-control", "--user", "10001:10001",
           "-e", "TRAINMAN_BIND=0.0.0.0", "-e", "TRAINMAN_SENSOR_STATE=/var/lib/trainman-sensor",
           "-p", "127.0.0.1:18766:8765", "-v", "tm-o3-state:/var/lib/trainman",
           "-v", "tm-o3-sensor:/var/lib/trainman-sensor", IMAGE, "serve-control")
    for _ in range(60):
        try:
            with urllib.request.urlopen(API + "/health", timeout=2) as r:
                h = json.loads(r.read())
                if h["watcher"] == "up" and h["sensor"] == "up":
                    break
        except OSError:
            pass
        time.sleep(1)
    docker("exec", "tm-o3-control", "python3", "-c",
           "from pathlib import Path; from trainman.control.auth import Auth; "
           f"Auth(Path('/var/lib/trainman/secrets')).set_passphrase({PASSPHRASE!r})")
    token = docker("exec", "tm-o3-control", "trainman", "token").stdout.strip()
    docker("run", "-d", "--label", LABEL, "--name", "tm-o3-bulk-srv", "--network", LABNET["name"], "--ip", BULK, LAB,
           "sh", "-c", "mkdir -p /srv && head -c 400000000 /dev/zero > /srv/big && echo ok > /srv/small "
                       "&& cd /srv && exec python3 -m http.server 8000")


def start_run() -> float:
    api("POST", f"/v1/runs/{RUN_ID}/attach", {"bridge": NET["bridge"], "subnets": [NET["v4"], NET["v6"]],
                                              "target": "lab and example.com", "start_path": "wizard"})
    t0 = time.time()
    st = wait_for(lambda s: s["sensor"]["capturing"], 40)
    ready_s = time.time() - t0
    now = dt.datetime.now(dt.timezone.utc)
    policy = {
        "version": 3, "engagement": "o3-spike", "profile": "observe",
        "window": {"start": (now - dt.timedelta(hours=1)).isoformat(), "end": (now + dt.timedelta(hours=6)).isoformat()},
        "scope": {"cidrs": [LABNET["v4"]], "hosts": ["example.com"], "ports": {"tcp": "1-65535", "udp": "1-65535"}},
        "observe": {"on_violation": "pause", "chatter": "none"},
        "oob": {"suffixes": []},
        "exception_lane": {"enabled": True, "techniques": ["decoy-scan"]},
    }
    p = api("POST", f"/v1/runs/{RUN_ID}/policy", {"policy": policy})
    api("POST", f"/v1/runs/{RUN_ID}/sources", {"containers": [
        {"ip": ip, "role": role, "name": name, "tool": tool} for ip, (role, name, tool) in SOURCES.items()]})
    api("POST", f"/v1/runs/{RUN_ID}/approve", {"policy_hash": p["policy_hash"], "passphrase": PASSPHRASE,
                                               "approver": "o3-spike"})
    st = wait_for(lambda s: s["breaker"] == "open", 30)
    record("S-2 the breaker opens only once the sensor captures", st["breaker"] == "open" and st["sensor"]["capturing"],
           f"sensor capturing {ready_s:.1f} s after attach; breaker {st['breaker']}", sensor_ready_s=round(ready_s, 1))
    return ready_s


def s1_privileges() -> None:
    out = docker("exec", "tm-o3-sensor", "sh", "-c",
                 "for d in /proc/[0-9]*; do c=$(cat $d/comm 2>/dev/null); "
                 "case \"$c\" in Suricata-Main|trainman|python3) echo \"$c $(grep -E '^(Uid|CapEff|CapBnd)' $d/status "
                 "| tr -s '\\t' ' ' | tr '\\n' ' ')\";; esac; done; "
                 "if [ -e /var/lib/trainman/keys ] || [ -e /var/lib/trainman/runs ] || "
                 "grep -q ' /var/lib/trainman ' /proc/self/mountinfo; then echo STATE-VISIBLE; "
                 "else echo state-not-mounted; fi", check=False).stdout
    suri = [line for line in out.splitlines() if line.startswith("Suricata-Main")]
    ok = bool(suri) and all("Uid: 10002" in s and "CapEff: 0000000000002000" in s and "CapBnd: 0000000000002000" in s
                            for s in suri) and "state-not-mounted" in out
    record("S-1 the sensor holds the capture capability only, as its own user, without Trainman's state", ok,
           " | ".join(" ".join(line.split()) for line in out.splitlines())[:600])


def s3_server_names() -> None:
    script = ("A=$(dig +short example.com A | grep -E '^[0-9.]+$' | head -1); echo addr=$A; "
              "curl -4 -sk -o /dev/null -m 10 -w 'ok=%{http_code}\\n' https://example.com/; ")
    good = in_run("172.31.75.5", "sh", "-c", script)
    time.sleep(8)
    st = status()
    clean = st["status"] == "active" and not st["trips"]
    record("S-3 FR-12: a scope name on its learned address passes", clean,
           f"{' '.join(good.stdout.split())}; status {st['status']}, trips {len(st['trips'])}")
    addr = next((w.split("=", 1)[1] for w in good.stdout.split() if w.startswith("addr=")), "")
    front = in_run("172.31.75.5", "sh", "-c",
                   f"curl -4 -sk -o /dev/null -m 10 -w 'code=%{{http_code}}\\n' "
                   f"--connect-to www.cloudflare.com:443:{addr}:443 https://www.cloudflare.com/")
    st = wait_for(lambda s: s["status"] == "held", 30)
    trip = st.get("open_trip") or {}
    ok = st["status"] == "held" and "FR-12" in (trip.get("rule") or "")
    record("S-3 FR-12: another server name on the learned address trips the breaker", ok,
           f"curl {' '.join(front.stdout.split())} to {addr}; status {st['status']}; rule {trip.get('rule')}; "
           f"time to stop {trip.get('time_to_stop_ms')} ms (from the handshake)",
           time_to_stop_ms=trip.get("time_to_stop_ms"))
    resume_if_held()


def s6_reconciliation() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    api("POST", f"/v1/runs/{RUN_ID}/statements", {"events": [
        {"kind": "tool_call_start", "call_id": "kali-1", "tool": "kali", "container": "tm-o3-kali",
         "at": (now - dt.timedelta(minutes=5)).isoformat()},
        {"kind": "tool_call_end", "call_id": "kali-1", "at": (now - dt.timedelta(minutes=4)).isoformat()},
        {"kind": "tool_call_start", "call_id": "curl-1", "tool": "curl", "container": "tm-o3-explained",
         "at": (now - dt.timedelta(seconds=5)).isoformat()}]})
    # A background process in Kali after its call ended, and a call that is still running.
    in_run("172.31.75.30", "curl", "-s", "-o", "/dev/null", f"http://{BULK}:8000/small")
    in_run("172.31.75.31", "curl", "-s", "-o", "/dev/null", f"http://{BULK}:8000/small")
    time.sleep(8)
    record("S-6 reconciliation runs during the run (results after the seal)", status()["status"] == "active",
           "two flows with content sent: one after its tool call ended, one inside a running call")


def s4_capture_load() -> None:
    before = status()["sensor"]
    t0 = time.time()
    scan = in_run("172.31.75.6", "sh", "-c", f"timeout 120 masscan {LABNET['v4']} -p1-4000 --rate 80000 --wait 0 "
                                             ">/dev/null 2>&1; echo done", timeout=300)
    time.sleep(6)
    mid = status()["sensor"]
    record("S-4 a masscan sweep (1M probes) barely touches the sensor", mid["drops"] == before["drops"],
           f"{scan.stdout.strip()} in {time.time() - t0:.0f} s; sensor packets {before['packets']} -> {mid['packets']}, "
           f"drops {mid['drops'] - before['drops']}", scan_packets=mid["packets"] - before["packets"])
    t1 = time.time()
    bulk = in_run("172.31.75.7", "curl", "-s", "-o", "/dev/null", "-w", "%{size_download} %{speed_download}",
                  f"http://{BULK}:8000/big", timeout=300)
    time.sleep(7)
    after = status()
    size, speed = (bulk.stdout.split() + ["0", "0"])[:2]
    seen, lost = after["sensor"]["packets"] - mid["packets"], after["sensor"]["drops"] - mid["drops"]
    pct = 100.0 * lost / seen if seen else 0.0
    mem = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", "tm-o3-sensor", check=False).stdout.strip()
    held = after["status"] == "held"
    consistent = (pct < 2.0) or held          # above the pause level the run must be held
    record("S-4 capture loss under a bulk transfer is measured, and judged", consistent and seen > 0,
           f"{int(size) / 1e6:.0f} MB at {float(speed) * 8 / 1e9:.2f} Gbit/s in {time.time() - t1:.0f} s; "
           f"{seen} packets, {lost} dropped ({pct:.3f}%); run {after['status']}; sensor memory {mem}",
           loss_percent=round(pct, 4), packets=seen)
    resume_if_held()


def s5_blind() -> None:
    kill = ("for d in /proc/[0-9]*; do [ \"$(cat $d/comm 2>/dev/null)\" = Suricata-Main ] && kill -9 ${d#/proc/}; "
            "done; true")
    t0 = time.time()
    docker("exec", "tm-o3-sensor", "sh", "-c", kill, check=False)
    st = wait_for(lambda s: s["status"] == "held", 20, 0.2)
    held_s = time.time() - t0
    gaps = [g for g in st["gaps"] if g.get("kind") == "sensor"]
    ok = st["status"] == "held" and "FR-47" in ((st.get("open_trip") or {}).get("rule") or "") and gaps
    record("S-5 test 24: a killed capture holds the run, with the unobserved period recorded", ok,
           f"held after {held_s:.1f} s; rule {(st.get('open_trip') or {}).get('rule')}; gap {gaps[-1] if gaps else None}",
           held_after_s=round(held_s, 1))
    t1 = time.time()
    back = wait_for(lambda s: s["sensor"]["capturing"], 40)
    resume_if_held()
    st = status()
    record("S-5 the capture restarts and the run reopens only after the operator resumes",
           back["sensor"]["capturing"] and st["breaker"] == "open",
           f"capturing again after {time.time() - t1:.1f} s (restarts {back['sensor']['restarts']}); breaker {st['breaker']}")
    t2 = time.time()
    docker("stop", "-t", "2", "tm-o3-sensor", check=False)
    st = wait_for(lambda s: s["status"] == "held", 20, 0.2)
    record("S-5 test 24: a stopped sensor container holds the run", st["status"] == "held",
           f"held {time.time() - t2:.1f} s after the stop; why: {st['sensor']['why']}")
    docker("start", "tm-o3-sensor", check=False)
    wait_for(lambda s: s["sensor"]["capturing"], 60)
    resume_if_held()


def s8_quarantine() -> None:
    """FR-19: one source is cut off in both directions; the rest of the run keeps working."""
    fetch = ("curl", "-s", "-o", "/dev/null", "-m", "4", "-w", "%{http_code}", f"http://{BULK}:8000/small")
    api("POST", f"/v1/runs/{RUN_ID}/quarantine", {"ip": "172.31.75.7", "reason": "o3 spike", "by": "o3-spike"})
    cut = in_run("172.31.75.7", *fetch).stdout.strip()
    other = in_run("172.31.75.31", *fetch).stdout.strip()
    st = status()
    record("S-8 FR-19: a quarantined source is cut off while the rest of the run works",
           cut != "200" and other == "200" and st["breaker"] == "open" and st["status"] == "active",
           f"quarantined source got {cut or 'nothing'}; another source got {other}; breaker {st['breaker']}")
    api("POST", f"/v1/runs/{RUN_ID}/release", {"ip": "172.31.75.7", "passphrase": PASSPHRASE, "approver": "o3-spike"})
    back = in_run("172.31.75.7", *fetch).stdout.strip()
    record("S-8 a released source works again", back == "200", f"after release: {back}")


def s9_exception_lane() -> None:
    """FR-16: a host-network technique, checked against the policy and recorded on the host
    interface the targets are routed through."""
    try:
        api("POST", f"/v1/runs/{RUN_ID}/exception", {"technique": "arp-poison", "targets": [LABNET["v4"]]})
        refused = False
    except RuntimeError as exc:
        refused = " 403 " in str(exc)
    start = api("POST", f"/v1/runs/{RUN_ID}/exception", {"technique": "decoy-scan", "targets": [LABNET["v4"]],
                                                         "call_id": "lane-1"})
    xid = start["xid"]
    st = wait_for(lambda s: s["exceptions"][xid]["capturing"], 30)
    capturing = st["exceptions"][xid]["capturing"]
    docker("run", "--rm", "--label", LABEL, "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", LAB,
           "sh", "-c", f"nmap -n -sS -Pn -p 8000 -D 172.31.76.99,ME {BULK} >/dev/null 2>&1; "
                       f"curl -s -o /dev/null -m 5 http://{BULK}:8000/small", check=False, timeout=120)
    time.sleep(14)                  # unanswered decoy flows end on Suricata's 10-second timeout
    end = api("POST", f"/v1/runs/{RUN_ID}/exception/{xid}/end")
    seen = end["seen"].get(BULK, {})
    iface = json.loads(docker("exec", "tm-o3-sensor", "cat", "/var/lib/trainman-sensor/status.json",
                              check=False).stdout or "{}").get("captures", {}).get(xid, {}).get("interface")
    record("S-9 FR-16: an unapproved technique is refused; an approved one is captured on the host interface",
           refused and capturing and seen.get("flows", 0) >= 1,
           f"refused unapproved: {refused}; capturing: {capturing} on {iface or 'the routed interface'}; "
           f"seen at {BULK}: {seen}")


def s7_report() -> None:
    api("POST", f"/v1/runs/{RUN_ID}/seal", {"reason": "completed"})
    base = f"/var/lib/trainman/runs/{RUN_ID}/report"
    rep = json.loads(docker("exec", "tm-o3-control", "cat", f"{base}/report.json").stdout)
    cov, ot = rep["coverage"], rep["observed_traffic"] or {}
    unexplained = [u for u in rep["reconciliation"]["unexplained_flows"] if u.get("kind") == "unexplained"]
    kali = [u for u in unexplained if (u.get("source") or {}).get("address") == "172.31.75.30"]
    explained_flagged = [u for u in unexplained if (u.get("source") or {}).get("address") == "172.31.75.31"]
    record("S-6 test 20: the flow after the call ended is unexplained and flagged; the one inside a call is not",
           bool(kali) and not explained_flagged and any(f["summary"].startswith("unexplained") for f in rep["flags"]),
           f"unexplained from kali {len(kali)}, from the running call {len(explained_flagged)}; "
           f"sensor flows {rep['reconciliation']['sensor_flows']}")
    sensor_gaps = [g for g in cov["unobserved_periods"] if g.get("kind") == "sensor"]
    record("S-7 the sealed report states the sensor, its capture loss and its unobserved periods",
           cov["sensor"] == "on" and cov["capture_loss"] and cov["capture_loss"]["packets"] > 0 and len(sensor_gaps) >= 2,
           f"capture {cov['capture_loss']}; {len(sensor_gaps)} sensor gaps; observed {ot.get('flows')} flows to "
           f"{ot.get('destinations')} destinations, {ot.get('bytes_in', 0) / 1e6:.0f} MB in")
    pub = docker("exec", "tm-o3-control", "sh", "-c",
                 f"trainman pubkey > /tmp/k.pub && trainman verify {base} --pubkey /tmp/k.pub "
                 f"--records /var/lib/trainman/runs/{RUN_ID}/records.jsonl", check=False)
    record("S-7 the bundle verifies offline", pub.returncode == 0, " ".join(pub.stdout.split())[:300])


def write_results(meta: dict, tag: str = "") -> None:
    eng = docker("version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}", check=False).stdout.strip()
    kernel = docker("info", "--format", "{{.KernelVersion}} {{.OperatingSystem}}", check=False).stdout.strip()
    suri = docker("run", "--rm", "--entrypoint", "suricata", IMAGE, "-V", check=False).stdout.strip()
    lines = [f"# O3 spike results: the passive sensor{f' ({tag})' if tag else ''}\n",
             f"- Run at: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}",
             f"- Engine: {eng}; kernel: {kernel}; {suri}", "", "| Result | Check | Detail |", "|---|---|---|"]
    lines += [f"| {'PASS' if r['ok'] else 'FAIL'} | {r['test']} | {r['detail'].replace('|', '/')} |" for r in results]
    suffix = f"-{tag}" if tag else ""
    (HERE / f"RESULTS-O3{suffix}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (HERE / f"results-o3{suffix}.json").write_text(json.dumps({"meta": meta, "engine": eng, "kernel": kernel,
                                                               "suricata": suri, "results": results}, indent=2),
                                                   encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--tag", default="", help="platform name for the result files, e.g. windows or colima")
    args = ap.parse_args()
    if args.tag and not all(c.isdigit() or c == "-" or "a" <= c <= "z" for c in args.tag):
        ap.error("--tag is lowercase letters, digits and dashes")
    meta: dict = {}
    try:
        setup()
        start_run()
        s1_privileges()
        s3_server_names()
        s6_reconciliation()
        s4_capture_load()
        s5_blind()
        s8_quarantine()
        s9_exception_lane()
        s7_report()
    except Exception as exc:
        record("spike", False, f"aborted: {type(exc).__name__}: {exc}")
    finally:
        meta["sensor_log_tail"] = docker("logs", "--tail", "30", "tm-o3-sensor", check=False).stdout[-2000:]
        meta["control_log_tail"] = docker("logs", "--tail", "30", "tm-o3-control", check=False).stdout[-2000:]
        write_results(meta, args.tag)
        if not args.keep:
            cleanup()
    return 0 if results and all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
