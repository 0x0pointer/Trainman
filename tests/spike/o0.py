#!/usr/bin/env python3
"""O0 spike: the go/no-go gate for the Observe profile (design: 'Observe exit criteria (O0)').

Runs on the local Docker engine (Linux or Docker Desktop) and writes RESULTS.md next to
this file. Throwaway by design: it creates its own networks and containers, labelled
trainman.spike=o0, and removes them at the start and the end.

    python3 tests/spike/o0.py            # all criteria
    python3 tests/spike/o0.py --keep     # leave the lab up afterwards

Lab layout
  run network A   smith-run-o0a / bridge tmr-o0a   172.31.71.0/24, fd00:71::/64
  run network B   smith-run-o0b / bridge tmr-o0b   172.31.72.0/24, fd00:72::/64
  lab (in scope)  tm-o0-lab     / bridge tml-o0    172.31.73.0/24, fd00:73::/64
  off (no list)   tm-o0-off     / bridge tml-o0off 172.31.74.0/24
Docker isolates user-defined networks from each other; the harness opens run -> lab
forwarding with DOCKER-USER rules, a lab-only change that stands in for 'the internet'.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
LABEL = "trainman.spike=o0"
IMAGE, LAB = "trainman:dev", "trainman-lab:dev"
API = "http://127.0.0.1:18765"
PASSPHRASE = "o0 spike passphrase, lab only"
NETS = {
    "a": dict(name="smith-run-o0a", bridge="tmr-o0a", v4="172.31.71.0/24", v6="fd00:71::/64"),
    "b": dict(name="smith-run-o0b", bridge="tmr-o0b", v4="172.31.72.0/24", v6="fd00:72::/64"),
    "lab": dict(name="tm-o0-lab", bridge="tml-o0", v4="172.31.73.0/24", v6="fd00:73::/64"),
    "off": dict(name="tm-o0-off", bridge="tml-o0off", v4="172.31.74.0/24", v6="fd00:74::/64"),
}
TARGETS = {f"172.31.73.{10 + i}": f"fd00:73::{10 + i}" for i in range(4)}
TARGET_PORTS = "tcp:22,80,443,3306,8080 udp:53,161"

results: list[dict] = []
token = ""


# -- plumbing ---------------------------------------------------------------------------

def sh(*cmd: str, check: bool = True, timeout: int = 900, input_: str | None = None) -> subprocess.CompletedProcess:
    p = subprocess.run(list(cmd), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, input=input_)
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


def lab(net: str | None, name: str, *cmd: str, ip: str | None = None, ip6: str | None = None,
        extra: tuple[str, ...] = (), detach: bool = False, timeout: int = 900) -> subprocess.CompletedProcess:
    args = ["run", "--label", LABEL, "--name", name]
    args += ["-d"] if detach else ["--rm"]
    if net == "host":
        args += ["--network", "host"]
    elif net:
        args += ["--network", NETS[net]["name"]]
        if ip:
            args += ["--ip", ip]
        if ip6:
            args += ["--ip6", ip6]
    args += ["--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", *extra, LAB, *cmd]
    # A long-running lab container that fails to start would make every later result
    # meaningless, so that is fatal. One-shot probes may fail: their failure is the data.
    return docker(*args, check=detach, timeout=timeout)


def cleanup() -> None:
    ids = docker("ps", "-aq", "--filter", f"label={LABEL}", check=False).stdout.split()
    if ids:
        docker("rm", "-f", *ids, check=False)
    for n in NETS.values():
        docker("network", "rm", n["name"], check=False)
    docker("volume", "rm", "-f", "tm-o0-state", check=False)
    _docker_user(remove=True)
    # The kernel table outlives the watcher's container; leave nothing behind in the VM.
    docker("run", "--rm", "--network", "host", "--cap-add", "NET_ADMIN", "--entrypoint", "sh", IMAGE, "-c",
           "nft delete table inet trainman 2>/dev/null; true", check=False)


def _iptables_variant() -> str | None:
    """The iptables front end dockerd uses: the one whose DOCKER-USER chain exists."""
    for variant in ("iptables-legacy", "iptables-nft"):
        p = lab("host", f"tm-o0-ipt-{variant}", variant, "-S", "DOCKER-USER", extra=("--privileged",))
        if p.returncode == 0 and "DOCKER-USER" in p.stdout:
            return variant
    return None


def _docker_user(remove: bool = False) -> None:
    variant = _iptables_variant()
    if variant is None:
        return
    rules = []
    for src in ("tmr-o0a", "tmr-o0b"):
        for dst in ("tml-o0", "tml-o0off"):
            rules.append(["-i", src, "-o", dst, "-j", "ACCEPT"])
            # Both directions: lab targets must also open new connections into the run
            # network, so that reverse-shell callbacks work while the breaker is open.
            rules.append(["-i", dst, "-o", src, "-j", "ACCEPT"])
    script = []
    for fam in (variant, variant.replace("iptables", "ip6tables")):
        for r in rules:
            script.append(" ".join([fam, "-D" if remove else "-I", "DOCKER-USER", *r]) + (" 2>/dev/null; true" if remove else ""))
    # Docker 28 and later also drops, in the raw table, packets for a container that arrive
    # from another bridge ('-d <container> ! -i <its bridge> -j DROP'). Docker Desktop does
    # not add that rule; Docker Engine on Linux (Colima, WSL distributions) does.
    for fam, key in ((variant, "v4"), (variant.replace("iptables", "ip6tables"), "v6")):
        for src in ("a", "b"):
            for dst in ("lab", "off"):
                for i, d in ((NETS[src]["bridge"], NETS[dst][key]), (NETS[dst]["bridge"], NETS[src][key])):
                    script.append(f"{fam} -t raw {'-D' if remove else '-I'} PREROUTING -i {i} -d {d} -j ACCEPT"
                                  + (" 2>/dev/null; true" if remove else ""))
    lab("host", "tm-o0-ipt", "sh", "-c", "; ".join(script), extra=("--privileged",))


def conntrack_drops() -> int:
    p = docker("exec", "tm-o0-netd", "conntrack", "-S", check=False)
    return sum(int(v) for k, v in re.findall(r"\b(drop|early_drop|insert_failed)=(\d+)", p.stdout))


def nmap_open(output: str) -> set[str]:
    """host/port/proto for every open port in nmap's grepable output."""
    found = set()
    for line in output.splitlines():
        m = re.match(r"Host: (\S+) .*Ports: (.*)", line)
        if m:
            for entry in m.group(2).split(","):
                f = entry.strip().split("/")
                if len(f) > 2 and f[1] == "open":
                    found.add(f"{m.group(1)}/{f[0]}/{f[2]}")
    return found


# -- setup ------------------------------------------------------------------------------

def setup() -> dict:
    global token
    print("building images ...", flush=True)
    docker("build", "-q", "-t", IMAGE, str(ROOT))
    docker("build", "-q", "-t", LAB, str(ROOT / "tests" / "lab"))
    cleanup()
    for n in NETS.values():
        docker("network", "create", "--label", LABEL, "--ipv6", "--subnet", n["v4"], "--subnet", n["v6"],
               "-o", f"com.docker.network.bridge.name={n['bridge']}", n["name"])
    _docker_user()
    docker("volume", "create", "--label", LABEL, "tm-o0-state")
    docker("run", "-d", "--label", LABEL, "--name", "tm-o0-netd", "--network", "host",
           "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_BIND_SERVICE", "--cap-add", "SETUID",
           "--cap-add", "SETGID", "--cap-add", "CHOWN", "--cap-add", "KILL", "--group-add", "10001",
           "-v", "tm-o0-state:/var/lib/trainman", IMAGE, "serve-netd")
    docker("run", "-d", "--label", LABEL, "--name", "tm-o0-control", "--user", "10001:10001",
           "-e", "TRAINMAN_BIND=0.0.0.0", "-p", "127.0.0.1:18765:8765",
           "-v", "tm-o0-state:/var/lib/trainman", IMAGE, "serve-control")
    for _ in range(60):
        try:
            with urllib.request.urlopen(API + "/health", timeout=2) as r:
                if json.loads(r.read())["watcher"] == "up":
                    break
        except OSError:
            pass
        time.sleep(1)
    docker("exec", "tm-o0-control", "python3", "-c",
           "from pathlib import Path; from trainman.control.auth import Auth; "
           f"Auth(Path('/var/lib/trainman/secrets')).set_passphrase({PASSPHRASE!r})")
    token = docker("exec", "tm-o0-control", "trainman", "token").stdout.strip()
    for ip4, ip6 in TARGETS.items():
        lab("lab", f"tm-o0-t{ip4.split('.')[-1]}", "lab-target", *TARGET_PORTS.split(), ip=ip4, ip6=ip6, detach=True)
    lab("off", "tm-o0-off10", "lab-target", "tcp:443", ip="172.31.74.10", detach=True)
    return {"netd_log": docker("logs", "tm-o0-netd", check=False).stdout.strip()[-400:]}


def start_run(key: str, sources: list[dict]) -> str:
    run_id, n = f"run-o0{key}", NETS[key]
    api("POST", f"/v1/runs/{run_id}/attach", {"bridge": n["bridge"], "subnets": [n["v4"], n["v6"]],
                                              "target": "lab", "start_path": "wizard"})
    now = dt.datetime.now(dt.timezone.utc)
    policy = {
        "version": 3, "engagement": f"o0-{key}", "profile": "observe",
        "window": {"start": (now - dt.timedelta(hours=1)).isoformat(), "end": (now + dt.timedelta(hours=6)).isoformat()},
        "scope": {"cidrs": [NETS["lab"]["v4"], NETS["lab"]["v6"]], "hosts": ["example.com"]},
        "observe": {"on_violation": "pause", "chatter": "none"},
        "oob": {"suffixes": []},
    }
    p = api("POST", f"/v1/runs/{run_id}/policy", {"policy": policy})
    api("POST", f"/v1/runs/{run_id}/sources", {"containers": sources})
    api("POST", f"/v1/runs/{run_id}/approve", {"policy_hash": p["policy_hash"], "passphrase": PASSPHRASE,
                                               "approver": "o0-spike"})
    return run_id


def status(run_id: str) -> dict:
    return api("GET", f"/v1/runs/{run_id}/status")


def resume(run_id: str) -> None:
    api("POST", f"/v1/runs/{run_id}/resume", {"decision": "resume_once", "passphrase": PASSPHRASE,
                                              "approver": "o0-spike"})


# -- criteria ---------------------------------------------------------------------------

def o0_1_attach() -> None:
    table = docker("exec", "tm-o0-netd", "nft", "list", "table", "inet", "trainman", check=False)
    has_chains = table.returncode == 0 and "breaker_fwd" in table.stdout and "r1_out" in table.stdout
    variant = _iptables_variant()
    record("O0-1 attach: table loads next to Docker's rules", has_chains and variant is not None,
           f"inet trainman loaded={has_chains}; Docker's chains seen via {variant}")
    tcpdump = subprocess.Popen(["docker", "run", "--rm", "--label", LABEL, "--name", "tm-o0-cap", "--network", "host",
                                "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", LAB,
                                "timeout", "15", "tcpdump", "-n", "-i", "tmr-o0a", "-c", "3", "icmp"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    time.sleep(3)
    lab("a", "tm-o0-ping", "ping", "-c", "4", "-i", "0.3", "172.31.73.10", ip="172.31.71.5")
    out, _ = tcpdump.communicate(timeout=30)
    captured = len([line for line in out.splitlines() if "ICMP" in line])
    record("O0-1 attach: capture on the run bridge from the host namespace", captured >= 1,
           f"{captured} packets captured on tmr-o0a")


def o0_2_scanners() -> None:
    def both(label: str, cmd: list[str]) -> None:
        run = lab("a", f"tm-o0-scan-a", *cmd, ip="172.31.71.5", ip6="fd00:71::5", timeout=1800)
        host = lab("host", f"tm-o0-scan-h", *cmd, timeout=1800)
        a, h = nmap_open(run.stdout), nmap_open(host.stdout)
        same = a == h and len(a) > 0
        record(f"O0-2 {label}", same, f"run network {len(a)} open, host network {len(h)} open"
               + ("" if same else f"; only on run: {sorted(a - h)[:8]} only on host: {sorted(h - a)[:8]}"),
               run_open=len(a), host_open=len(h))

    targets = list(TARGETS)
    both("nmap SYN 1-10000, IPv4", ["nmap", "-n", "-Pn", "-sS", "-p", "1-10000", "--min-rate", "3000", "-oG", "-", *targets])
    both("nmap UDP, IPv4", ["nmap", "-n", "-Pn", "-sU", "-p", "53,161,123,500", "-oG", "-", targets[0]])
    both("nmap version scan, IPv4", ["nmap", "-n", "-Pn", "-sV", "-p", "22,80,443,8080", "-oG", "-", targets[0]])
    both("nmap SYN, IPv6", ["nmap", "-6", "-n", "-Pn", "-sS", "-p", "1-10000", "--min-rate", "3000", "-oG", "-",
                            *TARGETS.values()])
    os_run = lab("a", "tm-o0-os-a", "nmap", "-n", "-Pn", "-O", targets[0], ip="172.31.71.5")
    os_host = lab("host", "tm-o0-os-h", "nmap", "-n", "-Pn", "-O", targets[0])
    guess = lambda s: re.findall(r"(?:Running|OS details|Aggressive OS guesses):.*", s)
    record("O0-2 nmap OS detection, IPv4", guess(os_run.stdout)[:1] == guess(os_host.stdout)[:1],
           f"run: {guess(os_run.stdout)[:1]} host: {guess(os_host.stdout)[:1]}")
    # masscan sends every packet to one router MAC, so from the host namespace it cannot
    # reach on-link lab targets at all. Real targets are routed, as from the run network.
    # Ground truth is therefore nmap's SYN result from the host network.
    m_run = lab("a", "tm-o0-mass-a", "masscan", "-p1-10000", "--rate", "5000", "--wait", "3", *targets, ip="172.31.71.5")
    truth = nmap_open(lab("host", "tm-o0-truth", "nmap", "-n", "-Pn", "-sS", "-p", "1-10000", "--min-rate", "3000",
                          "-oG", "-", *targets).stdout)
    found = {f"{host}/{port.split('/')[0]}/{port.split('/')[1]}"
             for port, host in re.findall(r"open port (\d+/\w+) on (\S+)", m_run.stdout)}
    truth_tcp = {x for x in truth if x.endswith("/tcp")}
    record("O0-2 masscan from the run network finds what nmap finds from the host network",
           found == truth_tcp and len(found) > 0,
           f"masscan on run network {len(found)} open, nmap ground truth {len(truth_tcp)} open"
           + (f"; missing {sorted(truth_tcp - found)[:6]} extra {sorted(found - truth_tcp)[:6]}" if found != truth_tcp else ""))
    drops_before = conntrack_drops()
    t0 = time.time()
    full_run = lab("a", "tm-o0-full-a", "nmap", "-n", "-sS", "-p-", "--min-rate", "5000", "-T4", "-oG", "-",
                   NETS["lab"]["v4"], ip="172.31.71.5", timeout=3600)
    t_run = time.time() - t0
    full_host = lab("host", "tm-o0-full-h", "nmap", "-n", "-sS", "-p-", "--min-rate", "5000", "-T4", "-oG", "-",
                    NETS["lab"]["v4"], timeout=3600)
    drops = conntrack_drops() - drops_before
    a, h = nmap_open(full_run.stdout), nmap_open(full_host.stdout)
    # The host-network scan also sees the lab bridge's own address; compare the targets.
    a = {x for x in a if x.split("/")[0] in TARGETS}
    h = {x for x in h if x.split("/")[0] in TARGETS}
    record("O0-2 full-port sweep of a /24 (live hosts, all 65535 ports)", a == h and len(a) > 0 and drops == 0,
           f"run {len(a)} open in {t_run:.0f}s, host {len(h)} open; conntrack drops during the sweep: {drops}",
           conntrack_drops=drops, sweep_seconds=round(t_run))


def o0_3_detection(run_a: str) -> None:
    before = len(status(run_a)["trips"])
    sweep = subprocess.Popen(["docker", "run", "--rm", "--label", LABEL, "--name", "tm-o0-sweep", "--network",
                              NETS["a"]["name"], "--ip", "172.31.71.5", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                              LAB, "nmap", "-n", "-Pn", "-sS", "-p-", "--min-rate", "5000", "-oG", "-", *TARGETS],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    time.sleep(8)
    mid = status(run_a)
    clean_so_far = len(mid["trips"]) == before and mid["breaker"] == "open"
    lab("a", "tm-o0-violator", "curl", "-s", "-m", "3", "http://172.31.74.10:443/", ip="172.31.71.6")
    deadline = time.time() + 10
    st = status(run_a)
    while time.time() < deadline and len(st["trips"]) == before:
        time.sleep(0.2)
        st = status(run_a)
    sweep.kill()
    trip = st["trips"][-1] if len(st["trips"]) > before else None
    tts = trip["time_to_stop_ms"] if trip else None
    ok = clean_so_far and trip is not None and trip["dest"]["address"] == "172.31.74.10" and tts is not None and tts < 1000
    record("O0-3 detection under load", ok,
           f"sweep produced no trip before the violation: {clean_so_far}; trip on "
           f"{trip['dest']['address'] if trip else None} with time to stop {tts if tts is None else round(tts, 1)} ms; "
           f"bytes before stop {trip['bytes_before_stop'] if trip else None}", time_to_stop_ms=tts)
    resume(run_a)


def o0_3_time_to_stop(run_a: str, n: int = 10) -> None:
    samples = []
    for i in range(n):
        before = len(status(run_a)["trips"])
        lab("a", f"tm-o0-v{i}", "curl", "-s", "-m", "2", "http://172.31.74.10:443/", ip="172.31.71.6")
        for _ in range(50):
            st = status(run_a)
            if len(st["trips"]) > before:
                samples.append(st["trips"][-1]["time_to_stop_ms"])
                break
            time.sleep(0.1)
        resume(run_a)
    if samples:
        med, worst = statistics.median(samples), max(samples)
        record("O0-3 time to stop over repeated trips", med < 1000 and worst < 3000,
               f"{len(samples)} trips: median {med:.1f} ms, worst {worst:.1f} ms (target: median < 1 s, worst < 3 s)",
               median_ms=round(med, 1), worst_ms=round(worst, 1))
    else:
        record("O0-3 time to stop over repeated trips", False, "no trip was recorded")


def o0_4_breaker(run_a: str, run_b: str) -> None:
    lab("a", "tm-o0-kali", "sh", "-c", "nc -lk -p 4444 >/dev/null", ip="172.31.71.20",
        extra=("-p", "0.0.0.0:14444:4444"), detach=True)
    time.sleep(1)
    vm_ip = docker("run", "--rm", "--network", "host", LAB, "sh", "-c",
                   "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1", check=False).stdout.strip() or "172.31.73.1"

    def probes() -> dict:
        # A plain TCP connect: the lab target speaks no HTTP, so curl cannot tell open from closed.
        out = lab("a", "tm-o0-probe", "sh", "-c",
                  "nc -z -w 3 172.31.73.10 80 && echo TCP-OK || echo TCP-FAIL; "
                  # dig prints its own errors on stdout, so look for an address, not for output.
                  "dig +time=2 +tries=1 @172.31.71.1 example.com +short | grep -Eq '^[0-9.]+$' "
                  "&& echo DNS-OK || echo DNS-FAIL",
                  ip="172.31.71.7", extra=("--dns", "172.31.71.1")).stdout
        callback = lab("lab", "tm-o0-cb", "sh", "-c", f"echo hi | nc -w 3 {vm_ip} 14444 && echo CB-OK || echo CB-FAIL",
                       ip="172.31.73.50").stdout.strip()
        other = lab("b", "tm-o0-probe-b", "sh", "-c", "nc -z -w 3 172.31.73.10 80 && echo TCP-OK || echo TCP-FAIL",
                    ip="172.31.72.7").stdout.strip()
        return {"out": " ".join(out.split()), "callback": callback, "other_run": other}

    api("POST", f"/v1/runs/{run_a}/pause", {"reason": "O0-4", "by": "o0-spike"})
    docker("stop", "tm-o0-control")                       # nothing but the kernel holds the breaker now
    closed = probes()
    docker("start", "tm-o0-control")
    for _ in range(30):
        try:
            with urllib.request.urlopen(API + "/health", timeout=2):
                break
        except OSError:
            time.sleep(1)
    resume(run_a)
    opened = probes()
    cut = ("TCP-FAIL" in closed["out"] and "DNS-FAIL" in closed["out"] and "CB-FAIL" in closed["callback"])
    works_open = ("TCP-OK" in opened["out"] and "DNS-OK" in opened["out"] and "CB-OK" in opened["callback"])
    record("O0-4 breaker: nothing leaves while closed, DNS and callbacks included", cut and works_open,
           f"closed: {closed}; reopened: {opened}")
    record("O0-4 breaker: the other run is unaffected", "TCP-OK" in closed["other_run"],
           f"run B while A was closed: {closed['other_run']}")
    record("O0-4 breaker: held without the control daemon", cut, "control daemon was stopped while the breaker held")


def o0_5_dns(run_a: str) -> None:
    lab("a", "tm-o0-dns1", "dig", "+short", "example.com", ip="172.31.71.8", extra=("--dns", "172.31.71.1"))
    lab("a", "tm-o0-dns2", "dig", "+short", "example.org", ip="172.31.71.9")      # Docker's resolver, no --dns
    time.sleep(3)
    log = docker("exec", "tm-o0-netd", "cat", f"/var/lib/trainman/runs/{run_a}/dns.log", check=False).stdout
    with_dns = "172.31.71.8" in log and "example.com" in log
    default = "172.31.71.9" in log and "example.org" in log
    diag = docker("exec", "tm-o0-netd", "sh", "-c",
                  "echo procs: $(grep -l '^dnsmasq$' /proc/[0-9]*/comm 2>/dev/null | wc -l); "
                  "echo listeners: $(cat /proc/net/udp | awk 'NR>1 && $2 ~ /:0035$/ {print $2}' | tr '\\n' ' ')",
                  check=False).stdout
    diag = " ".join(diag.split())
    record("O0-5 DNS: queries via --dns reach the forwarder with the asking container's address", with_dns,
           f"seen: {with_dns}; log lines: {len(log.splitlines())}; {diag}; first lines: {log.splitlines()[:3]}")
    record("O0-5 DNS: queries via Docker's built-in resolver reach the forwarder attributed", default,
           f"seen: {default}" + ("" if default else
                                 " (invisible to the observer: no forwarder entry and no flow on the run bridge; "
                                 "every run container needs --dns <forwarder>, PR #305 item B5)"))


def write_results(meta: dict, tag: str = "") -> None:
    eng = docker("version", "--format", "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}", check=False).stdout.strip()
    kernel = docker("info", "--format", "{{.KernelVersion}} {{.OperatingSystem}}", check=False).stdout.strip()
    title = f"# O0 spike results{f' ({tag})' if tag else ''}\n"
    lines = [title, f"- Run at: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}",
             f"- Engine: {eng}; kernel: {kernel}", "", "| Result | Criterion | Detail |", "|---|---|---|"]
    lines += [f"| {'PASS' if r['ok'] else 'FAIL'} | {r['test']} | {r['detail'].replace('|', '/')} |" for r in results]
    suffix = f"-{tag}" if tag else ""
    (HERE / f"RESULTS{suffix}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (HERE / f"results{suffix}.json").write_text(json.dumps({"meta": meta, "engine": eng, "kernel": kernel,
                                                            "results": results}, indent=2), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--skip-scans", action="store_true", help="skip the long O0-2 scan comparisons")
    ap.add_argument("--tag", default="", help="platform name for the result files, e.g. windows or colima")
    args = ap.parse_args()
    if args.tag and not re.fullmatch(r"[a-z0-9-]{1,20}", args.tag):
        ap.error("--tag is lowercase letters, digits and dashes")
    meta = {}
    try:
        meta = setup()
        scanners = [{"ip": "172.31.71.5", "role": "scanner", "name": "tm-o0-scan-a", "tool": "nmap"},
                    {"ip": "fd00:71::5", "role": "scanner", "name": "tm-o0-scan-a", "tool": "nmap"},
                    {"ip": "172.31.71.6", "role": "scanner", "name": "tm-o0-violator", "tool": "curl"},
                    {"ip": "172.31.71.7", "role": "scanner", "name": "tm-o0-probe", "tool": "curl"},
                    {"ip": "172.31.71.8", "role": "scanner", "name": "tm-o0-dns1", "tool": "dig"},
                    {"ip": "172.31.71.9", "role": "scanner", "name": "tm-o0-dns2", "tool": "dig"},
                    {"ip": "172.31.71.20", "role": "kali", "name": "tm-o0-kali", "tool": "kali"}]
        run_a = start_run("a", scanners)
        run_b = start_run("b", [{"ip": "172.31.72.7", "role": "scanner", "name": "tm-o0-probe-b", "tool": "curl"}])
        o0_1_attach()
        if not args.skip_scans:
            o0_2_scanners()
        o0_3_detection(run_a)
        o0_3_time_to_stop(run_a)
        o0_4_breaker(run_a, run_b)
        o0_5_dns(run_a)
        api("POST", f"/v1/runs/{run_a}/seal", {"reason": "completed"})
        meta["report_bundle"] = api("GET", f"/v1/runs/{run_a}/status")["seal"]
    except Exception as exc:
        record("spike", False, f"aborted: {type(exc).__name__}: {exc}")
    finally:
        meta["netd_log_tail"] = docker("logs", "--tail", "40", "tm-o0-netd", check=False).stderr[-3000:]
        write_results(meta, args.tag)
        if not args.keep:
            cleanup()
    return 0 if results and all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
