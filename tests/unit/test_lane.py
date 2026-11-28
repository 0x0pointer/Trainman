"""The exception lane (FR-16): host-network techniques, checked against the policy and
recorded on the host interface, always flagged, never contained."""
import json

import pytest
import yaml

from trainman.control.auth import Auth
from trainman.control.service import Service, ServiceError
from trainman.sensor.config import SensorSpec, SensorSpecError, render_config, render_host_bpf
from trainman.sensor.daemon import route_interface

from .conftest import DESIGN_POLICY, T_RUN
from .test_control import PASS, Clock, FakeNetd, run
from .test_sensor import RUN, capturing, eve, senv, started, stamp, stats  # noqa: F401 - senv is a fixture

LANE = yaml.safe_load(DESIGN_POLICY)
LANE["exception_lane"] = {"enabled": True, "techniques": ["l2-discovery", "decoy-scan"]}
LANE_POLICY = yaml.safe_dump(LANE)


def records(svc):
    return [json.loads(line) for line in open(svc.runs[RUN].recorder.path)]


def test_a_host_capture_spec_and_its_filter():
    spec = SensorSpec.from_dict({"run_id": "x1-run-a", "bridge": "auto", "kind": "host",
                                 "targets": ["203.0.113.0/28", "2001:db8:50::/64"]})
    assert spec.kind == "host" and render_host_bpf(spec.targets) == "arp or net 203.0.113.0/28 or net 2001:db8:50::/64"
    with pytest.raises(SensorSpecError):
        render_config(spec, cluster_id=100)                           # 'auto' is resolved first
    text = render_config(spec.with_interface("eth0"), cluster_id=100)
    assert "interface: eth0" in text and "arp or net 203.0.113.0/28" in text
    with pytest.raises(SensorSpecError):
        SensorSpec.from_dict({"run_id": "x1-run-a", "bridge": "auto", "subnets": ["10.0.0.0/24"]})  # auto is host-only
    with pytest.raises(SensorSpecError):
        SensorSpec.from_dict({"run_id": "x1-run-a", "bridge": "eth0", "kind": "host", "targets": []})


def test_the_route_decides_the_interface(tmp_path):
    r4 = tmp_path / "route"
    r4.write_text(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        "tml-o3\t004C1FAC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"          # 172.31.76.0/24
        "down0\t00001FAC\t00000000\t0000\t0\t0\t0\t0000FFFF\t0\t0\t0\n")          # 172.31.0.0/16, not up
    r6 = tmp_path / "ipv6_route"
    r6.write_text("20010db8005000000000000000000000 30 00000000000000000000000000000000 00 "
                  "00000000000000000000000000000000 00000100 00000001 00000000 00000001 br-lab\n")
    assert route_interface("172.31.76.20", str(r4), str(r6)) == "tml-o3"
    assert route_interface("8.8.8.8", str(r4), str(r6)) == "eth0"
    assert route_interface("2001:db8:50::1", str(r4), str(r6)) == "br-lab"
    assert route_interface("2001:db9::1", str(r4), str(r6)) is None


def test_the_lane_is_refused_unless_the_policy_and_the_scope_allow_it(senv):
    svc, _, _, _ = started(senv)                                      # the design policy: lane off
    with pytest.raises(ServiceError) as err:
        svc.exception_start(RUN, "l2-discovery", ["203.0.113.0/28"])
    assert err.value.status == 403 and "off" in err.value.message
    (refused,) = [r for r in records(svc) if r.get("kind") == "refused"]
    assert refused["type"] == "exception" and refused["technique"] == "l2-discovery"


def test_lane_checks(senv):
    svc, _, _, _ = started(senv, policy=LANE_POLICY)
    for technique, targets, status in (("fragmentation", ["203.0.113.0/28"], 403),     # not approved
                                       ("decoy-scan", ["198.51.100.0/28"], 422),        # outside the scope
                                       ("decoy-scan", ["203.0.113.192/27"], 422),       # overlaps an exclusion
                                       ("decoy-scan", ["not a network"], 400)):
        with pytest.raises(ServiceError) as err:
            svc.exception_start(RUN, technique, targets)
        assert err.value.status == status, (technique, targets)


def test_without_a_sensor_the_lane_cannot_run(tmp_path):
    from .test_control import approve, attach
    clock = Clock(T_RUN)
    svc = Service(tmp_path / "state", FakeNetd(), clock=clock, auth=Auth(tmp_path / "state" / "secrets"))
    svc.netd_seen = clock()
    svc.auth.set_passphrase(PASS)
    attach(svc)
    approve(svc, policy=LANE_POLICY)
    with pytest.raises(ServiceError) as err:
        svc.exception_start(RUN, "decoy-scan", ["203.0.113.0/28"])
    assert err.value.status == 409


def test_a_lane_run_is_captured_flagged_and_reported(senv):
    svc, _, clock, link = started(senv, policy=LANE_POLICY)
    out = svc.exception_start(RUN, "decoy-scan", ["203.0.113.0/28"], call_id="c-7")
    xid = out["xid"]
    want = json.loads((link.root / "want" / f"{xid}.json").read_text())
    assert want == {"run_id": xid, "bridge": "auto", "kind": "host", "targets": ["203.0.113.0/28"]}
    (start,) = [r for r in records(svc) if r.get("kind") == "start"]
    assert start["flag"] is True and "outside the breaker" in start["rule"]
    d = link.root / "runs" / xid
    d.mkdir(parents=True)
    (d / "eve-1.json").write_text("\n".join([
        eve("flow", src="192.168.65.3", dst="203.0.113.5", dport=22, bytes_toserver=120, bytes_toclient=0,
            start=stamp(T_RUN), end=stamp(T_RUN)),
        eve("flow", src="192.168.65.3", dst="203.0.113.5", dport=80, bytes_toserver=60, bytes_toclient=40,
            start=stamp(T_RUN), end=stamp(T_RUN))]) + "\n")
    svc.ingest_lanes(svc.runs[RUN])
    assert svc.status(RUN)["exceptions"][xid]["end"] is None
    end = svc.exception_end(RUN, xid)
    assert end["seen"]["203.0.113.5"] == {"flows": 2, "bytes": 220, "ports": [22, 80]}
    assert not (link.root / "want" / f"{xid}.json").exists()
    run(svc.seal(RUN, "completed"))
    report = json.loads((svc.runs[RUN].dir / "report" / "report.json").read_text())
    (lane,) = report["exception_lane"]["runs"]
    assert lane["technique"] == "decoy-scan" and lane["seen"]["203.0.113.5"]["flows"] == 2
    assert any(f["summary"].startswith("exception lane: decoy-scan") for f in report["flags"])
    assert "Exception lane" in (svc.runs[RUN].dir / "report" / "report.html").read_text()


def test_the_seal_ends_a_lane_left_open(senv):
    svc, _, _, link = started(senv, policy=LANE_POLICY)
    xid = svc.exception_start(RUN, "l2-discovery", ["203.0.113.0/28"])["xid"]
    run(svc.seal(RUN, "completed"))
    assert svc.runs[RUN].meta["exceptions"][xid]["end"] is not None
    assert not (link.root / "want" / f"{xid}.json").exists()
