# O3 spike results: the passive sensor (colima)

- Run at: 2026-11-28T16:51:33+00:00
- Engine: 29.5.2 linux/arm64; kernel: 6.8.0-117-generic Ubuntu 24.04.4 LTS; This is Suricata version 7.0.10 RELEASE

| Result | Check | Detail |
|---|---|---|
| PASS | S-2 the breaker opens only once the sensor captures | sensor capturing 6.2 s after attach; breaker open |
| PASS | S-1 the sensor holds the capture capability only, as its own user, without Trainman's state | trainman Uid: 10002 10002 10002 10002 CapEff: 0000000000000000 CapBnd: 0000000000002000 / Suricata-Main Uid: 10002 10002 10002 10002 CapEff: 0000000000002000 CapBnd: 0000000000002000 / state-not-mounted |
| PASS | S-3 FR-12: a scope name on its learned address passes | addr=104.20.23.154 ok=200; status active, trips 0 |
| PASS | S-3 FR-12: another server name on the learned address trips the breaker | curl code=200 to 104.20.23.154; status held; rule FR-12: server name www.cloudflare.com is not in the policy on a learned address (check 10: on no list); time to stop 993.6030000000001 ms (from the handshake) |
| PASS | S-6 reconciliation runs during the run (results after the seal) | two flows with content sent: one after its tool call ended, one inside a running call |
| PASS | S-4 a masscan sweep (1M probes) barely touches the sensor | done in 22 s; sensor packets 145 -> 146, drops 0 |
| PASS | S-4 capture loss under a bulk transfer is measured, and judged | 400 MB at 11.52 Gbit/s in 9 s; 12048 packets, 0 dropped (0.000%); run active; sensor memory 29.58MiB / 3.814GiB |
| PASS | S-5 test 24: a killed capture holds the run, with the unobserved period recorded | held after 0.7 s; rule FR-47: the passive sensor is blind (capture exited: no error given); gap {'kind': 'sensor', 'from': '2026-11-28T16:50:49.913Z', 'to': '2026-11-28T16:50:55.371Z', 'reason': 'the passive sensor is blind: capture exited: no error given'} |
| PASS | S-5 the capture restarts and the run reopens only after the operator resumes | capturing again after 6.3 s (restarts 1); breaker open |
| PASS | S-5 test 24: a stopped sensor container holds the run | held 2.8 s after the stop; why: the sensor's heartbeat stopped |
| PASS | S-8 FR-19: a quarantined source is cut off while the rest of the run works | quarantined source got 000; another source got 200; breaker open |
| PASS | S-8 a released source works again | after release: 200 |
| PASS | S-9 FR-16: an unapproved technique is refused; an approved one is captured on the host interface | refused unapproved: True; capturing: True on tml-o3; seen at 172.31.76.20: {'flows': 3, 'bytes': 1324, 'ports': [8000]} |
| PASS | S-6 test 20: the flow after the call ended is unexplained and flagged; the one inside a call is not | unexplained from kali 1, from the running call 0; sensor flows 7 |
| PASS | S-7 the sealed report states the sensor, its capture loss and its unobserved periods | capture {'drops': 0, 'packets': 12206, 'percent': 0.0, 'restarts': 2}; 2 sensor gaps; observed 7 flows to 3 destinations, 1 MB in |
| PASS | S-7 the bundle verifies offline | verified (manifest sha256 3aecee4d4af9e13db482385e34e23c328c9607045fffbf28fe52fc737d9e5b3f, sign-off: none) |
