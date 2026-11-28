# O3 spike results: the passive sensor

- Run at: 2026-11-28T16:20:16+00:00
- Engine: 29.5.3 linux/arm64; kernel: 6.12.76-linuxkit Docker Desktop; This is Suricata version 7.0.10 RELEASE

| Result | Check | Detail |
|---|---|---|
| PASS | S-2 the breaker opens only once the sensor captures | sensor capturing 6.2 s after attach; breaker open |
| PASS | S-1 the sensor holds the capture capability only, as its own user, without Trainman's state | trainman Uid: 10002 10002 10002 10002 CapEff: 0000000000000000 CapBnd: 0000000000002000 / Suricata-Main Uid: 10002 10002 10002 10002 CapEff: 0000000000002000 CapBnd: 0000000000002000 / state-not-mounted |
| PASS | S-3 FR-12: a scope name on its learned address passes | addr=104.20.23.154 ok=200; status active, trips 0 |
| PASS | S-3 FR-12: another server name on the learned address trips the breaker | curl code=200 to 104.20.23.154; status held; rule FR-12: server name www.cloudflare.com is not in the policy on a learned address (check 10: on no list); time to stop 556.5799999999999 ms (from the handshake) |
| PASS | S-6 reconciliation runs during the run (results after the seal) | two flows with content sent: one after its tool call ended, one inside a running call |
| PASS | S-4 a masscan sweep (1M probes) barely touches the sensor | done in 23 s; sensor packets 266 -> 267, drops 0 |
| PASS | S-4 capture loss under a bulk transfer is measured, and judged | 400 MB at 15.52 Gbit/s in 11 s; 12099 packets, 0 dropped (0.000%); run active; sensor memory 57.68MiB / 7.75GiB |
| PASS | S-5 test 24: a killed capture holds the run, with the unobserved period recorded | held after 2.0 s; rule FR-47: the passive sensor is blind (capture exited: no error given); gap {'kind': 'sensor', 'from': '2026-11-28T16:19:29.910Z', 'to': '2026-11-28T16:19:32.663Z', 'reason': 'the passive sensor is blind: capture exited: no error given'} |
| PASS | S-5 the capture restarts and the run reopens only after the operator resumes | capturing again after 6.3 s (restarts 1); breaker open |
| PASS | S-5 test 24: a stopped sensor container holds the run | held 3.8 s after the stop; why: the sensor's heartbeat stopped |
| PASS | S-8 FR-19: a quarantined source is cut off while the rest of the run works | quarantined source got 000; another source got 200; breaker open |
| PASS | S-8 a released source works again | after release: 200 |
| PASS | S-9 FR-16: an unapproved technique is refused; an approved one is captured on the host interface | refused unapproved: True; capturing: True on tml-o3; seen at 172.31.76.20: {'flows': 2, 'bytes': 1266, 'ports': [8000]} |
| PASS | S-6 test 20: the flow after the call ended is unexplained and flagged; the one inside a call is not | unexplained from kali 1, from the running call 0; sensor flows 7 |
| PASS | S-7 the sealed report states the sensor, its capture loss and its unobserved periods | capture {'drops': 0, 'packets': 12378, 'percent': 0.0, 'restarts': 2}; 2 sensor gaps; observed 7 flows to 3 destinations, 1 MB in |
| PASS | S-7 the bundle verifies offline | verified (manifest sha256 856efe6f04874864a83aeaf31929f51b2819a83ccd743a858eadc56328737067, sign-off: none) |
