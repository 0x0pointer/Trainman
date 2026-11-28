# O0 spike results (colima)

- Run at: 2026-11-28T16:49:54+00:00
- Engine: 29.5.2 linux/arm64; kernel: 6.8.0-117-generic Ubuntu 24.04.4 LTS

| Result | Criterion | Detail |
|---|---|---|
| PASS | O0-1 attach: table loads next to Docker's rules | inet trainman loaded=True; Docker's chains seen via iptables-nft |
| PASS | O0-1 attach: capture on the run bridge from the host namespace | 3 packets captured on tmr-o0a |
| PASS | O0-2 nmap SYN 1-10000, IPv4 | run network 20 open, host network 20 open |
| PASS | O0-2 nmap UDP, IPv4 | run network 2 open, host network 2 open |
| PASS | O0-2 nmap version scan, IPv4 | run network 4 open, host network 4 open |
| PASS | O0-2 nmap SYN, IPv6 | run network 20 open, host network 20 open |
| PASS | O0-2 nmap OS detection, IPv4 | run: ['Running: Linux 4.X/5.X, MikroTik RouterOS 7.X'] host: ['Running: Linux 4.X/5.X, MikroTik RouterOS 7.X'] |
| PASS | O0-2 masscan from the run network finds what nmap finds from the host network | masscan on run network 20 open, nmap ground truth 20 open |
| PASS | O0-2 full-port sweep of a /24 (live hosts, all 65535 ports) | run 20 open in 3s, host 20 open; conntrack drops during the sweep: 0 |
| PASS | O0-3 detection under load | sweep produced no trip before the violation: True; trip on 172.31.74.10 with time to stop 5.5 ms; bytes before stop {'sent': 296, 'received': 237} |
| PASS | O0-3 time to stop over repeated trips | 10 trips: median 3.0 ms, worst 4.4 ms (target: median < 1 s, worst < 3 s) |
| PASS | O0-4 breaker: nothing leaves while closed, DNS and callbacks included | closed: {'out': 'TCP-FAIL DNS-FAIL', 'callback': 'CB-FAIL', 'other_run': 'TCP-OK'}; reopened: {'out': 'TCP-OK DNS-OK', 'callback': 'CB-OK', 'other_run': 'TCP-OK'} |
| PASS | O0-4 breaker: the other run is unaffected | run B while A was closed: TCP-OK |
| PASS | O0-4 breaker: held without the control daemon | control daemon was stopped while the breaker held |
| PASS | O0-5 DNS: queries via --dns reach the forwarder with the asking container's address | seen: True; log lines: 19; procs: 2 listeners: 01481FAC:0035 01471FAC:0035 0100007F:0035 0105A8C0:0035; first lines: ['Nov 28 16:48:33 dnsmasq[16]: started, version 2.91 cache disabled', 'Nov 28 16:48:33 dnsmasq[16]: compile time options: IPv6 GNU-getopt DBus no-UBus i18n IDN2 DHCP DHCPv6 no-Lua TFTP conntrack ipset nftset auth DNSSEC loop-detect inotify dumpfile', 'Nov 28 16:48:33 dnsmasq[16]: using nameserver 192.168.5.1#53'] |
| FAIL | O0-5 DNS: queries via Docker's built-in resolver reach the forwarder attributed | seen: False (invisible to the observer: no forwarder entry and no flow on the run bridge; every run container needs --dns <forwarder>, PR #305 item B5) |
