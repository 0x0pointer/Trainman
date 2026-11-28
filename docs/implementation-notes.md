# Implementation notes

What this first build covers, where it refines or departs from the design (revision 5),
and what is still open. Read it next to [design.md](design.md). Nothing here changes the
design document itself; fold in what you agree with.

## Status against the delivery plan (track A, Observe)

| Milestone | State |
|---|---|
| O0 proof | **Docker Desktop 29.5.3 on macOS (kernel 6.12): 15 of 16. Docker Engine 29.5.2 in Colima's Ubuntu VM (kernel 6.8): 15 of 16.** The one fail on both is the same real finding (O0-5, below). agent-smith runs on laptops, so the platforms are Docker Desktop on macOS and Windows; Windows is still to run ([platforms.md](platforms.md)). Results: `tests/spike/RESULTS.md`, `RESULTS-colima.md` |
| O1 watch and stop | Built and unit-tested: watcher (nftables renderer and privileged daemon), NFLOG reader, DNS forwarder, recorder, control daemon, breaker, passphrase approval, pending runs, first-hit trips with the operator's three decisions, sealed and signed report |
| O2 cover `http()` | agent-smith's side (HTTP worker, loopback guard, `burp_proxy` removal). Not in this repository |
| O3 evidence | Built on Trainman's side: the passive sensor (one Suricata per run bridge, capture capability only) with the server-name check (FR-12), capture loss, the blind-sensor hold (FR-47), flow summaries, upload and unexplained-flow signals and reconciliation; soft signals and thresholds, chatter list, interrupted-call marking, learned addresses with shared-address flags, the full report, sign-off, offline `trainman verify`. **O3 spike on Docker Desktop: 16 of 16 checks pass** (`tests/spike/RESULTS-O3.md`). The review page (FR-21): coverage first, drill-down per flagged item, draft decisions, sign-off, bundle export (FR-23); driven end to end in headless Chrome. The Traffic tab itself is agent-smith's |
| Operator controls | Built: quarantine of one source (FR-19, proven on the real kernel), OOB registration (FR-40), auto-pause in monitor mode (FR-25), the exception lane with a host capture (FR-16, proven on the real engine), deny-list feed sync (FR-27), and the flags the design lists for interrupted calls not run again, long DNS names, policy changes and monitor mode. Rate caps (FR-24) are Enforce-only |
| O4 default in agent-smith | agent-smith's side; the contract is in [operating.md](operating.md) |
| Track B (Enforce) | Not built. `profile: enforce` is refused with HTTP 422 |

Acceptance tests covered by unit tests, without Docker: **12** (only the approved policy
is ever loaded), **13** (an altered record breaks the chain), **16/23** (only the
passphrase approves or reopens), **18** (one changed byte is a mismatch) and **27**
(a trip in one run leaves the other running). On Docker Desktop, the O3 spike covers
**20** (an unexplained flow is flagged), **24** (a blind sensor holds the run) and the
Trainman side of **11** (the exception lane is refused when off and recorded when on).
Tests **22, 25 and 26** still need the full Docker lab with agent-smith.

## What the O3 spike showed on Docker Desktop

Suricata 7.0.10 from Debian trixie, in the image. Final run: 16 of 16 checks pass, including
quarantine and the exception lane.

| Check | Result |
|---|---|
| Sensor privilege | Suricata runs as uid 10002 with `NET_RAW` and nothing else (`CapEff 0x2000`); its supervisor holds no capability. Trainman's state volume is not visible to it |
| Breaker waits for the sensor | The capture runs 6 s after attach; the breaker opens only after that |
| FR-12, a scope name | `https://example.com` on its learned CDN address passes |
| FR-12, another name | A ClientHello for `www.cloudflare.com` sent to example.com's learned address trips the breaker, 0.6 to 0.9 s after the handshake (the sensor reads a copy, so the cut follows the handshake) |
| Load | A million masscan probes add one packet to the sensor (the kernel counts them). A 400 MB transfer at 16 Gbit/s: 0 of 12,182 packets lost. The sensor uses 30 MB of memory |
| Test 24, blind sensor | Killing the capture holds the run within 1.8 s; stopping the sensor container holds it within 2.7 to 3.5 s. Each unobserved period is in the report. The restarted capture counts as ready only once it reports its own counters (6 s) |
| Test 20, reconciliation | A flow from Kali after its tool call ended is unexplained and flagged; one inside a running call is not |
| Quarantine (FR-19) | A quarantined container gets nothing back while another container of the same run fetches normally and the breaker stays open; after release it works again |
| Exception lane (FR-16) | An unapproved technique is refused. An approved decoy scan from a host-network container is captured on `tml-o3`, the bridge the host routes the lab through, not the default route |
| Report | States `sensor: on`, the capture loss, two restarts and both unobserved periods; the bundle verifies offline |

**What the spike changed in the design of the sensor.** Each of these was found by a
result that did not fit:
1. **Suricata's own privilege drop keeps network admin.** Its libcap-ng path requires
   `NET_ADMIN` and `SETPCAP` in the container and keeps `NET_ADMIN` afterwards, which in
   the host's network namespace could rewrite Trainman's rules. The sensor runs instead
   as its own user (10002) and Suricata gets `NET_RAW` from a file capability.
2. **Offloads stay on**, because only network admin can turn them off. Checksums look
   invalid (checks are off) and packets arrive merged up to 64 KB.
3. **Any capture filter truncated packets** to Suricata's default packet size, which broke
   TLS parsing. The packet size is 64 KB.
4. **Logging every flow does not scale**: 495 MB of output and 572 MB of memory for a
   scan of 512,000 probes. The capture filter now passes only packets that can carry
   content (TCP data, SYN-ACK, FIN-ACK, UDP with a payload): 360 KB and 16 MB.
5. **A restarted capture looked ready too early**: the dead process's last counters were
   still fresh. Readiness now needs counters from the process that runs now.
6. **The image's `VOLUME` line** gave every container an anonymous volume at the state
   path, the sensor included. It is gone; compose mounts each volume where it belongs.

## What O0 showed on Docker Desktop

| Criterion | Result |
|---|---|
| O0-1 attach | Trainman's own table loads in the VM's namespace next to Docker's rules, whose back end there is iptables-nft. A container in that namespace captures on the run bridge. Docker's nftables back end is untested |
| O0-2 scanners on the run network | Identical open ports to the host network for nmap SYN (IPv4 and **IPv6**), UDP, version scans and OS detection. masscan from the run network finds everything nmap finds. A full-port sweep of the lab /24 (all 65,535 ports of every live host) gives the same results with **zero conntrack drops** |
| O0-3 detection under load | During the sweep the in-scope flows produce no report at all: over the spike runs the kernel judged more than two million in-scope connections without involving user space. One out-of-list connection trips the breaker. **Time to stop: 2.9 ms median and 7.1 ms worst over 10 trips**, against targets of 1 s and 3 s. On a local bridge the whole violating exchange (296 bytes out, 237 back) completes before the cut. That is Observe's stated limit, and the report shows it |
| O0-4 breaker | While closed: nothing leaves the run network (TCP, DNS to the forwarder, and an inbound reverse-shell callback through a published port are all cut). The other run keeps working. The cut holds with the control daemon stopped |
| O0-5 DNS | Through the forwarder (`--dns <bridge IP>`), every query is logged with the asking container's address. **Through Docker's built-in resolver (no `--dns`) the query is invisible**: no forwarder entry, and no flow on the run bridge |

The O0-5 result has two consequences for agent-smith. First, every run container must get
`--dns <forwarder>` (PR #305 work item B5); it is mandatory, not optional. Second, without
it a scope *name* resolved through Docker's resolver never reaches the learned sets, so the
connection that follows is judged a violation: a false trip. O0 also settles the open
decision 'Resolver': the packaged dnsmasq (2.91) writes answers into nftables sets.

**Bugs the real engine exposed, all fixed:**
1. The watcher could not restart a DNS forwarder: dnsmasq drops to an unprivileged
   user, and without the `KILL` capability root cannot signal it. The watcher now has
   `KILL`, and a failed request gets an error answer instead of a dropped connection.
2. The watcher could not write the DNS log, because run directories were not
   group-writable. They are now mode 2770. The log copier always drains dnsmasq's output,
   so a full pipe can never stall DNS, and an unwritable log becomes a recorded gap.
3. **A fresh watcher inherited an earlier install's run objects.** The kernel table
   outlives the container, and run index 1 reused the old counters, sets and breaker, so a
   signed report would have carried another install's numbers. The watcher now purges every
   object that belongs to no adopted run before it creates anything.
4. The report called its kernel counters 'new flows'. They count connection-opening
   packets: a flow's first packet plus retransmissions before any reply. The report now
   says exactly that.
5. The spike harness itself, three times: a non-executable lab target, a probe that could
   not tell open from closed, and `dig` printing its errors on stdout. Each was found by a
   result that did not fit, and fixed.

## Refinements and departures from the design

1. **Hard trips are applied by the watcher, not by the control daemon.** The design puts
   trip logic in the control daemon, which asks the watcher to close a breaker. A hard
   violation needs no judgement, though: the first flow trips. So `netd` closes the
   breaker in the same moment it reads the kernel's report, then tells the control daemon.
   That keeps the time to stop independent of the unprivileged daemon (FR-44). Soft
   signals and every decision stay in the control daemon. If the control daemon sees a
   hard violation that the watcher did not trip on, it closes the breaker itself.
2. **The forwarder learns names by subtree.** dnsmasq matches a domain and everything
   below it. A listed exact name such as `app.acme.example` therefore also teaches the
   kernel the addresses of `x.app.acme.example`, and `*.staging.acme.example` also covers
   `staging.acme.example`. It errs towards allowing, never towards a false trip. The
   control daemon re-judges every report with exact semantics and flags any disagreement
   (`rejudged`).
3. **Learned addresses live for the run, and shared ones are flagged.** dnsmasq writes
   answers into the sets without their TTL. An address learned for a scope name stays
   allowed until the run ends. A timer would cause false trips, because scanners resolve
   once and connect for hours. The control daemon attributes each answer to the name that
   was asked, as dnsmasq does when it learns, even when the address arrives behind a
   CNAME. An address is flagged `shared_address`, once, when it was learned and also
   answered for a name under another registrable domain or for a name the policy does
   not allow (an excluded host, for instance). Every host on such an address is
   reachable. The report lists every learned address with the names that taught it, the
   names that also resolved to it and the CNAME targets. The passive sensor's server-name
   check closes the gap for TLS, QUIC and cleartext HTTP (refinement 14); the flag keeps
   it visible for review, and covers what has no server name.
4. **Strict sources default to on, and an approved run waits for its first container.**
   The policy field `observe.strict_sources` (true by default, per FR-45) makes any
   unregistered source on the run network a hard violation. After approval, a run that has
   never registered a container has the status `waiting_for_sources`, with the breaker
   closed. The first registration loads the source into the kernel and then opens the
   breaker, if the window allows. An agent-smith without work item B4 therefore gets a run
   that waits instead of one that trips on its first flow. A policy may set
   `strict_sources: false`; that setting is part of the signed policy and the report.
5. **DNS sent straight to the host's resolvers is recorded, not tripped.** A packet from
   the run network to one of the host's resolvers on port 53 is recorded and flagged as
   'DNS bypass' instead of tripping as check 10. O0-5 showed that on Docker Desktop
   Docker's own resolver never produces such a packet: it resolves outside the run
   network and cannot be seen at all. So `--dns <forwarder>` on every run container is the
   only reliable path, and the bypass rule catches only tools that query the host's
   resolvers themselves.
6. **Windows and phases are kept by the control daemon.** A once-a-second ticker closes
   the breaker at the end of the window, opens it at the start, and re-applies the
   address plan when a phase ends. The kernel rules hold no time.
7. **A sealed run keeps its breaker closed until `detach`.** Traffic after the seal goes
   to `alerts.jsonl`, never into the sealed records.
8. **Passphrase lock-out (addition).** Five wrong attempts within five minutes lock the
   passphrase routes for 60 seconds, doubling after that. The minimum length is 12.
9. **Bytes before stop** are the first packet's length (from its IP header) plus the
   kernel's byte counters of flows marked as violations, until the breaker closed.
10. **Deny lists** are local files. A list that is named but missing is reported, never
    treated as empty. `trainman feeds sync` refreshes them (refinement 22).
11. **The sensor keeps `NET_RAW` for its lifetime.** The design has it drop to an
    unprivileged user once its capture is open. It never holds more than `NET_RAW`, as
    its own user, but it does not drop that one (Suricata's own drop would keep network
    admin, which is worse).
12. **One Suricata process per run bridge**, started by a supervisor in one sensor
    container. A capture cannot be added to a running Suricata, and one process per run
    keeps each run's capture loss its own. The container count stays one per host.
13. **The sensor sees content, not probes.** Bare SYN, RST and empty UDP probes, ICMP,
    IPv6 packets with extension headers, and traffic that stays inside the run network
    are left out of the capture. The kernel still judges and counts all of them; only the
    sensor's metadata (names, sizes) is missing for them.
14. **The server-name check comes after the handshake.** A name outside the policy on a
    learned address is a hard violation and trips, but the sensor reads a copy, so the
    ClientHello and the first reply have passed. The trip records the time from the
    handshake to the cut and no byte count (the flow's summary has it).
15. **Server names in the scope's ranges.** Any name passes, an excluded name trips, and a
    name is flagged as unusual when it matches neither the policy nor the names that
    resolved to that address. Each name is judged once per connection, so a new host
    header on a kept-alive connection (virtual-host fuzzing) is judged again.
16. **A blind sensor holds at once.** Any capture exit holds the run, including a crash
    the supervisor restarts within seconds; those seconds were unobserved. Capture loss
    is judged over a sliding minute, and only once at least 1,000 packets were seen.
17. **Flows with content are summarised**, per source and destination, every 30 seconds.
    Unexplained flows are also recorded one by one, up to 1,000 per run; the summaries
    count the rest. Suricata's output files are deleted once read.
18. **One DNS query is a flag of its own only when its name looks like data**: a label of
    40 characters or more, or 100 in all. Every out-of-policy name is still recorded,
    counted against `dns_out_of_policy_names` and listed in the report. One flag per
    query would bury a reviewer after one wordlist scan.
19. **Quarantine** (FR-19) works like the breaker, for one address: two verdict maps at the
    breaker's priority send the bridge into per-run chains that drop traffic from or to
    the run's quarantine set. agent-smith or the operator can quarantine with the service
    token, as it can pause; releasing needs the passphrase, as reopening does.
20. **OOB registration** (FR-40) records the minted domain and flags a third-party provider.
    It changes nothing in the kernel: the forwarder already learns names under the
    provider's approved suffixes, and a domain under another root is refused.
21. **The exception lane** (FR-16). Trainman checks each lane run itself, not only
    agent-smith: the lane and the technique must be in the approved policy, every target
    inside the scope's address ranges and outside the exclusions, and the sensor
    installed. The host capture sees everything to and from the targets, ARP included, on
    the interface the host routes them through; the report tallies it per target. Names
    as lane targets are not accepted; agent-smith resolves them first.
22. **Feed sync** (FR-27) is an operator command over HTTPS, from a sources file in the
    volume, never part of a run. Each run records the hash and size of every deny list it
    used.
23. **Rate caps** (FR-24) are not built. A cap sits in the traffic path, which the Observe
    profile rules out (FR-42); they belong to Enforce.

## Residual risks found while building

- **A compromised control daemon can open breakers.** It parses DNS logs, which are
  target-side content, and it holds the passphrase check. The watcher trusts its
  open-breaker requests. A fix would have the watcher verify proof of the passphrase
  itself, at the cost of the passphrase or a derived key reaching the privileged side.
- **A compromised sensor can lie.** It can hide server names, invent counters or omit
  flows. It cannot change rules or reach Trainman's state, and every destination is
  still judged in the kernel. With `NET_RAW` in the host's network namespace it could send
  raw packets.
- **Without B4, attribution is per run only.** In single-run mode (`SMITH_SINGLE_RUN`)
  there is no run network to watch, so agent-smith must create one there too, as the
  design says.

## Decisions by the design owner (2026-11-28)

1. **Hard trips stay in the watcher** (refinement 1). A hard violation needs no
   judgement, only speed. In the watcher, the stop takes milliseconds and holds when the
   control daemon is slow, stopped or compromised. The control daemon parses DNS logs,
   which are target-side content, so it is the weaker of the two. Auditability is kept:
   every trip record carries `tripped_by` (`watcher` or `control`), and every decision
   afterwards is the operator's, with their name and the time.
2. **Learned addresses live for the run, with no timer** (refinement 3). A timer would
   trip runs that do exactly what was approved, and it would not close the real gap,
   which is a shared address. The report's learned-address table and the
   `shared_address` flag make that gap visible; the passive sensor's server-name check
   closes it.
3. **Strict sources stay on, and an approved run waits for its first container**
   (refinement 4). Refusing the approval instead would have forced agent-smith to
   register containers before approval, against the order in [operating.md](operating.md).
