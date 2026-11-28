# Implementation notes

What this first build covers, where it refines or departs from the design (revision 5),
and what is still open. Read it next to [design.md](design.md). Nothing here changes the
design document itself; fold in what you agree with.

## Status against the delivery plan (track A, Observe)

| Milestone | State |
|---|---|
| O0 proof | **Run on Docker Desktop 29.5.3, Linux arm64 VM (kernel 6.12): 15 of 16 checks pass.** The one fail is a real finding, below. Linux amd64 and arm64 with native Docker are still to run. Results: `tests/spike/RESULTS.md` |
| O1 watch and stop | Built and unit-tested: watcher (nftables renderer and privileged daemon), NFLOG reader, DNS forwarder, recorder, control daemon, breaker, passphrase approval, pending runs, first-hit trips with the operator's three decisions, sealed and signed report |
| O2 cover `http()` | agent-smith's side (HTTP worker, loopback guard, `burp_proxy` removal). Not in this repository |
| O3 evidence | Partly built: soft signals and thresholds (wired for DNS and recorded flows), chatter list, interrupted-call marking, reconciliation of recorded flows, learned addresses with shared-address flags, the full report structure, sign-off, offline `trainman verify`. **Not built:** the passive sensor (Suricata) and therefore capture-loss measurement and flow-level records of in-policy traffic, and the drill-down review UI (`report.html` serves as the review view for now) |
| O4 default in agent-smith | agent-smith's side; the contract is in [operating.md](operating.md) |
| Track B (Enforce) | Not built. `profile: enforce` is refused with HTTP 422 |

Acceptance tests covered by unit tests, without Docker: **12** (only the approved policy
is ever loaded), **13** (an altered record breaks the chain), **16/23** (only the
passphrase approves or reopens), **18** (one changed byte is a mismatch) and **27**
(a trip in one run leaves the other running). Tests **22, 24, 25 and 26** need the
Docker lab.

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
   names that also resolved to it and the CNAME targets. The server-name check of the
   passive sensor (O3) closes the gap; until then the flag makes it visible for review.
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
    treated as empty. Feed sync is not built.

## Residual risks found while building

- **A compromised control daemon can open breakers.** It parses DNS logs, which are
  target-side content, and it holds the passphrase check. The watcher trusts its
  open-breaker requests. A fix would have the watcher verify proof of the passphrase
  itself, at the cost of the passphrase or a derived key reaching the privileged side.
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
   `shared_address` flag make that gap visible; the passive sensor (O3) closes it.
3. **Strict sources stay on, and an approved run waits for its first container**
   (refinement 4). Refusing the approval instead would have forced agent-smith to
   register containers before approval, against the order in [operating.md](operating.md).
