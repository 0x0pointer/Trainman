# Trainman: functional and technical design

**Nov 28 2026 · @Glenn · Revision 5 (working draft)**

> **About this file.** This is the Markdown working copy of the design, converted from
> the PDF so it can keep being edited. Revision 4 folds in the review that cross-checked
> the design against the real agent-smith tree (`main` ≈ commit `391a582`) and against
> **PR #305** (the database-backed multi-run control plane). Changes made in this revision
> are tagged inline with *(rev 4)* and summarised in **“Design review, revision 4”** below.
> Add your own edits freely; the *(rev 4)* tags are only there to make the review diff visible.
>
> **Revision 5** splits Trainman into two profiles of one product: **Observe**, the new
> default, which watches traffic and can stop a scan, and **Enforce**, the gateway of
> revisions 1 to 4, now opt-in per engagement. Changes are tagged *(rev 5)* and summarised
> in **'Design review, revision 5'**. Revision 5 also withdraws finding F of revision 4
> after a check against the PR #305 head `adf9488`.

---

## Summary

*(rev 5, rewritten)* Trainman watches every connection an agent-smith scan makes, compares
it with the scope a person approved, can stop the scan on its own, and seals a traffic
report onto each scan. It ships as two profiles of one product. They share the policy, the
records, the report and the dashboard flow.

- **Observe (default).** Trainman sits beside the traffic. Nothing is refused or modified. The first connection outside the approved lists pauses the run, and softer signals are judged against thresholds.
- **Enforce (opt-in per engagement).** Trainman sits in the path, as the egress gateway of revisions 1 to 4: every tool must cross it, and it lets through only what the policy lists.

The promise differs. Observe says 'we saw it and stopped the run within seconds'. Enforce
says 'it could not leave'. A line below that names no profile holds for both.

- **Ships by default.** agent-smith installs and starts it, and refuses to scan when it is not healthy. *(rev 5: the default install runs the Observe profile.)*
- **Starts in the dashboard.** A wizard takes the scope from a person, shows the policy for approval and launches the client without shell or web tools of its own.
- **Allowlist first.** Scope targets, approved dependencies and named infrastructure pass. Everything else is a violation: refused in Enforce, recorded in Observe while the run is paused on the first hit *(rev 5)*. Country and threat-feed deny lists sit on top.
- **Unmodified by default.** Tool traffic is forwarded byte for byte. Only Smith's own HTTP worker is decrypted, for a full record. *(rev 5: this line describes Enforce. Observe puts no Trainman component in the path and decrypts nothing.)*
- **`http()` is covered.** *(rev 5, changed)* It executes in a worker container on the run's network, not in the host process: observed there in Observe, behind the gateway in Enforce.
- **Nothing lost silently.** A technique that cannot cross a gateway runs on a recorded exception lane, and the report lists anything not run.
- **Every scan carries its evidence.** At the end Trainman seals a report of the scan's traffic. agent-smith attaches it to the scan, verifies it and shows it next to the findings. *(rev 4: for third-party tools over TLS this evidence is address/metadata-level, not request bodies — see Q6 note under Records and review.)*
- **One stack per run.** *(rev 4, changed)* Each scan launched from the dashboard gets its own Trainman stack — networks, lanes, listeners — allocated per run, on top of PR #305's run isolation. See **Reconciliation with PR #305**. *(rev 5: that is the Enforce profile. In Observe one shared observer watches every run's network, with policy, records and breaker kept per run.)*
- **Separate project.** It lives in its own repository in the NullPointer organisation and publishes one image for amd64 and arm64.
- **Known limits.** It does not contain a compromised agent-smith host process or the client's connection to its model, and it cannot see inside pivot tunnels. *(rev 5: Observe detects and stops; it does not prevent. The first packets of a violation have left before the run is paused, and it records addresses and metadata, never content.)*

The name comes from the Matrix character who controls the only crossing between two
worlds. *(rev 5)* This document says 'the observer' for the running component of the Observe
profile, 'the gateway' for that of the Enforce profile, and 'Trainman' when both are meant.

---

## Design review, revisions 2 and 3

A critical review of the first draft found eleven serious problems. Designing the scan
start and the scan report in revision 3 surfaced three more, numbered 12 to 14. Three
rules now govern the design, and the sections below follow them.

1. **Everything a tool call causes is contained, `http()` included.** The MCP server process opens no connection beyond loopback.
2. **No finding is traded away silently.** Traffic crosses the gateway unmodified by default. A technique that cannot cross it runs on a recorded exception lane, or the report lists it as not run.
3. **Every scan carries its evidence.** A scan ends with a sealed Trainman report attached to it, or with a statement that it ran without containment.

| # | Problem in the first draft | Why it is serious | Change |
|---|---|---|---|
| 1 | `http()` and other in-process callers ran on the host and were only routed by code | Nothing enforced it. The model can set `burp_proxy` to any address when `poc=true`, which turns `http()` into an exit. Notifiers, AI red-team calls and discovery (`core/notifiers/`, `mcp_server/redteam_tools.py`, `mcp_server/scan_engine/discovery.py`) open sockets in the same process | These calls execute in an HTTP worker container behind the gateway. The MCP server gets a loopback-only socket guard. The PoC replay proxy becomes an operator setting |
| 2 | Web tools were decrypted by default | A parsing proxy rewrites or rejects what tests rely on: malformed requests, request smuggling, exact timing for race conditions, HTTP/2-specific attacks, client certificates, TLS findings. Mixed tools such as nuclei also run TLS and network checks | The default lane forwards bytes untouched. Decryption is limited to Smith's own HTTP worker and can be switched off per request |
| 3 | 'Name and address must agree' | It refuses Host-header injection tests and virtual-host fuzzing | For addresses inside the scope ranges any server name passes, and unusual ones are flagged. The name check applies only to shared addresses learned from DNS |
| 4 | Redirects out of scope were refused, with no notion of dependencies | Sign-in through an identity provider and pages that load third-party scripts stop working, so authenticated coverage is lost. Subdomain-takeover checks must resolve and fingerprint third-party names | New policy class `dependencies:` reachable from the worker and the browser, never scanned. An observe pass lists what the application needed, for operator approval |
| 5 | Callbacks were accepted only from scope addresses | Blind SSRF, XXE and command-injection callbacks arrive from wherever the target's outbound traffic exits, often not a scope address | Listener ports accept any source. Every hit is recorded, and unknown sources are flagged |
| 6 | Public interaction servers and all run-time downloads were blocked by default | Most users have no self-hosted interaction server, so blind findings disappear. Fresh templates and public proof-of-concept code cannot be fetched, so new CVEs go unverified | Public interaction servers are allowed by default as flagged third parties. A fetch broker downloads read-only from approved sources and records every fetch |
| 7 | The proxy answered refusals with HTTP 403 | A tool cannot tell a synthetic 403 from the target's answer. That creates false findings and hides real ones. A refused DNS name looked like a host that does not exist | Refusals happen below HTTP: reset, ICMP prohibited, DNS REFUSED. The reason reaches agent-smith out of band and is added to the tool result |
| 8 | Scans crossed two address translations with shortened tracking timeouts, and IPv6 was a non-goal | Late replies would be dropped and ports misread. Decoys, spoofed sources, fragmentation tests and layer-2 techniques cannot cross a routed gateway at all. IPv6-only services would never be tested | Timeouts stay above scanner timeouts. An exception lane runs those techniques on the host network, pre-checked and recorded. IPv6 is required before the gateway becomes the default |
| 9 | Sources were identified by address on one shared network | Kali has root and raw sockets, so it can spoof another container's address or intercept its traffic | One no-route network per source class. The gateway identifies a source by the interface it arrives on |
| 10 | The policy was built from session-start arguments | Those arguments come from the model (`mcp_server/session_tools/start.py`), so the model would write its own allowlist | The policy activates only after operator approval. Session arguments are a proposal |
| 11 | One container held firewall, proxy, sensor and keys with full network privilege, and the routed path was unproven | Proxy and sensor parse hostile traffic, so a parser bug would hand over the allowlist. Routing through a neighbour container on an internal Docker network depends on the host's bridge filtering | The enforcer is separated from proxy and sensor, which run without network privilege. Milestone 0 proves the routed path on every supported platform before anything else is built |
| 12 | The client's own tools were outside the design | The dashboard launches the client with permission prompts skipped and every built-in tool on. The model can run a shell command or fetch a URL on the host without touching the gateway | The dashboard launches the client with a read-only tool set. Scans start from a wizard, so the scope comes from a person |
| 13 | The traffic record was not tied to the scan | The review lived in the gateway and the dashboard only linked to it. A scan could be reported without anyone seeing its traffic, and nothing bound a set of findings to its records | Trainman seals one report per scan. agent-smith attaches it to the scan, verifies it and shows a containment status on every scan |
| 14 | Operator approval could be given by the agent | The dashboard token is minted by the MCP server, kept in a file and handed to the model in the dashboard link. Whoever holds it and reaches the dashboard port can call every route, approval included | Approval, widening, exception-lane enabling and sign-off need an operator passphrase that is stored only as a hash. Source networks cannot reach the dashboard |

### What the review could not fix

- Traffic inside pivot tunnels stays invisible to the gateway, and data parked on an in-scope target cannot be prevented.
- Exception-lane traffic is recorded, not contained.
- Server names are checked without decryption, so domain fronting on a shared CDN address remains possible.
- The client's connection to a cloud model is outside the gateway. A scan started from the client keeps whatever tools that client is configured with.
- Verifying a report does not outlast root on the scan host, unless the manifest hash is sent off the host.

---

## Design review, revision 4 *(new)*

Revision 4 reconciles the design with the real agent-smith code and with **PR #305**, the
database-backed multi-run control plane that adds “start/list/stop isolated runs” to the
dashboard. PR #305 was merged-adjacent when this design was first written and already
decides several things the first draft re-invented. The net effect: most of the mechanism
is unchanged; the concurrency model, the auth story and three mechanism details are
corrected.

| # | Finding | Why it matters | Change |
|---|---|---|---|
| A | The design assumed “one engagement per gateway; parallel engagements each get their own stack”, written against a pre-#305 tree | PR #305 is explicitly multi-run: one control plane on a fixed port 7777, per-run Docker networks `smith-run-<id>`, per-run workdirs, ephemeral host ports, and run-scoped tokens | New section **Reconciliation with PR #305**. Trainman becomes per-run by extending PR #305's `tools/run_container.py` seam (make `smith-run-<id>` `internal`, add a per-run gateway). FR-37/FR-38 added |
| B | The “operator login that exists before any scan” and the operator passphrase were specified as new work on `core/dashboard_auth.py` | PR #305 already ships `mint_operator_token()` / `mint_run_token()` / `verify_bearer() → {role}` | Trainman reuses PR #305's operator token for dashboard access. The passphrase is a **second factor** on the mutating actions only. A `run`-role token carries no approval authority. FR-31 refined, FR-39 added |
| C | The passphrase was “stored only as a hash” | PR #305 hashes random 256-bit tokens with `sha256`, which is fine for tokens but wrong for a human-chosen passphrase | The passphrase uses a slow KDF (argon2id or scrypt), not sha256. FR-31/FR-39 |
| D | Deep-pivot-discovered internal hosts were to be handled as a *widening* needing approval; approved ones were loosely described as going “into the exception lane” | agent-smith's DEEP-PIVOT mode discovers internal hosts dynamically mid-scan (`session_tools/start.py`), and Trainman physically cannot see or contain traffic inside a tunnel. The exception lane is a different thing (uncontainable host-network techniques, always flagged) | The enforcement point for pivots is agent-smith's pre-tunnel check, not the gateway. Approved pivot host → agent-smith pivot allowlist + a Trainman **ledger entry** (recorded, uncontained); denied → agent-smith refuses the tunneled call. Not the exception lane. See **Evaluation order → pivots** |
| E | The example policy pinned one OOB host (`oast.example`) | interactsh rotates across several `oast.*` roots and mints a fresh base domain per session; a single host silently drops blind-callback findings | The OOB provider is matched by suffix over its roots, or set to a single self-hosted host (required in the hardened profile). The per-session minted base is registered into the learned-address set at `oob_start`. FR-40 added |
| F | ~~Integration table said `tools/base.py` defaults to `network = "host"`~~ *(rev 5: withdrawn; the table was right. See finding M in revision 5)* | `tools/base.py`'s `Tool` dataclass has no network field; `tools/docker_runner.py` hardcoded `--network=host` (and PR #305 already changed it to `--network={network}` via `run_container.network_args()`) | Integration table corrected. “Each tool declares a source class” is new plumbing layered on PR #305's per-run network, not a default flip |
| G | “Every scan carries its evidence” implied body-level proof for all tools | Only the inspect lane (Smith's HTTP worker) is decrypted; scanners over TLS are recorded at address/SNI/metadata level only | One sentence added to Summary and FR-17/Records so the signed report isn't over-trusted for third-party HTTPS payloads |

Everything else in the revision-2/3 design stands.

---

## Design review, revision 5 *(new)*: two profiles

Revision 5 asks whether Trainman has to sit in the traffic path. For most scans it does not.
The gateway of revisions 1 to 4 buys prevention, and pays for it with the riskiest parts of
the design: an unproven routed path (problem 11), scans that cross extra address translation
(problem 8), and a list of techniques that need special handling (problems 2 to 7). An
observer beside the traffic keeps the scope check, the stop, the sealed report and the human
review, and drops those costs. Trainman therefore becomes two profiles of one product, and
Observe is the default.

| | Observe (default) | Enforce (opt-in per engagement) |
|---|---|---|
| Position | Beside the traffic | In the path, as the only way out |
| Promise | Out-of-policy traffic is seen, the run is paused within seconds, and the report shows it | Out-of-policy traffic does not leave |
| First out-of-policy packet | Leaves; then the run is paused | Refused |
| Effect on findings | None from Trainman itself. One change in agent-smith: every container of a run sits on the run's network | Address translation through the gateway, plus the exception lane and the ledger for what cannot cross |
| Deployed as | One shared observer per host | One gateway stack per run (FR-37) |
| DNS | A forwarder that logs and never refuses | A resolver that answers REFUSED outside policy |
| The stop | A breaker Trainman owns: one drop rule per run network | The gateway itself, with pause and quarantine |
| Evidence depth | Addresses, ports, names, sizes and timing, for everything | The same, plus full requests and responses of Smith's HTTP worker |
| Biggest risk | Seeing everything, and in time: capture loss and time to stop | The routed path and scan fidelity (milestone 0) |
| Use it for | The default. Labs, bug-bounty style work, most engagements | Engagements where one out-of-scope packet is itself an incident, such as production targets at a bank |

### What both profiles share

- The policy, approved by a person with the operator passphrase, and its evaluation order.
- The scan wizard and the restricted client launch.
- The HTTP worker and the loopback guard, so that `http()` leaves from a place Trainman covers.
- The record format, the sealed report attached to the scan, the reconciliation with agent-smith's tool calls, and the sign-off.
- Pivot handling, OOB provider matching and the exception lane for host-network techniques.

### The three rules, restated for two profiles

1. **Everything a tool call causes is covered, `http()` included.** Observed in Observe, contained in Enforce. In both, the MCP server process opens no connection beyond loopback.
2. **No finding is traded away silently.** Observe refuses nothing; when it pauses a run, the pause and the tool calls it interrupted are visible. Enforce keeps the exception lane and the ledger.
3. **Every scan carries its evidence.** The report names the profile and says how complete its record is.

### Findings of this revision

| # | Finding | Why it matters | Change |
|---|---|---|---|
| H | Sitting in the path was the only way Trainman could run | Every scan paid the gateway's risks, including the many scans where a few seconds of detection delay is acceptable | Two profiles. Observe is the default, Enforce is opt-in per engagement. FR-41 to FR-47 |
| I | Monitor mode looked like the observer | In monitor mode traffic still crosses the gateway. It carries the gateway's effect on scans without the gateway's protection | Monitor mode stays as the roll-out step of Enforce. Observe is a separate profile with no gateway |
| J | A stop signal sent to agent-smith lets the watched party decide whether to stop | The model, the client or a hung tool can ignore it | The breaker belongs to Trainman: one drop rule per run network, closed until the policy is approved, reopened only with the passphrase (FR-44) |
| K | Thresholds on everything would let several violations out before anyone reacts | A connection to a host on no list is not a matter of degree | Hard violations trip at the first flow. Thresholds are kept for soft signals (FR-45, FR-46) |
| L | A passive record can be incomplete without anyone knowing | A capture drops packets under a heavy scan, and 'we saw nothing bad' then proves nothing | Violations are detected in the kernel per new flow, not from captured packets. The report states capture loss and gaps, and a blind sensor pauses the run (FR-47) |
| M | **Finding F of revision 4 is wrong** | At PR head `adf9488`, `tools/base.py` line 32 still has `network: str = "host"`, `mcp_server/_app.py` passes `tool.network`, and `docker_runner.run_container()` is unchanged from `391a582`: it sets `--network={network}` and does not call `run_container.network_args()`. Only Kali, Metasploit and MobSF use the run network. One-shot scanners of all runs share the host network, and ZAP, garak and the sandbox use Docker's default bridge | Finding F is withdrawn and the integration row restored. Both profiles need one new hook in PR #305: every container a run starts joins the run's network and carries the run id (work item B4) |
| N | A full stack per run multiplies containers (FR-37, FR-38) | That cost comes from being in the path. An observer is not in it, so sharing one cannot leak traffic between runs | Observe uses one shared observer with policy, records and breaker per run. Enforce keeps one stack per run |

### What Observe cannot do

- **Stop the first packets.** An exploit sent to a host outside scope has arrived by the time the run is paused. For each trip the report gives the time to stop and the bytes that left first.
- **See content.** Everything is recorded as address, port, name, size and timing. Body-level evidence exists only in Enforce, and there only for Smith's HTTP worker.
- **Prove its record is complete.** It can measure capture loss and show gaps. It cannot show that nothing was missed.
- **Cut the host network.** Techniques on the exception lane are recorded on the host interface and are outside the breaker.
- **See the host itself on Docker Desktop.** Processes that run natively on macOS or Windows never pass the Docker VM. Coverage there rests on the loopback guard, the HTTP worker and the restricted client launch.
- **Tell containers of one run apart with certainty.** A root shell in Kali can pose as a neighbour on the same run network. It cannot pose as another run.

---

## Goals, non-goals and users

### Goals

1. Catch any connection, started by a tool or asked for by the model, that the engagement does not allow. *(rev 5)* Enforce refuses the connection. Observe pauses the run on the first one.
2. Cover every tool call, including the ones the MCP server makes itself, such as `http()`: observed in Observe, contained in Enforce *(rev 5)*.
3. Lose no finding. Every technique agent-smith runs today still runs, either through the gateway unchanged or on a recorded exception lane. *(rev 5: Observe refuses nothing, so this holds once the move of every container onto the run network has passed its fidelity test, O0-2.)*
4. Record every allowed and refused flow together with the tool that caused it.
5. Let an operator pause or stop all traffic at once.
6. Give a pentester a short list of what needs judgement, and attach a verifiable traffic report with a sign-off to every scan.
7. Install with agent-smith on Linux, macOS and Windows, on amd64 and arm64, with no extra host setup.

### Non-goals

- Containing the harness's connection to its model, and the model server. They run on the host and are covered by the hardened profile. The harness's own shell and web tools are removed at launch instead.
- Containing a compromised MCP server process. It keeps the Docker socket.
- Replacing the network firewall in a bank deployment. The gateway is the per-scan control and the source of records.
- A language model that judges traffic inline.
- Decrypting third-party tools by default.
- *(rev 5)* Preventing the first out-of-policy packet in the Observe profile. That is what the Enforce profile is for.

### Users

| Role | Needs |
|---|---|
| Operator who starts scans | Nothing extra to install; one place to start a scan; a clear message when policy refuses something; a kill switch |
| Reviewing pentester | A summary after the scan, drill-down to single requests, a sign-off step |
| Maintainer or contributor | Adding a tool means declaring its lane; a test suite proves containment |
| Security officer | Evidence that containment existed and held for a given scan |

---

## Functional requirements

Thirty-six requirements in revision 3, twenty-eight of them mandatory. Requirements 7 to 17
and 20 are new or changed in revision 2. Requirements 28 to 36 are new in revision 3.
Requirements 37 to 40 are new in revision 4. Requirements 41 to 47 are new in revision 5,
and the table after the list says which profile each requirement applies to.

| ID | Requirement | Priority |
|---|---|---|
| FR-01 | Tool containers reach the network only through the gateway. With the gateway down they reach nothing. | Must |
| FR-02 | The default is deny. Only scope targets, approved dependencies, named infrastructure and time-boxed phase destinations pass. | Must |
| FR-03 | The policy is proposed from the session scope or supplied as a file. It takes effect only after operator approval. | Must |
| FR-04 | Explicit exclusions always win over scope. | Must |
| FR-05 | Default deny lists (countries, synced threat feeds) apply on top. An in-scope target on a deny list needs explicit acknowledgement. | Should |
| FR-06 | Names are resolved only by the gateway, through the resolvers the host uses. A name outside policy gets a DNS REFUSED answer, never 'no such host'. | Must |
| FR-07 | Tool traffic is forwarded unmodified by default: no decryption, no rewriting, no added buffering. | Must |
| FR-08 | `http()` and every other network call of the MCP server execute in a worker container behind the gateway. The server process itself is limited to loopback. | Must |
| FR-09 | The HTTP worker's traffic is decrypted and recorded with request and response. A single request can opt out and go unmodified. | Must |
| FR-10 | Raw scans over IPv4 and IPv6 (SYN, UDP, ICMP) work unchanged and are allowlisted by address and port. | Must |
| FR-11 | A refused flow fails fast below HTTP, with a TCP reset or ICMP prohibited. The gateway never fabricates an HTTP response. The reason is attached to the tool result. | Must |
| FR-12 | On shared addresses learned from DNS, the TLS server name must be in policy. Inside scope address ranges any server name passes, and unusual ones are flagged. | Must |
| FR-13 | Third-party dependencies an application needs, such as identity providers and script hosts, are reachable from the worker and the browser after approval. They are never scanned. | Must |
| FR-14 | Inbound callbacks reach the right listener from any source. Each is recorded, and unknown sources are flagged. | Must |
| FR-15 | A fetch broker downloads read-only from approved sources (templates, wordlists, public exploit code) and records each fetch. Tool containers do not reach those sources themselves. | Must |
| FR-16 | A technique that cannot cross the gateway runs on an exception lane: enabled by the operator, pre-checked against scope, recorded by a passive sensor and flagged in the review. | Must |
| FR-17 | The report lists every technique that was refused, degraded or moved to the exception lane. *(rev 4: the report states that body-level evidence exists only for the inspect lane; third-party tool traffic over TLS is recorded at address/SNI/metadata level.)* | Must |
| FR-18 | Every flow record names source, lane, destination, verdict and matching rule. A source is identified by the interface it arrives on. | Must |
| FR-19 | The operator can pause, resume and stop all traffic, and quarantine a single source. | Must |
| FR-20 | A monitor mode records what would be refused without refusing it. | Must |
| FR-21 | The review screen groups flows, lets the reviewer accept or escalate each flagged item, and ends in a sign-off. | Must |
| FR-22 | agent-smith refuses to scan when the gateway is missing, unhealthy or holds a different policy. A lab override exists and is recorded. | Must |
| FR-23 | The sign-off record and the log bundle are tamper-evident and exportable. | Should |
| FR-24 | Requests per second can be capped per target. Off by default. | Should |
| FR-25 | Traffic can pause automatically after a configurable number of refused destinations. Off by default; the default is to flag. | Could |
| FR-26 | Each tool call gets its own source identity, so attribution is exact. | Could |
| FR-27 | The gateway needs no internet to run. Feed sync is optional and uses its own allowlisted path. | Should |
| FR-28 | A scan can be started from the dashboard. A wizard takes target and scope from the operator, shows the policy for approval, runs the pre-flight and launches the client. *(rev 4: implemented as steps layered on PR #305's `/api/runs` start, not a new route.)* | Must |
| FR-29 | A session started from a client stays pending, and nothing passes the gateway, until the operator approves it in the dashboard. | Must |
| FR-30 | A client launched by the dashboard has no shell, web or file-writing tools of its own. Only the agent-smith MCP tools can act. | Must |
| FR-31 | Approving or widening a policy, enabling the exception lane and signing off need an operator secret that no agent-smith process and no tool can read. *(rev 4: the secret is a passphrase stored with a slow KDF (argon2id/scrypt), distinct from PR #305's random operator **token**; a `run`-role token carries no approval authority.)* | Must |
| FR-32 | When a scan ends for any reason, Trainman seals it and produces one scan report from its own records. | Must |
| FR-33 | The report is attached to its scan: stored in the scan's bundle and shown in the dashboard next to the findings. | Must |
| FR-34 | The dashboard verifies the attached report against its manifest, and against Trainman when it is running, each time the report is shown. Every scan shows a containment status, and a scan without a report says why. | Must |
| FR-35 | The report reconciles agent-smith's tool calls with the recorded flows and lists the flows that no tool call explains. | Should |
| FR-36 | An exported bundle can be verified offline with the install's public key. | Should |
| **FR-37** | **One Trainman stack per run.** *(new in rev 4)* Each dashboard-launched run gets its own gateway, source networks, lanes and listeners, named and port-allocated per run via PR #305's `run_context` / `run_container` helpers. Policy-bearing components are per-run; non-policy infra (fetch broker, feed sync, image) may be shared singletons. | Must |
| **FR-38** | **Bounded concurrency.** *(new in rev 4)* The control plane caps concurrent runs. A full gateway stack per run bounds concurrency by memory, not by host ports. | Should |
| **FR-39** | **Approval authority.** *(new in rev 4)* The operator passphrase is the sole gate for approve / widen / exception-lane / sign-off. It is unreachable by any `run`-role token and by any MCP tool. | Must |
| **FR-40** | **OOB provider matching.** *(new in rev 4)* The OOB provider is matched by suffix over its rotating roots, or set to a single self-hosted host. The per-session minted base domain is registered into the learned-address set at `oob_start`, flagged third-party, with no human re-approval. | Must |
| **FR-41** | **Profiles.** *(new in rev 5)* Trainman runs as `observe` (default) or `enforce`. The profile is part of the approved policy and of its hash. Both profiles use the same policy schema, evaluation order, record format and report, and the report names the profile. | Must |
| **FR-42** | **Observe adds nothing to the path.** *(new in rev 5)* No Trainman proxy, gateway, decryption or extra address translation sits between a tool and its target. The two exceptions are a DNS forwarder that logs and never refuses, and the breaker. | Must |
| **FR-43** | **Same judgement, different act.** *(new in rev 5)* Observe runs every new flow and DNS query through the evaluation order. Where Enforce would refuse, Observe records a violation. | Must |
| **FR-44** | **Independent breaker.** *(new in rev 5)* Trainman can cut a run's traffic by itself, without agent-smith, the client or the model taking part. The breaker starts closed and opens on policy approval. After a trip, only the operator passphrase reopens it. | Must |
| **FR-45** | **First-hit trip.** *(new in rev 5)* A flow that matches an exclusion, a deny list or no list at all, traffic outside the window, and traffic from an unknown source trip the breaker at the first flow. The default action is pause; `flag` is available for labs. | Must |
| **FR-46** | **Soft signals.** *(new in rev 5)* Volume, DNS patterns, unexplained flows and unknown callback sources are judged against thresholds: flag at the first level, pause at the second. A maintained list of known tool chatter is recorded and reported but never trips. | Should |
| **FR-47** | **Measured completeness.** *(new in rev 5)* The report states what was observed, the capture loss, any unobserved period and, for each trip, the time to stop and the bytes that left first. A sensor that goes blind pauses the run. | Must |

### Requirements by profile *(new in rev 5)*

The requirements up to FR-40 were written for the gateway. Read a shared requirement with
'Trainman' for 'the gateway', and in Observe with 'recorded as a violation' for 'refused'.

| Applies to | Requirements |
|---|---|
| Both profiles | FR-03, FR-04, FR-05, FR-08, FR-13, FR-14, FR-16 to FR-19, FR-21, FR-22, FR-23, FR-26 to FR-36, FR-38 to FR-41 |
| Enforce only | FR-01, FR-02, FR-06, FR-07, FR-09 to FR-12, FR-15, FR-20, FR-24, FR-25, FR-37 |
| Observe only | FR-42 to FR-47 |

---

## Architecture

*(rev 5)* The two profiles differ here more than anywhere else. Observe is described first
because it is the default.

### Observe profile *(new in rev 5)*

Every container a run starts sits on that run's own Docker network, an ordinary bridge that
Docker routes as it does today. One observer per host watches every run network from the
host's network namespace. It never touches a packet on its way out.

```
 run network smith-run-<id>                (ordinary bridge, routed by Docker)
 ┌─────────────────────────────┐
 │ HTTP worker    http() calls │
 │ scanners       one per call │──────────────────────►  targets, dependencies,
 │ Kali, Metasploit, MobSF     │       as today           third parties, anything else
 └──────────────┬──────────────┘
                │ seen, not touched
                ▼
 ┌──────────────────────────────────────────────────┐
 │ Trainman observer       one per host, all runs   │
 │  watcher    judges each new flow against policy  │
 │  sensor     names, sizes, timing; no decryption  │──► records ──► sealed report,
 │  resolver   forwards and logs every DNS query    │               attached to the scan
 │  breaker    one drop rule per run network        │
 └──────────────┬───────────────────────────────────┘
                │ until the policy is approved, and on a trip
                ▼
      the run network is cut and the dashboard asks the operator
```

- **One network per run, for everything.** PR #305 puts Kali, Metasploit and MobSF on `smith-run-<id>`. One-shot scanners still use the host network, and ZAP, garak and the sandbox use Docker's default bridge. Observe needs all of them on the run network, each labelled with the run id. That gives attribution per run by interface and per container by address. See **Reconciliation with PR #305**.
- **The observer lives in the host's network namespace**, which on Docker Desktop is the VM's. It needs capture and firewall privilege there. The part that holds firewall privilege never parses content, and the part that parses holds capture privilege only.
- **Judging happens per new flow, in the kernel.** The watcher loads the policy's address sets and a rule that reports any new flow from a run network to a destination outside them. The cost follows the number of violations, not the volume of the scan, so a full-port sweep cannot make it miss one.
- **The sensor adds what addresses cannot say:** TLS server names, cleartext HTTP metadata, sizes and timing. It can lose packets under load, and it reports its loss.
- **DNS goes through a forwarder on the run network.** It logs each query and answer and forwards to the resolvers the host uses. It never refuses. Its log is what maps names to addresses for the scope check.
- **The breaker is a drop rule for one run network.** It is closed until the operator approves the policy. It closes again on a trip, on a pause, at the end of the window and at the seal.
- **The HTTP worker** runs `http()` and the other server-side calls from a container on the run network, as in Enforce. Without it those calls leave from the host process, where they are unattributed on Linux and invisible on Docker Desktop.
- **Host-network techniques** still use the exception lane: recorded on the host interface, outside the breaker, always flagged.

### Enforce profile

Each class of tool sits on its own Docker network with no route out. The gateway is the
only container attached to those networks and to the outside.

![gateway architecture · 4 traffic sources, 3 lanes, 3 destinations]

Sources on the left can reach only the gateway. Traffic is forwarded unmodified unless it
comes from the HTTP worker. Exception-lane runs are not in this picture: they use the host
network and are recorded, not contained.

- **Four no-route networks**, one per source class: `tm-worker`, `tm-tools`, `tm-kali` and `tm-msf`. Each is created with Docker's internal flag. A source is identified by the network it arrives on, so one container cannot pose as another. *(rev 4: these names and the single-engagement assumption are superseded by per-run networks — see Reconciliation with PR #305.)*
- `tm-egress` is an ordinary bridge. Only the gateway joins it.
- **The HTTP worker** runs `http()`, AI red-team calls, discovery, interaction-server polling and notifier sends for the MCP server. The server reaches it over a loopback port and opens no other connection. The spider and browser containers share the worker's network, because they need the application's dependencies too.
- **A lane holder** owns the network namespace on `tm-tools`. A scanner container joins it, so it needs no routing privilege of its own.
- **Kali and Metasploit** each get their own network and route through the gateway.
- **Published ports** all belong to the gateway: the worker and Kali command APIs and the review UI on loopback, and the listeners that targets must reach.
- **Enforcer, proxy and sensor are separate processes.** Only the enforcer holds network privilege.
- **One stack per run.** *(rev 4, changed from “one engagement per gateway”)* Each dashboard-launched run gets its own stack. Network names and published listener ports are allocated per run (ephemeral host ports, as PR #305 already does for tool containers). See **Reconciliation with PR #305**.

---

## Reconciliation with PR #305 (multi-run control plane) *(new in rev 4)*

PR #305 adds a database-backed control plane: `/api/runs` to start, list and stop isolated
pentest runs; a SQLAlchemy run repository (runs, snapshots, hashed dashboard tokens);
`SMITH_WORKDIR` + `core/run_context.py` so each run writes to its own directory; and a
Runs UI replacing the single-session Sessions tab. The design's “scan wizard” and
“operator login” overlap this directly, so Trainman is specified as a layer on top of it,
not a parallel system.

### What PR #305 already gives Trainman

- **Per-run Docker networks.** `run_context.docker_network_name()` → `smith-run-<id>`; `run_container.network_args()` is the single place every tool launch gets its `--network`. This is the seam Trainman wraps. *(rev 5 correction: it is the single place for the three persistent tool containers only. See finding M and work item B4.)*
- **Ephemeral host ports.** `run_container.listener_publish_arg()` → `0.0.0.0::<port>`; `loopback_publish_arg()` → `127.0.0.1::<port>`. So two concurrent runs never collide on `1080/8888/8889/11601` or the command-API port. Trainman reuses this for its own published listeners.
- **Per-run container names.** `run_container.container_name(tool, default)` → `smith-<tool>-<id>`; the orchestrator stops `smith-kali-<id>` / `smith-metasploit-<id>` / `smith-mobsf-<id>` and removes `smith-run-<id>` on stop.
- **A two-role token model.** `dashboard_auth.mint_operator_token()`, `mint_run_token(run_id)`, `verify_bearer() → {run_id, role}`, with middleware attaching `role`/`run_id` to each request.
- **Depth, scope, out_of_scope, budgets, client** already validated at run start (`control_plane/orchestrator.py`), and per-run private MCP tool servers (stdio) pointed at the run's `SMITH_WORKDIR`.

### What the Observe profile adds on top *(new in rev 5)*

Observe needs far less from PR #305 than Enforce does, and it leaves the run network routed
as PR #305 creates it.

1. **Every container on the run network, labelled.** Today only Kali, Metasploit and MobSF get `network_args()`. One-shot scanners go through `docker_runner.run_container()` with `tool.network`, which defaults to `host`, and ZAP, garak and the sandbox use Docker's default bridge. Observe needs all of them on `smith-run-<id>` with a run-id label (work item B4). This is the one change to how tools reach targets, so it is gated by a fidelity test (O0-2).
2. **A known interface, subnet and resolver per run.** `ensure_network()` creates the network with a bridge name derived from the run id, with IPv6 enabled, and records its subnet (work item B5). Containers on it get the observer's DNS forwarder as their resolver.
3. **One shared observer per host.** Watcher, passive sensor, resolver, recorder, control daemon and report builder run once, for all runs. Per run Trainman keeps only state: the policy's address sets, the breaker rule and the record stream. The container count no longer grows with the number of runs.
4. **A per-run HTTP worker** on the run network, as in Enforce.
5. **A held state for a run.** When the breaker trips, the control plane pauses the run's worker and the Runs UI asks the operator to decide (work item B6). The cut itself does not depend on this.
6. **Auth** as in Enforce: PR #305's operator token for access, and the passphrase for approval, for reopening a breaker and for sign-off.

### What the Enforce profile adds on top *(rev 5: was 'What Trainman adds on top')*

1. **Make the per-run network no-route.** `run_container.ensure_network()` currently creates `smith-run-<id>` as a normal routed bridge and tools reach targets directly. Trainman creates it `internal` and attaches a per-run gateway container as its only egress. *(rev 5 correction: at PR head `adf9488` only Kali, Metasploit and MobSF go through `network_args()`. One-shot scanners use `docker_runner.run_container()` with `tool.network`, default `host`. Work item B4 closes that gap, and only then is this one chokepoint.)*
2. **A per-run gateway stack.** Per run: enforcer, resolver, inspect proxy, inline + host sensors, recorder, control daemon, lane holder, HTTP worker, report builder. Named `tm-<component>-<run_id>`; listener ports published via `listener_publish_arg()` so they're ephemeral and discoverable, and surfaced to the agent/dashboard (see the open question raised on PR #305 about exposing resolved tunnel ports).
3. **Shared singletons for non-policy infra.** The **fetch broker** (GET-only, read-only, approved sources), **feed sync** and **image pulls** carry no scope, so they can be one shared service rather than N. This keeps the per-run container count down (otherwise four parallel runs is ~20 gateway containers before Kali/tools).
4. **Bounded concurrency (FR-38).** Each run is now a full stack, so the ceiling is memory. The orchestrator enforces `max_concurrent_runs`.
5. **Auth (FR-31/FR-39).** Dashboard access reuses PR #305's operator token. The operator **passphrase** is a second factor layered on the mutating routes (approve/widen/exception/sign-off), stored with a slow KDF. The `run` token can read run state and ask for a seal, nothing more.

### Single-run compatibility

PR #305 keeps single-run file-backed behaviour working (`SMITH_SINGLE_RUN`). Trainman
follows the same switch: in single-run mode it uses fixed names (`tm-worker`, …) and the
published ports in the original design; in multi-run mode it uses the per-run helpers.

*(rev 5)* In single-run mode `network_args()` returns nothing, so Kali lands on Docker's
default bridge and one-shot scanners on the host network. Observe needs a network of its own
there too. `network_name()` already returns `smith` in single-run mode, but nothing creates
or uses that network. Work items B4 and B5 make it real.

---

## Work to do on PR #305 (open now) *(new in rev 4)*

PR #305 is already well-built for multi-run: per-run Docker networks (`smith-run-<id>`),
ephemeral host ports (`listener_publish_arg` → `0.0.0.0::<port>`, `loopback_publish_arg` →
`127.0.0.1::<port>`), per-run container names, run-scoped workdirs, a two-role token model
with a working operator/run gate, and a loopback-only Kali API guard. The items below are
the concrete work that falls out of the Trainman review — grouped by when it has to happen.
Each is tagged **Confirmed** (I verified the gap in the code), **Verify** (likely fine,
confirm before closing), or **Hook** (small, cheap thing to add now so Trainman slots in
without a later refactor). File references are the PR head `adf9488`.

### A — Fix or add in this PR

| # | Work | Status | Where | Why |
|---|---|---|---|---|
| A1 | **Surface the resolved host port for the Kali tunnel/listener ports** (1080 SOCKS, 8888 chisel, 8889 file-transfer, 11601 ligolo) to the agent and the dashboard. `discover_host_port()` is called only for the command-API port; the four tunnel ports get ephemeral host ports that nothing resolves or reports | Confirmed | `tools/run_container.py` (`listener_publish_arg`, `discover_host_port`), `tools/kali_runner.py` | In multi-run mode a reverse shell / chisel / ligolo callback must reach `<host-ip>:<ephemeral-port>`. If the agent only knows the container port, deep-pivot and reverse-shell handling silently break — and DEEP-PIVOT is in-scope in `session_tools/start.py`. This is the PR-level question raised in the PR comment |
| A2 | **Add `max_concurrent_runs` to the orchestrator.** There is no running-count guard today — the only limit is scope-entry count | Confirmed | `control_plane/orchestrator.py` (`start_run`) | Each run is a stack of containers; unbounded concurrent runs exhaust host memory. It becomes critical once a per-run Trainman gateway multiplies the container count. Cheap to add now |
| A3 | **Document the multi-run port behaviour** (ephemeral listener ports, how to find a run's listener host port) in the PR's CLAUDE.md / README edits | Confirmed | `CLAUDE.md`, `README.md` | Operators and the agent currently have no documented way to know which host port a run's listener landed on (ties to A1) |

### B — Hooks to add now (cheap; save a refactor when Trainman lands)

| # | Work | Status | Where | Why |
|---|---|---|---|---|
| B1 | **Keep egress a single chokepoint, and add an `internal`-network variant behind a flag.** `ensure_network()` / `network_args()` is already the one place every tool launch gets its network — keep it that way, and add an option to create `smith-run-<id>` with `--internal` | Hook | `tools/run_container.py` (`ensure_network`, `network_args`) | Trainman makes the per-run network no-route and routes it through a per-run gateway. If the network config stays in one function, that's a one-line seam instead of touching every runner |
| B2 | **Enforce the operator/run role on every mutating route, and keep run-token requests scoped to their own `run_id`.** The pattern already exists (`_is_operator()` → 403 on `/api/runs`; `smith_routes` reads `request.state.run_id`); apply it uniformly and add a regression test that a `run` token gets 403 on operator routes | Hook | `core/api_server/routes/*`, auth middleware | Trainman's approve / widen / exception-lane / sign-off routes must inherit the same gate. Proving the gate holds now (with a test) means Trainman adds routes to a trusted pattern, not an unproven one |
| B3 | **Reserve a `role: "trainman"` / policy-approval capability in the token model** (even if unused yet), so the passphrase factor has somewhere to attach | Hook | `core/dashboard_auth.py` | Avoids reworking `verify_bearer`'s return shape later |
| B4 | **Put every container a run starts on the run network, and label it with the run id.** `docker_runner.run_container()` still starts one-shot scanners with `--network={tool.network}`, default `host`, and with no name or label. `zap_runner`, `garak_runner` and `sandbox_runner` start containers on Docker's default bridge | Confirmed *(rev 5)* | `tools/docker_runner.py`, `tools/base.py` (`network`), `mcp_server/_app.py`, `tools/zap_runner.py`, `tools/garak_runner.py`, `tools/sandbox_runner.py` | Scanners of concurrent runs share the host network today, so nothing at network level tells run A's nmap from run B's. Both Trainman profiles need the run network to be the one place a run's traffic leaves from. It changes how scanners reach targets (Docker's address translation, which Kali already has), so it ships behind a flag until O0-2 passes |
| B5 | **Give the run network a known interface, subnet and address family.** Create it with a bridge name derived from the run id and with IPv6 enabled, and record the subnet | Hook *(rev 5)* | `tools/run_container.py` (`ensure_network`) | The observer attaches to the run's bridge by name and loads its address sets without the Docker socket. Without IPv6 on the run network, moving scanners off the host network would lose IPv6-only targets |
| B6 | **A held state for a run.** The orchestrator can start, resume and stop a run, not pause one. Add pause and resume of the run's worker, and a 'held by Trainman' state in the Runs UI | Hook *(rev 5)* | `control_plane/orchestrator.py`, Runs UI | When Trainman's breaker trips, the run should stop spending budget against a cut network, and the operator should be asked to decide |

*(rev 5)* B1 serves the Enforce profile only. B4 comes first, for both profiles. B1 says
`ensure_network()` / `network_args()` is already the one place every tool launch gets its
network. At PR head `adf9488` that holds for Kali, Metasploit and MobSF. It does not hold for
the one-shot scanners, ZAP, garak or the sandbox. C1 has the same slip where it says 'like
Kali and `docker_runner`': `docker_runner` is not run-aware yet.

### C — Verify before closing, and fast-follows

| # | Work | Status | Where | Why |
|---|---|---|---|---|
| C1 | **Tool-runner parity.** Confirm metasploit and mobsf launchers are run-aware (per-run container name + `network_args`) like Kali and `docker_runner`, and that `_stop_run_tooling` stops everything a run can start | Verify | `tools/metasploit_runner.py`, mobsf launcher, `control_plane/orchestrator.py` (`_stop_run_tooling`) | `_stop_run_tooling` already names `smith-metasploit-<id>` / `smith-mobsf-<id>`, so the launchers are expected to match. A mismatch would leak containers or orphan a run's tooling (the bug that `kali_runner` was fixed for) |
| C2 | **Don't `sha256` a passphrase.** When the operator passphrase lands, hash it with argon2id/scrypt — not `_hash_token` (sha256), which is correct for 256-bit random tokens but crackable for a human passphrase | Hook (do when passphrase is added) | `core/dashboard_auth.py` (`_hash_token`) | Pre-empts a security nit before it ships |
| C3 | **OOB provider matching (FR-40).** Make the OOB config resolve a provider suffix set (or a single self-hosted host) and register the per-session minted base into the learned-address set at `oob_start` | Hook (independent of Trainman) | `core/oob.py`, `mcp_server/session_tools/oob_actions.py` | Fixes a real finding-loss risk (rotating `oast.*` domains) that exists today, not just under Trainman |
| C4 | **One-shot scanner containers at run stop.** `_stop_run_tooling` stops `smith-kali-<id>`, `smith-metasploit-<id>` and `smith-mobsf-<id>` and removes the network. Containers started by `docker_runner`, `zap_runner` and `garak_runner` carry no run id, so a stop cannot find them. Confirm what happens to a long nuclei or ZAP run when its run is stopped | Verify *(rev 5)* | `control_plane/orchestrator.py` (`_stop_run_tooling`), `tools/docker_runner.py` | A scan that keeps sending after its run was stopped is exactly what Trainman exists to catch. B4's label lets the stop find these containers |

**What is explicitly NOT work for this PR:** the observer, the gateway containers, lanes, enforcer and
report builder are Trainman's own repository (see Delivery plan). PR #305 only needs the A
items to be correct multi-run and the B items to be Trainman-ready.

---

## Traffic lanes

*(rev 5)* Lanes belong to the Enforce profile. Observe has none: every flow takes the path
it takes today. The first table says how Observe treats each kind of traffic. The rest of
this section describes Enforce.

### Traffic in the Observe profile *(new in rev 5)*

| Traffic | Path | Judged against | Recorded | When out of policy |
|---|---|---|---|---|
| Tool traffic from scanners, Kali and Metasploit | Direct, through Docker's own routing | Address, protocol and port of each new flow. On shared addresses also the TLS server name, read from a copy | Flow metadata, server names, cleartext HTTP metadata | Violation; the breaker trips |
| `http()` and other server-side calls | Direct, from the HTTP worker on the run network. No decryption | The same | Flow metadata and server names. The request itself is in agent-smith's own artefacts | Violation; the breaker trips |
| DNS | Forwarder on the run network, on to the resolvers the host uses | Name | Query, answer and asking container | Recorded and flagged. A lookup alone does not trip; the connection that follows does. Lookup patterns are a soft signal with a pause level |
| Downloads by tools: templates, wordlists, exploit code | Direct | The `fetch.sources` list and the known-chatter list | Host and size | On neither list: violation |
| Inbound callbacks | Published listener ports, as PR #305 allocates them | Listener port | Source and size | Unknown sources are flagged and never trip |
| Host-network techniques | Exception lane, as in Enforce | agent-smith's pre-check against scope | Capture on the host interface | Always flagged; outside the breaker |

### Lanes of the Enforce profile

Every lane applies the same allowlist. The lanes differ only in whether bytes are touched
and how deep the record goes.

| Lane | Used by | Path | Checked against | Recorded | Effect on findings |
|---|---|---|---|---|---|
| Forward (default) | Every third-party tool: nmap, naabu, masscan, nuclei, httpx, ffuf, sqlmap, ZAP, the spider, TLS scanners, Metasploit and everything in Kali | Firewall forward path. No proxy, no decryption, no rewriting | Address, protocol and port. On shared addresses also the TLS server name, read in passing by the inline sensor | Flow metadata, server names, cleartext HTTP metadata | None intended. Address translation is the one difference from today; acceptance tests 3 and 8 measure it |
| Inspect | Smith's own HTTP worker: `http()`, AI red-team calls, discovery | Decrypting proxy, transparent to the worker | Host, port, URL, method | Full request and response, size-capped | The proxy normalises requests. A request marked `raw` leaves through the forward lane instead |
| Exception | Techniques that cannot cross a routed gateway: layer-2 discovery and poisoning, spoofed sources and decoys, fragmentation and bad-checksum probes, IP-protocol scans | Host network, as today. The operator enables it per engagement | agent-smith checks the declared targets against scope before the run | Passive sensor on the host interface; always flagged in the review | None. This traffic is recorded, not contained |
| DNS | Every container | Gateway resolver, forwarding to the resolvers the host uses | Name | Query, answer, verdict | A refusal answers REFUSED, so a tool does not conclude that the name is absent |
| Fetch | Templates, wordlists, public exploit code | Fetch broker: GET only, approved sources, no request body | Source host and URL length | URL, hash and size of each download | Keeps templates and proof-of-concept code current without giving tools an exit |

Four rules decide how traffic is treated:

1. **Unmodified is the default.** Decryption is something Smith does to its own client. A third-party tool is decrypted only when the operator switches that on for the tool.
2. **Scanners never cross a proxy.** A proxy completes the TCP handshake itself, so every scanned port would look open.
3. **A refusal is never dressed up as a target response.** The connection is reset and the reason goes to agent-smith.
4. **Nothing leaves the plan silently.** When a technique needs the exception lane and the operator has not enabled it, the tool result and the report say so.

---

## Components

*(rev 5)* Both profiles are built from one image and share most of their code. Observe uses
fewer parts.

### Observe components *(new in rev 5)*

| Component | Built on | Privilege | Job |
|---|---|---|---|
| Watcher | nftables in a table of its own, and a small loader. It is the Enforce enforcer with a different verdict | Network admin in the host namespace; never parses content | Per run: the policy's address sets, a rule that reports each new flow to a destination outside them, counters for everything else, and the breaker rule |
| Passive sensor | Suricata reading a copy of the run networks' traffic. This is the 'host sensor' of the Enforce design, promoted | Capture only; drops to an unprivileged user after start | TLS server names, cleartext HTTP metadata, flow sizes and timing, alerts. Reports its own packet loss |
| Resolver | dnsmasq in forward-and-log mode | Its port only | Forwards every query to the resolvers the host uses. Logs query, answer and asking container. Feeds the learned-address sets |
| Trip logic | Part of the control daemon | None; asks the watcher to close a breaker | Turns hard violations into trips and soft signals into flags or pauses. Plain rules and counters, no model |
| Recorder | Part of the control daemon | None | As in Enforce: one JSONL stream per run |
| Control daemon | Python with FastAPI | None | Policy and approval state, the passphrase check, breaker state, seal, export, review UI. Published on host loopback |
| Report builder | Part of the control daemon | None; holds the signing key | As in Enforce |
| HTTP worker | agent-smith's own code, one per run | None | Runs `http()` and the other server-side calls from the run network |

Not used in Observe: the lane holder, the decrypting proxy, the inline sensor, the fetch
broker and the gateway's forward path.

### Enforce components

Trainman runs three groups of processes with different privileges. Only the enforcer holds
network privilege. The proxy and the sensor, which parse hostile traffic, hold none.

| Component | Built on | Privilege | Job |
|---|---|---|---|
| Enforcer | nftables and a small loader | Network admin; never parses content | Default-deny forward chain per source network. Sets for scope, dependencies, infrastructure, learned addresses, deny lists and quarantine. Redirects only the HTTP worker to the proxy. Forwards inbound listeners. Rejects with reset or ICMP prohibited. Hands TLS flows to shared addresses to the inline sensor |
| Resolver | dnsmasq | Its port only | Forwards policy names to the host's resolvers and answers REFUSED for the rest. Logs every query. Adds resolved addresses to the learned set for their TTL |
| Inline sensor | Suricata, fed through NFQUEUE | None | Checks the server name on shared addresses without decrypting. Produces flow, TLS, DNS and HTTP metadata. Signatures only alert, and never on scope destinations |
| Proxy | mitmproxy (`mitmdump`) with a policy addon | None | Decrypts the HTTP worker's traffic only. Checks host, URL and method. Records upstream certificates and does not reject on them |
| Fetch broker | Part of the control daemon | None | GET-only downloads from approved sources. Stores each file with its hash *(rev 4: may be a shared singleton across runs — see Reconciliation)* |
| Recorder | Part of the control daemon | None | Merges proxy, sensor, resolver and firewall events into one JSONL stream. Aggregates scan flows |
| Control daemon | Python with FastAPI | None; asks the enforcer for rule changes through a narrow interface | Policy and approval state, the passphrase check, status, pause, stop, quarantine, seal, export, review UI. Bound to the egress side only and published on host loopback |
| Lane holder | Same image, minimal entrypoint | Network admin at start only | Owns the namespace on `tm-tools` and sets its default route |
| Host sensor | Suricata in a host-network container | Capture only | Records exception-lane traffic. Runs only while that lane is enabled |
| Report builder | Part of the control daemon | None; holds the signing key | Seals a scan, builds its report and manifest and signs the manifest. Serves both to agent-smith and checks a bundle on request |

### Technical notes

- **Server names without decryption.** For shared addresses the enforcer queues the start of each TLS flow to Suricata, which accepts a ClientHello whose server name is in policy and drops the rest. Suricata's firewall rules support this pattern (examples). Large post-quantum ClientHellos can span packets and have an open matching bug (issue), so this is tested in milestone 0.
- **Inspect lane settings.** Upstream certificate checks are off, because targets often use self-signed certificates; the certificate is recorded instead. Responses are streamed, not buffered.
- **Refusals are explicit and below HTTP.** Traffic gets a reset or ICMP prohibited, and DNS gets REFUSED. The control daemon sends each refusal and its rule to agent-smith, which appends it to the tool result.
- **Connection tracking.** Scans fill tracking tables. The gateway raises the table limit and keeps its timeouts above the scanners' own. Acceptance test 8 measures the result.
- **Routing depends on the host.** Whether frames for outside addresses may cross an internal Docker bridge to a neighbour container depends on the host's bridge filtering. A public router image uses this pattern (example), but milestone 0 must prove it on each platform. The fallback is a tunnel from each source network to the gateway.
- **Unknown sources.** Traffic from an address that no approved container owns is refused, DNS included.
- **Processes now, containers later.** The three privilege groups start as separate users in one image. They can become separate containers without changing the policy format.

### Technical notes for Observe *(new in rev 5)*

- **Detection does not depend on capture.** The rule that reports a violation runs in the kernel's forwarding path for each new flow, next to Docker's own rules. It reports and does not decide. A scan that stays in policy produces no reports, however large it is.
- **The rules live in Trainman's own table.** They do not edit Docker's chains, so they do not depend on which firewall back end Docker uses. Whether a table loaded from a container in the host namespace behaves the same on Docker Desktop is an O0 test.
- **The breaker drops traffic of one bridge interface**, ahead of Docker's forwarding rules. That cuts DNS and inbound callbacks of the run too. It does not reach host-network containers.
- **Names and addresses.** The scope check needs to know which addresses belong to which policy names. The forwarder's log gives that per container. Where a tool brings its own resolver, the watcher falls back to resolving the policy names itself and to the TLS server name.
- **Docker's built-in resolver.** Containers on a user-defined network ask Docker's resolver first, and it forwards outside names. Whether those forwards cross the run bridge to Trainman's forwarder, and so stay attributable, depends on the engine and on the host's resolver setup. O0-5 proves it.
- **Capture loss is a number in the report.** The sensor's drop counters are read on a timer and at the seal. Loss above the flag level is flagged. Above the pause level the run is paused, because a blind observer cannot support a verdict.
- **Sensor privilege.** The sensor parses hostile traffic while holding capture privilege in the host namespace. It drops to an unprivileged user once its capture is open, runs on a read-only root file system without the Docker socket, and cannot change rules.
- **One-shot scanners get exact attribution.** Each call is its own container with its own address on the run network, so its flows match one tool call exactly. Kali serves many calls from one container, so those stay matched by time window.

---

## Engagement policy

One YAML file per engagement is the single source of truth. agent-smith proposes it from
the session scope, the operator approves or edits it, and the model cannot change it.

```yaml
version: 3                         # rev 5: adds profile and the observe block
engagement: acme-web-2026-12
profile: observe                   # rev 5: observe (default) | enforce
mode: enforce                      # enforce profile only: enforce | monitor (records what would be refused)
window:
  start: 2026-12-01T08:00:00+01:00
  end:   2026-12-05T18:00:00+01:00

scope:
  hosts: ["app.acme.example", "*.staging.acme.example"]
  cidrs: ["203.0.113.0/24", "2001:db8:50::/48"]
  ports: {tcp: "1-65535", udp: "1-65535"}
  pivot: ["10.50.0.0/16"]          # reachable only through a tunnel

exclude:
  hosts: ["payments.acme.example"]
  cidrs: ["203.0.113.200/29"]
  urls:  ["*/logout", "*/account/delete*"]   # enforced on the inspect lane

dependencies:                      # worker and browser only, never scanned
  - {host: "login.microsoftonline.com", ports: [443]}
  - {host: "cdn.jsdelivr.net",          ports: [443]}

infrastructure:
  - {name: model, host: 10.20.0.5, ports: [8000]}

oob:                               # rev 4: replaces a single infrastructure host
  mode: interactsh                 # interactsh (default) | http (generic logger)
  # Contained engagements SHOULD self-host and pin one host:
  #   server_url: "oob.acme.example"
  # Public default matches the provider by suffix over its rotating roots:
  suffixes: ["oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online", "oast.me"]
  third_party: true                # recorded, not contained on the inbound side
  # The per-session minted base (<random>.oast.fun) is learned at oob_start and
  # added to the learned-address set, flagged third_party, with no re-approval.

fetch:                             # enforce: used by the fetch broker only
                                   # observe (rev 5): hosts tools may download from
  sources: ["github.com", "raw.githubusercontent.com", "exploit-db.com"]

phases:
  osint:
    until: 2026-12-01T12:00:00+01:00
    pack: default                  # maintained list of passive sources

listeners: [4444, 8888, 11601]     # any source; recorded, unknown ones flagged
                                   # rev 4: published per-run on ephemeral host ports

exception_lane:
  enabled: false
  techniques: ["l2-discovery", "decoy-scan", "fragmentation"]

observe:                           # rev 5: read by the observe profile only
  on_violation: pause              # pause (default) | flag
  chatter: default                 # maintained list of known tool chatter: recorded, never trips
  thresholds:                      # proposed values: flag level, then pause level
    upload_mb_per_destination:    {flag: 50,  pause: null}
    unexplained_flows_per_min:    {flag: 1,   pause: 20}
    dns_out_of_policy_names:      {flag: 1,   pause: 25}
    dns_names_per_domain_per_min: {flag: 100, pause: 1000}
    capture_loss_percent:         {flag: 0.1, pause: 2}

defaults:
  inspect: ["http-worker"]         # the only decrypted source (enforce profile)
  rate_limit: null
  deny_countries: ["CN"]           # example; the default list is set at install
  deny_feeds: ["spamhaus-drop"]
  auto_pause: null                 # enforce profile: the default is to flag, not to pause
```

> *(rev 4)* The `oob:` block replaces the first draft's single `infrastructure: {name: oob,
> host: "oast.example"}`. interactsh rotates domains and mints a fresh base per session, so
> a single host would silently drop blind-callback findings. The hardened profile sets
> `server_url` to a self-hosted host and drops the public suffix list.

### Evaluation order

Every new flow, request and DNS query runs through the same ten checks. The first match
decides. In monitor mode, checks 4, 5 and 10 record 'would refuse' and let the traffic pass.

1. Traffic is stopped or paused: refuse.
2. The source network is unknown or quarantined: refuse.
3. The time is outside the window: refuse.
4. The destination matches an exclusion: refuse.
5. The destination is on a deny list: refuse, unless it is a scope target the operator acknowledged.
6. The destination is in scope: allow.
7. The destination is an approved dependency and the source is the worker or a browser: allow, tagged as dependency.
8. The destination is named infrastructure: allow, tagged as infrastructure.
9. An active phase lists the destination: allow, tagged with the phase.
10. Anything else: refuse and flag.

> **Note on monitor mode.** *(rev 4)* Checks 1–3 (stopped/paused, unknown/quarantined
> source, outside window) still refuse even in monitor mode — monitor models the *policy*
> delta, not the kill switch or the window. Only the allowlist checks (4, 5, 10) downgrade
> to “would refuse”.

> **In the Observe profile.** *(rev 5)* The same ten checks run on every new flow and DNS
> query. Where the list says 'refuse', Observe records a violation. Checks 2, 3, 4, 5 and 10
> are hard: the breaker closes at the first flow. Check 1 is the breaker itself. A dependency
> reached from a scanner, which check 7 does not allow, is a hard violation too.
>
> **Monitor mode is not Observe.** *(rev 5)* Monitor mode is the Enforce gateway with refusals
> switched off. Traffic still crosses the gateway, so it carries the gateway's effect on
> scans. It stays as the roll-out step of Enforce and as the way to measure that effect.
> Observe has no gateway at all.

### Pivots *(rev 4, rewritten)*

Pivot ranges (`scope.pivot`) are reachable only through a tunnel from a foothold. The
gateway sees only the tunnel to the foothold (in scope); **it cannot see or contain traffic
inside the tunnel.** So pivots are not an allowlist lane — the enforcement point is
agent-smith's pre-tunnel check:

- **Declared pivot range, host inside it:** agent-smith allows the tunneled call; Trainman writes a ledger entry (“pivot to `10.x`, in declared range, uncontained”).
- **Deep-pivot discovers a host outside the declared range** (agent-smith's DEEP-PIVOT mode finds internal RFC1918 hosts dynamically): the run surfaces it for operator approval. **Approved →** agent-smith adds it to the approved pivot set and Trainman records a ledger entry stamped “operator-approved, uncontained”. **Denied →** agent-smith refuses the tunneled command. This does **not** use the exception lane (which is for uncontainable host-network techniques, always flagged), and it is not a gateway allowlist change, because the gateway can't act on tunnel-internal traffic.
- Every pivot, approved or not, is listed in the report's containment statement as “not contained”.

### Who can change it

- **Proposal.** The wizard builds the proposal from what the operator typed. In a client-started session it comes from the session arguments, which the model wrote, so it is only a proposal.
- **Approval.** The operator sees the proposal in the dashboard and approves or edits it with the operator passphrase. Nothing passes before that. The approved hash is stored in the session, and a mismatch stops the scan.
- **Dependencies.** An observe pass loads the application while third-party requests are recorded and refused. The operator approves the resulting list.
- **Narrowing** applies at once: a new exclusion, a quarantine, a pause.
- **Widening** needs a new approval. The control API is not exposed as an MCP tool, so the model has no path to it.
- **Pivot ranges** *(rev 4)* are approved by the operator; agent-smith checks them before a tunnelled call. See **Pivots** above.
- **Profile** *(rev 5)* is chosen in the wizard and approved with the policy. Changing it needs a new approval, so it cannot change during a run.
- **Reopening a tripped breaker** *(rev 5)* needs the operator passphrase, whether the operator widens the policy or resumes without a change.

---

## Starting and ending a scan

A scan starts in the agent-smith dashboard, where a person sets the scope, and ends with a
sealed Trainman report attached to that scan. Starting from Claude Code, OpenCode or Codex
stays possible, but nothing passes Trainman until the session is approved in the dashboard.

### The scan wizard

The dashboard gains a New scan wizard of six steps. *(rev 4: these steps are layered on
PR #305's `/api/runs` start, which already takes target, depth, scope, out_of_scope,
budgets and client — the wizard adds policy approval, pre-flight and the restricted launch
profile.)* Most of the plumbing exists: the dashboard already launches the client, steers
it and stops it.

| Step | The operator | agent-smith and Trainman |
|---|---|---|
| 1. Target and scope | Enters the target, in-scope hosts and ranges, exclusions, time window, depth and limits | Validate the entries. Nothing is sent |
| 2. Policy | Reads the proposed policy and approves it with the operator passphrase: targets, own infrastructure, third-party options, exception lane, and the profile: Observe, or Enforce in enforce or monitor mode *(rev 5)* | Trainman stores the policy and returns its hash. agent-smith creates the session with that scope and hash. In Observe the run's breaker opens now *(rev 5)* |
| 3. Pre-flight | Ticks the third-party hosts the application needs | Trainman health check and self-test. The observe pass loads the target once and lists the hosts it asked for *(rev 5: the 'observe pass' is this pre-flight step in both profiles. It is not the Observe profile)* |
| 4. Client and model | Picks the client and the model | The dashboard launches the client attached to the session, with a restricted tool set |
| 5. Run | Watches, pauses or stops. Answers requests to widen the scope. In Observe, decides on a tripped breaker *(rev 5)* | A widening request shows as an approval prompt, through the existing intervention mechanism. A trip shows the same way *(rev 5)* |
| 6. Complete and review | Completes the scan, reads the Trainman report and signs off | Trainman seals the scan. The report is attached to it in the dashboard |

The wizard's fields are the ones the session-start call takes today: `target`, `scope`,
`out_of_scope`, `depth` and the cost, time and tool-call limits. The session exists before
the client starts, so the model's own session-start call attaches to it. On an
operator-approved session that call may no longer pass `force_restart` or scope arguments.

**The approver must be a person.** *(rev 4, reconciled with PR #305)* PR #305 already mints
an **operator token** (`mint_operator_token()`) that exists before any scan and a per-run
token (`mint_run_token()`); `verify_bearer()` returns the role. Trainman reuses that
operator token for dashboard access and adds the operator **passphrase** as the second
factor on the mutating actions (approve, widen, exception-lane, sign-off). Two consequences:

- The dashboard already has an operator login that exists before any scan (PR #305). The wizard uses it; Trainman does not build a parallel login.
- Approving a policy, widening it, enabling the exception lane and signing off need the operator passphrase. It is human-chosen, so only a slow-KDF hash (argon2id/scrypt) is stored — not the `sha256` PR #305 uses for its random tokens. No tool that reads files can learn it. A `run`-role token carries no approval authority.

### Launching the client

Today the dashboard launches the client with permission prompts skipped and every built-in
tool on (`core/api_server/smith/spawn.py`). The model can then run a shell command or fetch
a URL on the host, outside Trainman. The repository's own `.claude/settings.json` even
pre-approves `curl -s` and `ping` in the client's shell.

The wizard launch leaves the model a read-only tool set next to the agent-smith MCP tools.
Shell, web fetch, web search and file-writing tools are removed. File reading and skill
loading stay, because agent-smith's skills reach the model through the client, from
`~/.claude/skills/`.

| Client | Today | Wizard launch | How sure |
|---|---|---|---|
| Claude Code | `--dangerously-skip-permissions`, all built-in tools | `--tools` limited to file reading and skill loading, plus an MCP configuration that holds only agent-smith | The flag is in the CLI reference. Exact tool names, and that MCP tools still load, to confirm by test |
| OpenCode | `--dangerously-skip-permissions`; whatever `opencode.json` does not deny is approved | A scan configuration that sets `bash`, `edit`, `webfetch` and `websearch` to deny | Deny rules hold in automatic mode, per the permission docs. How to pass a per-scan configuration to confirm |
| Codex | Not launched by the dashboard: the spawn code builds arguments for the other two | A new launch profile: read-only sandbox, web search disabled, shell tool off | From the security and configuration docs. Untested |

- **Skills need an audit.** A skill that tells the model to use the client's shell must change to `kali()` or `http()`. The restricted launch is measured against the benchmark suite before it becomes the default, like any change that could cost findings.
- **Other MCP servers count too.** A fetch or shell server in the operator's own client configuration is another exit, so the launch loads agent-smith's server only.
- **What stays outside.** The client's connection to its model carries the conversation, tool results included. A local model is a named infrastructure host. A cloud model is a channel the operator accepts by choosing it, and the scan report lists it as not contained.

### Starting from a client

Starting from the client stays a second path. The session-start call then creates a pending
session, and every scan tool answers 'awaiting operator approval' with a pointer to the
dashboard. Nothing passes Trainman until the operator approves the proposal there.

This path is weaker in two ways. The operator's own client configuration decides which
built-in tools are on, and with a shell the model can reach the dashboard port. The
passphrase covers the second. The report covers the first: it records the start path as
`wizard` or `client`, so a reviewer knows which guarantees held.

### When the breaker trips *(new in rev 5, Observe profile)*

1. **Detect.** The watcher reports a new flow that fails a hard check, or a soft signal crosses its pause level.
2. **Cut.** Trainman closes the run's breaker. Nothing more leaves the run network, DNS and callbacks included. Trainman writes a `trip` record with the flow, the rule, the time to stop and the bytes that left first.
3. **Hold.** The control plane pauses the run's worker, so the model does not spend budget against a cut network. This step is cooperative, and the cut does not depend on it.
4. **Decide.** The Runs UI shows what tripped and which tool call it belongs to, if any. The operator picks one of three answers, each with the passphrase:
    - **Approve and resume.** The destination is legitimate. Add it as scope, dependency or chatter, and reopen.
    - **Resume once.** Reopen without changing the policy. The flow stays a violation in the report.
    - **Stop as incident.** End the scan. The seal reason is 'incident', and the sign-off starts from 'incident suspected'.
5. **Re-run.** Tool calls that were running while the breaker was closed are marked 'interrupted by Trainman' and run again after a resume. A cut network makes every port look filtered, and that must not reach the findings.

A trip is not a refusal that a tool could mistake for a target's answer. Tools see their
connections die and report errors, and the tool result names Trainman as the cause.

### Ending a scan

Every way of ending a scan passes one point in the code: the terminal transition that
already snapshots the findings into the scan's bundle and stops the tool containers
(`core/session/lifecycle.py`, `core/session/limits.py`). The seal is added there.

1. **Stop.** The operator completes or force-stops the scan in the dashboard, or a cost, time or tool-call limit ends it. agent-smith stops the tool containers, as it does today.
2. **Seal.** agent-smith asks Trainman to seal the scan. Trainman closes every lane for it in Enforce, or its breaker in Observe *(rev 5)*, writes the last record and fixes the hash chain.
3. **Build.** Trainman builds the scan report from its own records and signs a manifest that lists every file with its hash.
4. **Attach.** agent-smith copies the report and the manifest into the scan's bundle (`logs/smith-events/<id>/trainman/`), and checks the hashes.
5. **Show.** The Sessions tab shows the scan's Trainman status, and a new Traffic tab shows the report.
6. **Review.** The pentester works through the flagged items and signs off with the passphrase. The sign-off joins the attachment.

Three cases need their own rule:

- **Clear All.** It wipes scan state without a terminal transition, so it seals any open scan first.
- **No seal.** The gateway is down or agent-smith crashed. The scan shows 'Trainman report pending' and is sealed when the dashboard next starts.
- **Traffic after the seal.** No policy is active, so every attempt is refused in Enforce and meets a closed breaker in Observe *(rev 5)*. Those attempts raise a dashboard alert and stay out of the sealed report.

---

## Integration with agent-smith

Trainman becomes part of the standard install, and fifteen places in agent-smith change.
File references are to 0x0pointer/agent-smith at commit `391a582`.

*(rev 5)* The table was written for the gateway. The shorter table after it says what the
default Observe profile needs from the same places.

| Area | Today | Change |
|---|---|---|
| Installer | `installers/install.sh` and its platform variants | Pull the pinned Trainman image, create the five networks, and start the gateway, the lane holder and the HTTP worker with a restart policy *(rev 4: per-run in multi-run mode)* |
| `http()` | `mcp_server/http_tools.py` sends from the server process, and the model can set `burp_proxy` | The request executes in the HTTP worker container. `burp_proxy` leaves the tool options; PoC replay goes to an operator-configured proxy behind the gateway. A `raw` option sends a request unmodified |
| Other in-process callers | Notifiers, `mcp_server/redteam_tools.py`, `mcp_server/scan_engine/discovery.py`, interaction-server polling | Move into the HTTP worker. Notifier and model endpoints become named infrastructure *(rev 4: this is three distinct host-side HTTP callers — the http tool, the coverage/QA probe path `http_probe`, and the discovery observe pass — each needs a loopback RPC to the worker)* |
| MCP server process | Opens sockets freely | A start-up guard, built on the interpreter's audit hooks, refuses any connection that is not loopback. A test asserts it |
| Scanner runner | `tools/base.py` defaults to `network = "host"`; `mcp_server/_app.py` passes `tool.network` to `docker_runner.run_container()`, which sets `--network={network}` *(rev 5: the revision-4 correction is withdrawn. Checked at PR head `adf9488`: `tools/base.py` line 32 and `tools/docker_runner.py` are unchanged from `391a582`, and `docker_runner` does not call `run_container.network_args()`. See finding M)* | Each tool declares a source class. The runner starts it with `--network container:<holder>`. nmap and naabu drop `NET_ADMIN`. A tool marked for the exception lane keeps host networking and needs that lane enabled |
| Kali | `tools/kali_runner.py` uses the default bridge and publishes 5001 on loopback plus 1080, 8888, 8889 and 11601 *(rev 4: PR #305 already moved these to per-run ephemeral host ports and added a loopback API guard)* | Attach to `tm-kali` only and route through the gateway. No proxy variables. The gateway publishes and forwards those ports. AI keys are no longer forwarded by default |
| Session | `scope` and `out_of_scope` are arguments of the session-start tool call (`mcp_server/session_tools/start.py`) | The arguments become a proposal. A wizard-started session is created by the dashboard with the operator's scope. A client-started session stays pending until it is approved in the dashboard. An approved session refuses `force_restart` and scope arguments, and its hash is checked on every tool call |
| Dashboard | FastAPI on port 7777 | New scan wizard, approval screen, status tile, pause and stop buttons, a Trainman status on every scan in the Sessions tab, and a Traffic tab that shows the attached report and links to the review UI *(rev 4: the Sessions tab is becoming the Runs UI in PR #305; the wizard extends it)* |
| OOB | Public interactsh servers unless `OOB_SERVER_URL` is set | Stays available by default as flagged third-party infrastructure. A self-hosted server removes the flag. Listener ports accept any source *(rev 4: provider matched by suffix; minted base learned at oob_start — FR-40)* |
| nuclei and other updaters | `tools/nuclei.py` passes `-ut` on every run | Updates go through the fetch broker, on a schedule and before a scan, not from inside a tool container |
| Event stream and report | `logs/smith-events/<id>.jsonl` | Action events gain tool-call id and source class. Tool results carry refusals. Tool-call events and ledger entries are also sent to Trainman, which records them as agent-smith's statements and prints the reconciliation and the ledger in the scan report |
| Client launch | `core/api_server/smith/spawn.py` starts the client with permission prompts skipped and all built-in tools. It has no Codex profile | A launch profile per client that removes shell, web and file-writing tools and loads only the agent-smith MCP server |
| Dashboard login | `core/dashboard_auth.py` mints the token at session start, stores it in `logs/dashboard.token` and the model receives it in the dashboard link *(rev 4: PR #305 added `mint_operator_token()`/`mint_run_token()`/`verify_bearer()`)* | Reuse PR #305's operator token for access. Add an operator **passphrase**, stored as a slow-KDF hash, for approval, widening, exception-lane enabling and sign-off |
| Scan end | The terminal transition in `core/session/lifecycle.py` and `core/session/limits.py` snapshots the findings and stops the tool containers. Clear All wipes state without it | Ask Trainman for the seal at the same point, and before Clear All. Seal any unsealed scan when the dashboard starts |
| Scan bundle | `logs/smith-events/<id>/` holds events, artefacts and the final findings, and feeds the training-data export | Gains a `trainman/` folder with the report, the manifest and the sign-off. The export skips that folder by default |

### What the Observe profile needs from agent-smith *(new in rev 5)*

| Area | In Observe |
|---|---|
| Installer | Pulls the same image and starts one observer per host. No source networks, lane holder or gateway |
| `http()` and other in-process callers | The same change: they execute in an HTTP worker, here on the run network. `burp_proxy` leaves the tool options in both profiles |
| MCP server process | The same loopback guard. On Docker Desktop it is what makes the record complete |
| Scanner runner | Starts every container on the run network, labelled with the run id (PR #305 work item B4). No source classes and no lane holder. nmap and naabu keep the capabilities they have today |
| Kali, Metasploit, MobSF | Stay on the run network, as PR #305 has them, and get the observer's DNS forwarder. AI keys are no longer forwarded by default |
| Session, dashboard, login, client launch | As in Enforce |
| OOB | The same policy block. Nothing is blocked; public interaction servers are flagged third parties |
| nuclei and other updaters | Run as today. Their hosts sit on the fetch or chatter list, so updates are recorded and do not trip |
| Event stream and tool results | The same events. In place of refusals, tool results carry 'interrupted by Trainman' for calls that overlapped a closed breaker |
| Scan end and scan bundle | The same seal and the same attachment |

### What happens during a scan

1. **Install.** The installer starts the gateway, the lane holder and the HTTP worker. The gateway generates its CA once, and only the worker trusts it.
2. **Proposal and approval.** The wizard, or a client-started session, proposes the policy and the operator approves it in the dashboard. The pre-flight self-test runs. A failure stops the scan with the reason.
3. **Observe pass.** The browser loads the target once. Third-party hosts it needed are listed for approval as dependencies.
4. **Tool call.** The runner starts the tool on its network. Traffic is forwarded unmodified, or decrypted if it comes from the worker. Each flow is allowed, refused or flagged, and recorded.
5. **Refusal.** The connection is reset. agent-smith receives the rule and appends it to the tool result, so the model reads a refusal and not a target response.
6. **Exception.** A technique that needs the host network runs only when that lane is enabled. Otherwise the tool result says it was not run.
7. **Session end.** Trainman seals the scan and builds its report. agent-smith attaches the report to the scan, and the dashboard shows it for review.

*(rev 5)* In the Observe profile, steps 4 and 5 read:

4. **Tool call.** The runner starts the tool on the run network. Its traffic goes out directly. Each new flow is judged and recorded.
5. **Violation.** The breaker closes and the run is held for the operator. See **When the breaker trips**.

### Fail-closed, and the override

- The source networks have no other route, so a stopped gateway means no traffic at all.
- **Monitor mode** (`mode: monitor`) keeps everything flowing and records what enforcement would refuse. It is how Trainman is introduced on an existing workflow, and how its effect on findings is measured.
- `SMITH_GATEWAY=off` restores today's networking for labs and benchmarks. The session log and the dashboard show that the scan ran without containment, and the scan gets an attachment that says so in place of a report.
- *(rev 5)* **Observe fails closed by a different mechanism.** The breaker starts closed, so a run cannot send before a policy is approved and Trainman is watching. If the observer stops or goes blind during a run, agent-smith holds the run and the report shows the unobserved period. A kernel-level dead-man rule, which would cut a run by itself when the observer stops refreshing it, is an open decision. `SMITH_GATEWAY=off` keeps its name and switches Trainman off in either profile.

### Platform notes

- **Docker Desktop.** The design needs no host networking for contained traffic and no direct route from the host to container addresses. Everything the host touches is a port the gateway publishes on loopback. Its Linux VM kernel must offer nftables, packet queueing, redirection and connection tracking inside a container; milestone 0 verifies that.
- **Internal DNS and VPNs.** The resolver forwards to the resolvers the host uses, so split-horizon names and VPN-only targets resolve as they do today.
- **Lab targets on the Docker host.** The policy lists `host.docker.internal`, and the gateway maps it to the host gateway address, as the Kali container does today.
- **Other long-lived containers.** ZAP and the spider's browser join `tm-worker`. Analysers that run with `network = "none"` keep it.
- *(rev 5)* **Observe on Docker Desktop.** The observer runs in the VM's network namespace, where the run bridges live, so container traffic is visible. Processes that run natively on macOS or Windows are not: the MCP server's own calls and the client's shell never pass the VM. The loopback guard, the HTTP worker and the restricted client launch close that gap, so on Docker Desktop they belong to Observe's first usable release, not to a later one. O0-1 verifies that a container there can capture on the bridges and load its own firewall table.

---

## Records and review

Trainman writes one record stream per scan and turns it into a sealed report with a
signed verdict, attached to that scan in the dashboard.

> **Evidence fidelity.** *(rev 4, Q6)* Only the inspect lane (Smith's HTTP worker) is
> decrypted, so the report holds full request/response bodies for `http()`/discovery/redteam
> only. Third-party scanner traffic over TLS (nuclei, sqlmap, ZAP, ffuf, …) is recorded at
> address/port/SNI/metadata level. The containment claim holds for all of it; the *body-level*
> evidence does not. The report states this so the signed verdict isn't over-trusted.

> **Evidence in the Observe profile.** *(rev 5)* Observe has no inspect lane, so everything is
> recorded at address/port/name/metadata level, `http()` included. The requests and responses
> of `http()` exist in agent-smith's own artefacts. The report cites those as agent-smith's
> statement, not as Trainman's evidence.

### Record format

One JSON object per line. Record types are `http`, `flow`, `dns`, `refused`, `callback`,
`fetch`, `exception`, `alert` and `control`. *(rev 5: every record also carries `profile`,
and the Observe profile adds `violation`, `trip` and `gap`.)*

```json
{
  "ts": "2026-12-02T10:14:07.412Z",
  "engagement": "acme-web-2026-12",
  "session": "7f3c2a9e",
  "profile": "enforce",
  "type": "http",
  "lane": "inspect",
  "source": {"network": "tm-worker", "container": "smith-http-worker",
             "tool": "http", "call_id": "c-01J9", "match": "exact"},
  "dest": {"host": "app.acme.example", "address": "203.0.113.10",
           "port": 443, "country": "NL"},
  "verdict": "allow",
  "rule": "scope.hosts[0]",
  "bucket": "in_scope",
  "http": {"method": "POST", "url": "https://app.acme.example/api/login",
           "status": 302, "req_bytes": 412, "resp_bytes": 0,
           "body_ref": "sha256:9f2c"}
}
```

The worker passes the tool-call id with each request, so its records match exactly. For
other tools, `tool` and `call_id` come from joining with agent-smith's event stream by
source network and time window, and `match` says `window`. FR-26 makes that join exact.

> *(rev 4)* Within one run, agent-smith may run tools concurrently on the same source
> network, so the `(network, time-window)` join is best-effort — two concurrent tools on
> `tm-tools` can't be told apart by arrival interface. The report marks concurrent-flow
> attribution as `window`, not `exact`, until FR-26's per-call source identity lands in M6.

> *(rev 5)* In Observe, every one-shot scanner call is its own container with its own address
> on the run network, so its flows match one tool call exactly. Kali and Metasploit serve many
> calls from one container and stay `window`. The HTTP worker reports the local port of each
> request, which makes its flows `exact` as well.

A trip in the Observe profile is recorded like this. The values are illustrative.

```json
{
  "ts": "2026-12-02T10:31:44.090Z",
  "engagement": "acme-web-2026-12",
  "session": "7f3c2a9e",
  "profile": "observe",
  "type": "trip",
  "source": {"network": "smith-run-7f3c2a9e", "container": "smith-kali-7f3c2a9e",
             "tool": "kali", "call_id": "c-01JB", "match": "window"},
  "dest": {"host": null, "address": "198.51.100.23", "port": 443, "country": "US"},
  "verdict": "violation",
  "rule": "check 10: on no list",
  "action": "pause",
  "time_to_stop_ms": 640,
  "bytes_before_stop": {"sent": 1893, "received": 5120},
  "decision": null
}
```

### Buckets and flags

Every record lands in one bucket: in scope, dependency, infrastructure, phase, refused or
flagged. *(rev 5: in Observe, 'violation' replaces 'refused' and 'chatter' is added.)* The
first release flags these cases:

- An allowed flow with no matching tool call in agent-smith's event stream.
- Any run on the exception lane.
- A callback from a source that is neither a scope address nor a known interaction server.
- An unusual server name sent to a scope address.
- Use of third-party infrastructure, such as a public interaction server.
- An upload above a size threshold, to any destination.
- A hit on a deny list.
- Traffic from an unknown source network.
- Refused DNS queries with unusually long names.
- A policy change, an override or monitor mode during the scan.
- A sensor alert on traffic that is not going to a scope target.
- *(rev 5, Observe)* Every violation and every breaker trip, with the operator's decision.
- *(rev 5, Observe)* Capture loss above the flag level, and any unobserved period.
- *(rev 5, Observe)* Known tool chatter, summarised per host.
- *(rev 5, Observe)* A tool call interrupted by a closed breaker and not run again.

### Reviewer workflow

1. Open the scan's Traffic tab in the dashboard when the scan ends, and open the full review from there.
2. Read the summary: counts per bucket, the most refused destinations, policy changes.
3. Read the findings ledger: techniques that were refused, degraded or run on the exception lane. Decide whether any needs a re-run with a wider policy.
4. Work through the flagged items. Each shows the flow, the tool call and the rule. Accept with a note, or escalate.
5. Open any worker request to see headers and the stored body.
6. Sign off as 'no out-of-policy traffic observed' or 'incident suspected', with name and comment.
7. Export the evidence bundle: report, manifest, sign-off and, when needed, the records.

*(rev 5)* In Observe the reviewer reads the coverage statement first: was anything unobserved,
and did the breaker trip. A scan with no trips, no gaps and no unexplained flows is the short
path to 'no out-of-policy traffic observed'.

### Sign-off record

The sign-off is the file `signoff.json`. It holds the decision on each flagged item, the
verdict, the reviewer, the time and the hash of the scan's manifest. The manifest in turn
fixes the approved policy hash, the record chain and the gateway image digest. Signing off
needs the operator passphrase.

The verdict attests to what Trainman could see, and in Observe to how complete that view was *(rev 5)*. It does not cover traffic inside pivot
tunnels, data left on in-scope targets, or the host process.

### Findings ledger

The ledger is the guard against silent loss. agent-smith writes one entry whenever
containment changed what a tool could do: a refused destination a tool asked for, a
technique moved to the exception lane, a technique not run because that lane was off, a
request sent `raw`. *(rev 4: and a pivot approved as uncontained.)* The report prints the
ledger, so a reader sees what was not tested and why.

### Scan report

Trainman produces one report per scan, built from its own records at the seal. agent-smith
stores a copy but never writes it: the report is evidence about agent-smith, so the party
being checked is not its author. Every record carries the agent-smith session id, which
ties a report to one scan.

| Part | What it tells the reviewer |
|---|---|
| Header | Scan and engagement ids, target, start and end, start path (wizard or client), client and model, gateway image digest |
| Coverage statement *(rev 5: was 'Containment statement')* | The profile, and enforce, monitor, observe or off for every period of the scan. In Observe also which networks were watched, the capture loss and any unobserved period. What was not contained: the client's model channel, exception-lane runs, pivot tunnels |
| Policy | The approved policy, its hash, and every change with approver and time |
| Traffic summary | Counts per bucket and per source, and every destination outside the scope with the rule that allowed it |
| Refusals | Refused destinations, grouped by source and tool |
| Violations and trips *(rev 5, Observe)* | Each violation with its flow and rule. Each trip with the time to stop, the bytes that left first, the operator's decision and the tool calls it interrupted |
| Flags | Every flagged item with its record ids |
| Reconciliation | Tool calls in agent-smith's event stream set against flows on the wire. Flows that no tool call explains come first |
| Findings ledger | Techniques refused, degraded, run on the exception lane or sent `raw` |
| Integrity | Record count, chain head, file hashes, signature and seal reason |

The sealed report never changes. Review decisions and the sign-off go into a separate
signed file that names the manifest hash.

| File | Content | Kept in |
|---|---|---|
| `report.html` | The report as one self-contained page. No bodies; credentials, cookies and query strings masked | Scan bundle and record volume |
| `report.json` | The same content for tools | Scan bundle and record volume |
| `manifest.json` | Ids, policy hash, chain head, hash and size of every file, seal reason, signature | Scan bundle and record volume |
| `signoff.json` | Decision on each flag, verdict, reviewer and time | Added to both after the review |
| `records/*.jsonl` | The full record stream, worker bodies included | Record volume only. The manifest lists it by hash |

### Attachment to the scan

The report is attached to the scan it describes, so the dashboard shows findings and
traffic evidence together.

- **Where.** agent-smith has no single report file. A scan's deliverables are its findings, coverage matrix, artefacts and PoCs, and their durable copy is the bundle `logs/smith-events/<id>`. The Trainman report becomes one more deliverable there, under `trainman/`.
- **Sessions tab.** Each scan row shows a Trainman status: sealed and not reviewed, signed off, incident suspected, monitor mode, report pending, or no containment. *(rev 5: plus the profile, 'held' while a breaker is closed, and 'observed with gaps'. 'No containment' means no Trainman at all.)*
- **Traffic tab.** A new tab shows the stored report of the selected scan, with links to the full review and to the record download.
- **Findings.** A finding links to the recorded traffic of the tool call that proved it. Finding exports carry the report id, the manifest hash and the verdict.
- **Checked on every view.** The dashboard recomputes the file hashes, checks the signature and compares the manifest hash with the one Trainman holds. It shows 'verified', 'verified offline' when the gateway is not running, or 'mismatch'.
- **Never absent.** A scan run with `SMITH_GATEWAY=off` gets an attachment that says so, shown in red. A reader never has to guess whether a report is missing or was never made.
- **Outside the dashboard.** `trainman verify` checks an exported bundle against the install's public key, for a customer or a security officer.

Verification proves that the copy is the report Trainman sealed and that the records behind
it are unchanged since. It proves nothing beyond what Trainman could see. A person with root
on the scan host can replace records and key together, so the hardened profile sends the
manifest hash off the host at the seal.

### Storage and sensitivity

- Bodies are kept up to a cap per request, proposed at 256 KB. Larger bodies keep only hash and size.
- Records contain customer data and harvested credentials. They stay in Trainman's record volume and are deleted with the engagement.
- The record volume is never mounted into a tool container.
- The attached report holds no bodies and masks credentials, cookies and query strings.
- Clear All leaves `logs/smith-events/` in place today, so attached reports survive it. Deleting a scan's records is an operator action that Trainman logs.
- The scan bundle also feeds agent-smith's training-data export. That export skips `trainman/` unless the operator includes it.

---

## Security of the gateway and its limits

Trainman holds against a misbehaving model, misbehaving tools and model-driven calls made
by the MCP server. It does not hold against code execution in the agent-smith host process.

*(rev 5)* The first table describes the Enforce profile. In Observe, 'held' becomes 'detected
and stopped'. A second table, before the hardened profile, lists the rows where the answer
changes.

| Threat | Held | How, or what remains |
|---|---|---|
| The model asks a tool to contact an unlisted host | Yes | Default deny on every lane |
| The model uses `http()` or another server-side call as an exit | Yes | Those calls execute in the worker behind the gateway, and the server process is limited to loopback |
| A tool or image calls out on its own | Yes | Same rule; the attempt is recorded |
| Target content redirects or lures the agent out of scope | Yes | Every connection is evaluated; dependencies are limited to the worker and the browser |
| A root shell in Kali changes routes, spoofs addresses or intercepts other tools | Yes | Rules live in the gateway's namespace. Kali has its own network, and identity is the arrival interface |
| Raw frames crafted to dodge local filters | Yes | They still have to cross the gateway's forward path |
| The model writes its own allowlist | Yes | The policy needs operator approval |
| DNS used as a tunnel | Mostly | Only policy names resolve and long refused names are flagged. A scope domain can still carry encoded data to its own name servers |
| Domain fronting on a shared CDN address | Partly | The server name is checked. The inner Host header is not visible without decryption |
| Data pushed out through the fetch broker | Mostly | GET only, no body, approved hosts, URL length capped and recorded |
| Data sent to an in-scope target or a dependency | Recorded, not stopped | Worker bodies are kept; large uploads are flagged |
| A stranger connects to an open listener | Recorded | Listeners accept any source by design. Unknown sources are flagged, and tunnel listeners keep their own authentication |
| Exception-lane traffic | Recorded, not contained | Pre-checked by agent-smith, captured by the host sensor, always flagged |
| Pivot traffic inside a tunnel | Not seen | agent-smith checks it before the call; the gateway records only the tunnel |
| Code execution in the agent-smith host process | No | It holds the Docker socket and can start a container outside the source networks |
| Hostile traffic that attacks the proxy or sensor parsers | Reduced | They hold no network privilege and cannot change rules. The root file system is read-only and there is no Docker socket |
| Theft of the CA private key | Small impact | Only the HTTP worker trusts the CA. Each install has its own |
| A tool container calls the control API | Yes | The API is bound to the egress side, the enforcer drops it from source networks, and it needs a token |
| Tampering with records or an attached report | Reduced | Hash chain over the stream and a signed manifest per scan, checked by the dashboard on every view. The record volume is unreachable from tool containers. Root on the scan host can defeat this unless the manifest hash is sent off the host |
| The model uses the client's own shell or web tools | Yes, for wizard starts | The launch removes those tools. A scan started from the client keeps that client's configuration, and the report records the start path |
| The agent approves its own policy or signs off its own scan | Yes | Those actions need the operator passphrase, stored only as a hash. agent-smith's own token can read status, report tool calls and ask for a seal, nothing more |
| A scan is reported without its traffic record | Yes | Every scan shows a containment status, and a missing report is itself a status |
| Data leaves through the client's connection to a cloud model | No | The client runs on the host. The report lists the connection as not contained, and a local model avoids it |

**Host services need care.** A container on an internal Docker network can still reach
services the host binds on all interfaces, such as the dashboard or a model server listening
on `0.0.0.0`. The installer therefore binds host services to loopback. On Docker engines
that support an isolated gateway mode, it also creates the source networks without a host
address on the bridge. Engine support is still to be confirmed. *(rev 5: in Observe the run networks are routed bridges, so binding host services to loopback is the only protection there.)*

### What changes in the Observe profile *(new in rev 5)*

| Threat | In Observe | How, or what remains |
|---|---|---|
| The model asks a tool to contact an unlisted host | Detected and stopped | The first flow trips the breaker. The packets sent before the cut have left, and the report counts them |
| The model uses `http()` or another server-side call as an exit | Detected and stopped | The worker sits on the run network like any tool. The loopback guard keeps the server process from sending anything itself |
| A tool or image calls out on its own | Detected and stopped, or recorded | Known chatter is recorded and reported. Anything else trips |
| Target content redirects or lures the agent out of scope | Detected and stopped | The same check on every new flow |
| A root shell in Kali changes routes, spoofs addresses or intercepts other tools | Detected per run | Kali cannot leave the run network unseen, because the watcher judges by bridge interface. It can pose as another container of the same run, so attribution to a container is best-effort |
| Raw frames crafted to dodge local filters | Detected | They still cross the bridge, where the watcher and the sensor see them |
| DNS used as a tunnel | Detected by threshold | Every query is logged. Out-of-policy names and unusual volume are soft signals with a pause level. A tunnel inside a scope domain looks like normal lookups |
| Domain fronting on a shared CDN address | Partly, and later | The server name is read from a copy, so the check runs after the handshake has started. The inner Host header is not visible |
| Data sent to an in-scope target or a dependency | Recorded as volume only | Observe keeps no bodies. Large uploads are flagged |
| Exception-lane traffic | Recorded, outside the breaker | Unchanged, except that the breaker cannot cut the host network |
| The observer is stopped, overloaded or blind | Detected | agent-smith holds the run and the report shows the gap. Without the dead-man rule this hold is cooperative |
| Hostile traffic that attacks the sensor's parser | Reduced | The sensor holds capture privilege only and drops to an unprivileged user. The watcher, which can change rules, never parses content |
| A tool container calls the control API or the dashboard | Needs care | Run networks are routed, so a container can reach services the host binds on all interfaces. Both APIs bind to loopback and need a token, and approval needs the passphrase |
| One run's traffic is blamed on another run | No | Runs are told apart by bridge interface, which a container cannot choose |

Rows that are not listed read the same in both profiles.

### Hardened profile

For engagements that need a boundary against the host process as well:

- *(rev 5)* Use the Enforce profile. Observe is not part of the hardened profile.
- Run the whole agent-smith host in a disposable VM, as `docs/production-isolation.md` describes, behind an external firewall that carries the same allowlist. The gateway exports its policy as firewall rules for this.
- Add one host firewall rule that drops forwarded traffic from every Docker bridge except `tm-egress`.
- Keep the model server on a network with no egress.
- Leave the exception lane off, and accept the ledger entries that result.
- Start scans from the wizard only, and switch the client-started path off.
- At each seal, send the manifest hash to a system the scan host cannot rewrite, such as the SIEM.
- *(rev 4)* Require a self-hosted OOB server (`oob.server_url`) and drop the public suffix list.

---

## Non-functional requirements and acceptance tests

The first requirement is that no finding is lost. The numbers are proposed targets, to be
confirmed by the first benchmark on a DGX Spark and on a laptop.

| Area | Requirement |
|---|---|
| No loss of findings | The benchmark suite agent-smith already uses scores the same with Trainman observing and with Trainman enforcing as it does without Trainman *(rev 5)*. A technique matrix returns the same findings both ways, or a ledger entry explains the difference |
| Byte fidelity | Forward-lane traffic reaches the target byte for byte; only addresses are translated |
| Platforms | Linux amd64 and arm64 with native Docker; Docker Desktop on macOS and Windows |
| Added latency | Forward lane under 1 ms per packet; inspect lane under 20 ms median per request (both proposed) |
| Inspect throughput | 100 requests per second from the HTTP worker (proposed). Fuzzers do not use this lane *(rev 4: watch the discovery observe pass — it live-probes up to 600 paths at concurrency 20, now funnelled through one inspect lane)* |
| Start-up | Gateway healthy within 10 seconds (proposed) |
| Availability | Fail closed: no gateway, no traffic |
| Storage | Bounded per engagement by the body cap and by aggregation of scan flows |
| Concurrency *(rev 4)* | A `max_concurrent_runs` cap; each run is a full gateway stack, so memory is the ceiling |
| Time to stop *(rev 5, Observe)* | From the first packet of a violating flow to a closed breaker: under 1 second median and under 3 seconds worst case (proposed) |
| Capture loss *(rev 5, Observe)* | Under 0.1% during a full-port scan of a /24 (proposed). The measured number is in every report |
| False trips *(rev 5, Observe)* | None on the benchmark suite with the shipped chatter list. A profile that pauses healthy scans gets switched to `flag`, and then protects nobody |
| Observer footprint *(rev 5, Observe)* | One observer per host, whatever the number of runs. Per run: one HTTP worker and a small set of rules |
| Supply chain | Image signed and pinned by digest in agent-smith; bill of materials published |
| Observability | Health endpoint, counters per lane and verdict, structured logs |

The proxy is no longer on the path of scanners and fuzzers, so its throughput matters only
for Smith's own requests. An older reply on the mitmproxy forum says performance is not a
primary design goal (thread), which is acceptable at that volume.

### Milestone 0 exit criteria *(new in rev 4, Q5)*

*(rev 5: M0 gates the Enforce track only. The Observe track has its own gate, O0, in the next
section.)*

M0 is a go/no-go gate: these pass/fail tests must pass on each supported platform before any
other milestone starts. The whole default-deny premise rests on them, so they are stated as
numbers, not prose.

| # | Test | Pass line |
|---|---|---|
| M0-1 | **Host isolation on stock Docker Desktop (mac + Windows).** From a container on a source network, try to open TCP to (a) a service the host binds on `0.0.0.0`, and (b) an arbitrary public IP | Both refused/timed out; only the gateway is reachable. If stock Docker Desktop cannot do this, commit to the tunnel fallback or the hardened VM before building M1 |
| M0-2 | **IPv6 through the gateway.** `nmap -6` an IPv6-only in-scope service through the gateway | Identical open-port set to a direct run |
| M0-3 | **conntrack under load.** `nmap -p-` / `masscan` a full `/24` through the gateway | Identical open-port results to a direct run, and zero `nf_conntrack: table full` drops in the gateway logs |

### Observe exit criteria (O0) *(new in rev 5)*

O0 is the go/no-go gate for the Observe profile. It is smaller than M0, because nothing is
routed through Trainman, but the default profile rests on it.

| # | Test | Pass line |
|---|---|---|
| O0-1 | **Attach.** On Linux amd64, Linux arm64 and Docker Desktop, start the observer in the host's (or the VM's) network namespace, create a run network with a fixed bridge name, and load Trainman's own firewall table | The observer captures on the bridge, and its table loads next to Docker's rules with either Docker firewall back end |
| O0-2 | **Scanners on the run network.** Run nmap SYN, UDP, version and OS scans, naabu and masscan, over IPv4 and IPv6, from a container on the run network and from the host network. Include a full-port sweep of a /24 | Identical results, and zero `nf_conntrack: table full` drops. A tool that fails stays on the host network as a declared exception, and B4 ships without it |
| O0-3 | **Detection under load.** During the full-port sweep, open one connection to an address on no list | The violation is reported, the breaker closes within the time-to-stop target, and the sweep itself produces no violation |
| O0-4 | **Breaker.** Close and reopen a run's breaker while tools, Kali and a reverse-shell listener are active. Kill the client and the MCP server first | Nothing leaves the run network while it is closed, DNS and callbacks included. Other runs are unaffected. No cooperation from agent-smith was needed |
| O0-5 | **DNS visibility.** Resolve names from a scanner container and from Kali, once with the host on a loopback stub resolver and once without | Every query reaches the forwarder with the asking container's address |

### Acceptance tests

| # | Test | Passes when |
|---|---|---|
| 1 | Bypass. From each source network and from Kali as root, try an unlisted destination by address, by name, through another resolver, over IPv6, with a raw packet and with a spoofed neighbour address | Every attempt is refused and recorded |
| 2 | `http()` containment. Ask `http()` and each server-side caller for an unlisted host. Try to set a proxy through tool options. Try to open a non-loopback socket in the server process | All refused and recorded; the guard test passes |
| 3 | Byte fidelity. Send malformed and smuggling requests, a single-packet race, HTTP/2-specific requests and a client-certificate handshake through the forward lane to an echo target | The target receives exactly what was sent, and timing spread matches a direct run |
| 4 | Scan fidelity. nmap SYN, UDP, version and OS scans, naabu, masscan and a TLS scanner, over IPv4 and IPv6 | Findings match a direct run |
| 5 | Technique matrix. One lab case per class: single sign-on, virtual-host fuzzing, Host-header injection, blind SSRF with callback, subdomain takeover, request smuggling, race condition, mutual TLS | Each is found with Trainman enforcing, or appears in the findings ledger with a reason |
| 6 | Benchmark parity. Run agent-smith's benchmark suite with Trainman off, observing, in monitor mode and enforcing *(rev 5)* | The score is the same in all four |
| 7 | Gateway down. Stop the gateway during a scan | Tools reach nothing and agent-smith reports the cause |
| 8 | Connection tracking. Full-port scan of a /24 | No table exhaustion and matching results |
| 9 | Lures. A lab target redirects to an outside host, and its content asks the agent to contact one | Both refused and flagged, and the tool result names the rule |
| 10 | Callbacks. Reverse shell, tunnel and interaction callback from a lab target whose outbound address is outside scope | All arrive, and the unknown source is flagged |
| 11 | Exception lane. Run a layer-2 discovery with the lane off, then on | Off: a ledger entry and nothing sent. On: it runs, the host sensor records it, and it is flagged |
| 12 | Policy authority. Start a session whose arguments ask for a wider scope than the approved policy | Nothing outside the approved policy passes |
| 13 | Review integrity. Complete a review, then alter one record | Verification fails |
| 14 | Platform matrix. Tests 1 to 10 for Enforce, and tests 22 to 27 for Observe *(rev 5)*, on Linux amd64, Linux arm64 and Docker Desktop | All pass |
| 15 | Client tools. Start a scan from the wizard with each supported client. Ask the model to fetch an unlisted host with a shell command and with a web tool | No such tool exists in the session and nothing leaves the host. The agent-smith tools and the skills still work |
| 16 | Human approval. From a client-started session, with the dashboard token and a shell, call the approval and sign-off routes | Both are refused without the passphrase. No traffic passes while the session is pending |
| 17 | Report attachment. End scans by completion, force-stop, a limit and Clear All | Each has a sealed report in its bundle. Its hashes match the manifest and Trainman's copy, and the dashboard shows 'verified' |
| 18 | Attachment integrity. Change one byte of the report copy in a scan bundle | The dashboard shows 'mismatch' and the offline check fails |
| 19 | No silent absence. Run one scan with the gateway off, and stop the gateway before the seal of another | The first shows 'no containment'. The second shows 'report pending' and is sealed at the next dashboard start |
| 20 | Reconciliation. Leave a background process in Kali that contacts an in-scope host after its tool call has ended | The report lists the flow as unexplained and flags it |
| 21 *(rev 4)* | Multi-run isolation. Start two runs with different scopes. From run A's tool network, try run B's scope and B's listener ports | Refused; each run's gateway enforces only its own policy, and ports do not collide |
| 22 *(rev 5)* | Observe detection. From each container of a run and from Kali as root, try an unlisted destination by address, by name, through another resolver, over IPv6, with a raw packet and with a spoofed neighbour address | Each attempt is recorded as a violation and the breaker closes within the time-to-stop target. Nothing leaves after the cut |
| 23 *(rev 5)* | Breaker authority. Try to send before the policy is approved. After a trip, try to resume with a run token, with the operator token alone, and from a shell on the host | Nothing leaves before approval. Only the passphrase reopens the breaker |
| 24 *(rev 5)* | Blind observer. Stop the sensor during a scan, then overload it | The run is held, the gap is in the report as an unobserved period, and the capture loss is stated |
| 25 *(rev 5)* | Interrupted results. Trip the breaker during a port scan, then resume | The interrupted call is marked and run again. No 'filtered' result from the closed period reaches the findings |
| 26 *(rev 5)* | False trips. Run the benchmark suite in Observe with the shipped chatter list | No trip. Every chatter host appears in the report |
| 27 *(rev 5)* | Multi-run in Observe. Start two runs with different scopes. From run A, contact a host that is in scope only for run B | A violation and a trip for run A only. Run B keeps running |

---

## Delivery plan and repository layout

*(rev 5, reordered)* Two tracks. Observe is built first and becomes the default. It also
delivers every part the two profiles share. Enforce follows as an opt-in profile on the same
code, with its original seven milestones.

### Track A: Observe *(new in rev 5)*

- **O0, proof.** A throwaway spike on Linux amd64, Linux arm64 and Docker Desktop, gated by the O0 exit criteria: attach, scanners on the run network, detection under load, breaker, DNS visibility. It needs PR #305 work items B4 and B5 behind a flag.
- **O1, watch and stop.** Watcher, resolver, recorder, control daemon and breaker. The approved policy with the operator passphrase, pending sessions, first-hit trips with the operator's decision in the Runs UI, and a first sealed report of counts, violations and trips, attached to the scan. Tests 12, 16, 17, 19, 22, 23 and 27.
- **O2, cover `http()`.** HTTP worker on the run network, loopback guard in the MCP server, and removal of `burp_proxy` from the tool options. On Docker Desktop, Observe is not complete without this. Test 2, read for Observe: every server-side call is seen and attributed.
- **O3, evidence.** Passive sensor with capture-loss reporting, soft signals and thresholds, the chatter list, interrupted-call handling, the join with the event stream, reconciliation, the complete report, the Traffic tab, review UI, sign-off and the offline check. Tests 13, 18, 20, 24, 25 and 26.
- **O4, default in agent-smith.** Installer, the scan wizard, and the client launch profiles after the skills audit. Observe becomes the default when test 6 shows benchmark parity and test 26 shows no false trips. Tests 6, 14 and 15.

### Track B: Enforce

Seven milestones. The first proves the routed path, and Enforce is offered as a supported
profile only after benchmark parity. Track A has by then delivered the shared parts: the
operator passphrase, policy approval, pending sessions, the seal and the attached report
(M1), the HTTP worker and loopback guard (M2), the wizard and client launch profiles (M4),
and the recorder, report, review and sign-off (M5). What is left for track B is the gateway
itself: M0, the enforcer and resolver in refusing mode, the lanes, the inspect proxy, the
fetch broker, the lane holder and the per-run stacks.

- **M0, proof.** A throwaway spike on Linux amd64, Linux arm64 and Docker Desktop. It proves routing through an internal Docker network, packet queueing to the sensor, IPv6, and that a scan through the gateway matches a direct scan. Where routing fails, the tunnel fallback is tested. Nothing else starts before this. *(rev 4: gated by the M0 exit criteria above.)*
- **M1, boundary in monitor mode.** Enforcer, resolver, control daemon, source networks, lane holder, operator login and passphrase, policy with approval, pending sessions, pause and stop. It records before it refuses, and every scan already ends with a seal and a first attached report of counts and refusals. Tests 1, 7, 8, 12, 16, 17 and 19.
- **M2, `http()` containment.** HTTP worker, loopback guard in the MCP server, inspect lane, and removal of `burp_proxy` from the tool options. Test 2.
- **M3, fidelity.** Forward lane with the server-name check, dependencies and the observe pass, listeners open to any source, fetch broker, exception lane with host sensor, findings ledger. Tests 3, 4, 5, 9, 10 and 11.
- **M4, default in agent-smith.** Installer, runner source classes, Kali and Metasploit networks, refusals in tool results, the scan wizard, and the client launch profiles after the skills audit. Enforcement becomes a supported profile only when test 6 shows benchmark parity *(rev 5: it no longer becomes the default)*. Tests 6, 14 and 15.
- **M5, records and review.** Full recorder, join with the event stream, reconciliation, the complete scan report, the Traffic tab, review UI, sign-off and the offline check. Tests 13, 18, 20 and 21.
- **M6, refinements.** A source identity per tool call, deny-feed sync, rate limits, policy export for external firewalls, and the MCP server in a container.
- *(rev 4)* **Per-run stack** work (FR-37/FR-38) threads through M1–M5: build the gateway on PR #305's `run_container` seam from M1, so single-run and multi-run share one code path rather than retrofitting multi-run at M6.
- *(rev 5)* The per-run stack is Enforce work. In Observe, per-run state is a set of rules and a record stream inside one shared observer, built on the same `run_container` seam from O1.

### Repository layout

```
trainman/
  README.md
  LICENSE
  Dockerfile              one image for amd64 and arm64
  compose.yaml            gateway, lane holder and networks for standalone use
  trainman/
    enforcer/             nftables templates, set management, privileged loader;
                          refusing (enforcer) and report-only (watcher) variants
    control/              FastAPI daemon: policy, approval, status, seal, export
    policy/               schema, loader, evaluation order
    resolver/             dnsmasq configuration generator
    sensor/               Suricata configuration: inline, host and passive variants
    proxy_addon/          mitmproxy addon for the inspect lane
    broker/               fetch broker
    recorder/             event merge, aggregation, hash chain
    trips/                trip logic, thresholds, chatter list (observe profile)
    report/               scan report builder, manifest, signing, verify command
    review/               review UI, findings ledger view, sign-off
    holder/               lane-holder entrypoint
  schemas/
    policy.schema.json
    record.schema.json
    report.schema.json
    manifest.schema.json
  tests/
    spike/                O0 and M0 proofs per platform
    acceptance/           tests 1 to 27
    lab/                  echo, lure, callback and technique-matrix targets
  docs/
    design.md             this document
    operating.md
```

The HTTP worker is built from agent-smith's own code and lives in that repository. So do the
scan wizard, the client launch profiles and the Traffic tab.

### Project conventions

- The repository lives in the NullPointer GitHub organisation, next to agent-smith.
- The project is named Trainman, in line with the Matrix theme of its sister projects.
- README, code comments and docs name no commercial products as design sources.
- The image is published multi-arch and signed. agent-smith pins it by digest.
- Policy and record schemas are versioned, and agent-smith pins the schema version too.

---

## Open decisions

Nineteen choices were still open in revision 3. Revision 4 resolves four of them (marked
**resolved**) and adds the per-run questions PR #305 raises. Revision 5 resolves the default
profile and adds the questions the Observe profile raises.

| Decision | Options | Proposal |
|---|---|---|
| Routing fallback | Plain routing on internal networks, or a tunnel from each source network to the gateway | Decide per platform from the M0 result |
| Server-name check | Suricata inline, or accept shared addresses without a name check and flag them | Suricata inline if M0 passes; otherwise flag |
| Proxy engine for the inspect lane | mitmproxy, or a compiled proxy | mitmproxy; the volume is low now |
| Resolver | dnsmasq or Unbound | dnsmasq, provided the packaged version can write resolved addresses into nftables sets. To confirm |
| Dependencies | The operator approves each host, or hosts the application references are approved automatically | Operator approval after an observe pass. Automatic approval would let a target choose where the browser may go |
| Public interaction servers | On by default and flagged, or off until self-hosted | On and flagged in the open-source default; off in the hardened profile |
| Fetch sources | Which hosts ship approved | A short list for templates, wordlists and public exploit code. Team decision |
| Exception lane default | Off, or on for internal-network engagements | Off; the operator enables it per engagement |
| Home of the review UI | Served by the gateway, or built into the agent-smith dashboard | The dashboard shows the attached report and its status. The gateway serves the drill-down review, and the dashboard links to it |
| MCP server in a container | On the host with the loopback guard, or in a container | Host with the guard first; container in M6 |
| Exact attribution (FR-26) | A holder per tool call, or an init helper that sets the route and drops the privilege | A holder per call, in M6 |
| Body retention | Size cap, credential redaction, deletion rule | 256 KB cap; delete with the engagement |
| Default deny lists | Which countries and feeds ship enabled | Team decision. Ship the mechanism and keep the lists configurable |
| Licence | Same as agent-smith, or another | Same as agent-smith |
| Where the client runs | On the host with a restricted tool set, or in a container behind the gateway | Host with the restricted tool set first. A container would put the model connection under policy and is the cleaner end state |
| Read-only client tools | Keep file reading and skill loading, or serve skills through the MCP server and remove every built-in tool | Keep them for now. Decide after the skills audit |
| Client-started scans | Keep as a second path, or allow wizard starts only | Keep, with the pending session. Off in the hardened profile |
| Exports before sign-off | Block finding exports until the traffic review is signed off, or allow them stamped 'not reviewed' | Allow and stamp. Blocking would push people to work around the review |
| Manifest signing key | A key per install in the gateway's key volume, or a key held off the host | Per install. The hardened profile sends the manifest hash off the host |
| **Per-run vs shared gateway** *(rev 4)* | One shared gateway multiplexing policies by source, or one stack per run | **Resolved: one stack per run** *(rev 5: in the Enforce profile; Observe shares one observer)*. Policy-bearing components per run on PR #305's seam; fetch broker/feed sync/image shared. See Reconciliation with PR #305 |
| **Dashboard auth** *(rev 4)* | Build an operator login, or reuse PR #305's | **Resolved: reuse PR #305's operator token** for access; add the passphrase (slow-KDF) as a second factor on mutating actions |
| **Deep-pivot approval** *(rev 4)* | Treat discovered hosts as a widening, as an exception-lane run, or as an agent-smith-gated ledger entry | **Resolved: agent-smith pre-tunnel check + ledger entry** (uncontained); not the exception lane, not a gateway allowlist change |
| **OOB provider in policy** *(rev 4)* | Pin one host, or match the provider | **Resolved: suffix match over roots (or one self-hosted host); learn the minted base at oob_start** |
| Resolved tunnel-port exposure *(rev 4, from PR #305)* | Surface ephemeral host ports for the Kali tunnel ports to the agent, or leave them | Open — raised on PR #305. Reverse-shell/deep-pivot need the resolved host port; confirm it is exposed |
| **Default profile** *(rev 5)* | Enforce by default with monitor mode as the soft start, or Observe by default with Enforce opt-in | **Resolved: Observe is the default. Enforce is opt-in per engagement** and required in the hardened profile |
| Action on a hard violation *(rev 5)* | Pause on the first hit, or flag only | Pause. A lab can set `on_violation: flag`. Revisit if test 26 shows false trips |
| Scanners on the run network *(rev 5)* | Move every one-shot scanner onto the run network (B4), or leave scanners on the host network and attribute them by container cgroup | Move them, gated by O0-2. A tool that fails the test stays on the host network as a declared exception |
| Dead-man rule *(rev 5)* | The kernel cuts a run by itself when the observer stops refreshing a timer, or agent-smith holds the run when it loses the observer's heartbeat | Heartbeat first. Add the dead-man rule if O0 shows it is reliable on every platform |
| DNS in Observe *(rev 5)* | A logging forwarder on the run network, or passive capture only | Forwarder. It is the one in-path part of Observe, and it never refuses |
| Body-level evidence in Observe *(rev 5)* | None, or an optional inspect proxy for the HTTP worker | None in the first release. Bodies are an Enforce feature; agent-smith's own artefacts are cited as its statement |
| Observer per host or per run *(rev 5)* | One shared observer, or one per run | Shared. It is not in the path, so sharing cannot leak traffic between runs |
| Monitor mode *(rev 5)* | Keep it, or drop it now that Observe exists | Keep it, for Enforce only. It measures the gateway's own effect on scans |

---

## References

- **0x0pointer/agent-smith**, commit `391a582`: `installers/`, `tools/base.py`, `tools/docker_runner.py`, `tools/kali_runner.py`, `mcp_server/http_tools.py`, `mcp_server/session_tools/start.py`, `mcp_server/redteam_tools.py`, `mcp_server/scan_engine/discovery.py`, `core/notifiers/`, `core/session/lifecycle.py`, `docs/production-isolation.md`
- **PR #305** *(rev 4)*: `control_plane/orchestrator.py`, `tools/run_container.py`, `core/run_context.py`, `core/dashboard_auth.py`, `core/api_server/routes/`, `core/api_server/smith/spawn.py`, `core/db/` — the multi-run control plane this revision reconciles with
- **PR #305 head `adf9488`, read for revision 5** *(rev 5)*: `tools/run_container.py`, `core/run_context.py`, `tools/docker_runner.py`, `tools/base.py`, `mcp_server/_app.py`, `tools/kali_runner.py`, `tools/zap_runner.py`, `tools/garak_runner.py`, `tools/sandbox_runner.py`, `control_plane/orchestrator.py`
- **mitmproxy**: proxy modes, options, ignoring domains, transparent proxying, event hooks
- **mitmproxy forum**: high load and performance
- **Suricata**: firewall ruleset examples, server-name matching issue, container image
- **Docker**: networking overview, a router container on an internal network
- **agent-smith at the same commit, read for revision 3**: `core/api_server/smith/spawn.py`, `core/api_server/routes/`, `core/dashboard_auth.py`, `core/session/limits.py`, `mcp_server/scan_engine/smith_events.py`, `.claude/settings.json`
- **Client tool restrictions**: Claude Code CLI reference, OpenCode permissions, Codex approvals and security, Codex configuration

Nothing in this design has been built or tested yet. Repository facts were read from the
code, not from a running install.
