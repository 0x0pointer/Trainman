# Operating Trainman (Observe profile)

## Install

```sh
docker compose up -d --build
docker compose exec -it control trainman passphrase set
docker compose exec control trainman token
docker compose exec control trainman pubkey > trainman-install.pub
```

- The **passphrase** can only be set from an interactive terminal on the host. Only an
  argon2id hash is stored, in Trainman's volume. Five wrong attempts within five minutes
  lock approval for 60 seconds, doubling with each further failure.
- The **service token** is what agent-smith presents on every call. It can read status,
  register containers, report tool calls and ask for a seal. It cannot approve anything.
- The **public key** verifies sealed reports offline. Keep a copy off the scan host.

## The agent-smith integration contract

These steps put PR #305 work items B4, B5 and B6 into concrete calls. All routes need
`Authorization: Bearer <service token>`. Routes marked (passphrase) also need
`"passphrase"` in the JSON body, typed by a person.

| Step | agent-smith does | Call |
|---|---|---|
| 1. Run starts | Create the run network with a bridge name derived from the run id (at most 15 characters) and IPv6 enabled (B5) | `POST /v1/runs/{run_id}/attach` `{bridge, subnets, target, start_path, client, model}` |
| 2. Policy | Build the proposal from the wizard's fields and show the returned policy and hash on the approval screen | `POST /v1/runs/{run_id}/policy` `{policy}` returns `{policy_hash, policy, deny_lists_missing}` |
| 3. Approval | The operator types the passphrase. With `strict_sources` on (the default), the run then has `status: waiting_for_sources` and its breaker stays closed until step 4 registers the first container | `POST /v1/runs/{run_id}/approve` (passphrase) `{policy_hash, approver}` |
| 4. Each container | **Before** starting it: register it, then start it on the run network with `--dns <bridge gateway IP>` (B4 and B5). The first registration opens the breaker of a waiting run. Unregistered sources trip the breaker (`strict_sources`, FR-45) | `POST /v1/runs/{run_id}/sources` `{containers: [{ip, role, name, tool, call_id}], removed: [ip]}` |
| 5. Tool calls | Send tool-call start and end, and findings-ledger entries | `POST /v1/runs/{run_id}/statements` `{events: [{kind, call_id, tool, at, ...}]}` |
| 6. Watching | Poll status every second. On `status: held`, pause the run's worker (B6) and show `open_trip` in the Runs UI. A run that stays in `waiting_for_sources` means its containers are not being registered | `GET /v1/runs/{run_id}/status` |
| 7. Decision | Approve and resume (after proposing the widened policy), resume once, or stop as an incident | `POST /resume` (passphrase) `{decision, approver, policy_hash?}` or `POST /stop` (passphrase) |
| 8. Re-run | Run again every call listed in `interrupted_calls`: those calls saw a cut network. Send the new call's `tool_call_start` with `rerun_of: <interrupted call id>`; an interrupted call that is never run again is flagged at the seal | from `status` |
| 9. Scan end | At the terminal transition, and before Clear All | `POST /v1/runs/{run_id}/seal` `{reason}` |
| 10. Attach report | Copy `report.html`, `report.json`, `manifest.json` (and later `signoff.json`) to `logs/smith-events/<id>/trainman/`. Verify on every view and compare the manifest hash with `status.seal.manifest_sha256` | `GET /v1/runs/{run_id}/report/{file}` |
| 11. Sign-off | The reviewer decides every flag and signs off | `POST /v1/runs/{run_id}/signoff` (passphrase) `{reviewer, verdict, comment, decisions}` |
| 12. Network removed | After the run network is deleted. Until then a sealed run's breaker stays closed | `POST /v1/runs/{run_id}/detach` |

**Heartbeat.** `GET /health` returns `watcher: up|down`. If the watcher is down during a
run, agent-smith holds the run (open decision: heartbeat first, dead-man rule later). The
report shows the gap as an unobserved period.

**Statuses.** `pending` (attached, waiting for approval), `waiting_for_sources`
(approved, no container registered yet), `active`, `held` (tripped or paused; waiting for
the operator's decision), `sealed` and `incident`. The breaker is open only while the run
is `active`, inside its window, and (with the sensor installed) captured by the sensor.

**Containment status.** `status.containment` is the one value the dashboard's run list
shows: `{state, profile, with_gaps}`, where `state` is `pending`, `waiting_for_sources`,
`observing`, `monitor_mode`, `held`, `sealed_not_reviewed`, `incident`, `signed_off` or
`incident_suspected`. `with_gaps` means part of the run was unobserved. A run with no
Trainman at all ('no containment') is agent-smith's to show.

**Roles.** `role` is one of `worker`, `browser`, `scanner`, `kali`, `metasploit`,
`mobsf`, `zap` or `other`. Only `worker` and `browser` may reach approved dependencies.

## The passive sensor

`compose.yaml` runs it as the `sensor` service. Attach tells it to watch the run's bridge,
and the breaker opens only once that capture is running and its counters arrive: a run is
never opened unobserved. `status.sensor` shows `capturing`, the reason when it is not, and
the run's packets, drops and loss so far. `GET /health` reports `sensor: up|down|absent`.

- **When the sensor goes blind** (its capture exits, its heartbeat stops, or its counters
  stop for 20 seconds) while the breaker is open, the run is held with the rule
  `FR-47: the passive sensor is blind`, and the period is recorded as unobserved. The
  operator resumes as after any trip. The breaker then stays closed until the sensor
  captures again.
- **Server names** (TLS, QUIC, HTTP host) on an address learned from DNS must be in the
  policy; another name trips the breaker. On the scope's address ranges any name passes;
  an excluded name trips, and a name that fits neither the policy nor the address is
  flagged.
- **Rules.** The sensor ships without signatures. Rule files placed in the sensor's volume
  at `rules/*.rules` are loaded when a capture starts. Their alerts are flagged when the
  traffic does not go to a scope target.
- **Without a sensor.** Remove `TRAINMAN_SENSOR_STATE` from the control service. Runs then
  open without waiting, and the report states `sensor: absent` and no capture loss.

## The review

Once a run is sealed, its review is a page served by the control daemon at
`/review/<run_id>`, on the same loopback address. The dashboard's Traffic tab links to it.

- **Opening it.** A browser cannot hold the service token, so agent-smith asks for a review
  link: `POST /v1/runs/{run_id}/review-link` `{ttl}` returns `{url, expires}`. The link is
  good for that run only and for a limited time (8 hours by default). It can read the review
  and save draft decisions; signing off still needs the passphrase. On the host without the
  dashboard: `docker compose exec control trainman review-link <run_id>`.
- **The workflow.** The page opens on the coverage statement (trips, unobserved periods,
  capture loss). A run with no trips, no gaps and no unexplained flows shows the short path.
  Then come the summary, the findings ledger, and the flagged items. Each item drills down
  to its record, the tool call that explains it (or the note that none does), and the
  records around it. The reviewer accepts with a note or escalates; decisions are saved
  as a draft as they are made.
- **The sign-off** needs a decision on every item, the reviewer's name and the passphrase.
  An escalated item rules out 'no out-of-policy traffic observed'. A sign-off is final; a
  second one is refused.
- **Export.** The page downloads the evidence bundle as a zip: report, manifest, sign-off,
  the install's public key and, on request, the records. `trainman verify` checks it.

To work on the page without Docker, `.venv/bin/python tests/review_demo.py` serves a sealed
demo run with every kind of flag and prints a review link.

## Verifying a bundle

```sh
trainman verify logs/smith-events/<id>/trainman --pubkey trainman-install.pub
trainman verify <bundle> --pubkey <key> --records <records.jsonl>   # also checks the chain
```

Exit code 0 means verified. Any changed byte in the report, the manifest, the sign-off or
a record gives `mismatch`, with the reason.

## Deny lists

The policy names deny lists (`defaults.deny_feeds`, `defaults.deny_countries`). Put each
one as a file of CIDRs in Trainman's volume, at `feeds/<name>.txt` or `geo/<CC>.txt`.
A list that is named but missing is reported on the approval screen and in the report's
coverage statement. It is never silently treated as empty. Feed sync is not built yet.
