// Trainman review page (design: 'Reviewer workflow', FR-21).
// Every value from the records is target-side content: it is only ever set as text.
"use strict";

const RUN = decodeURIComponent(location.pathname.split("/").filter(Boolean).pop() || "");
const KEY = "trainman-review:" + RUN;
let TOKEN = null;
const S = { data: null, recs: new Map(), draft: { reviewer: "", decisions: {} }, filter: "undecided",
            selected: null, order: [], saveTimer: null, saving: false, bulkOpen: null };

// -- plumbing ---------------------------------------------------------------------------
(function readToken() {
  const m = location.hash.match(/(?:^#|&)t=([A-Za-z0-9_-]{20,200})/);
  if (m) {
    TOKEN = m[1];
    try { sessionStorage.setItem(KEY, TOKEN); } catch (_) { /* private mode: keep it in memory */ }
    history.replaceState(null, "", location.pathname);        // the link leaves the address bar
  } else {
    try { TOKEN = sessionStorage.getItem(KEY); } catch (_) { TOKEN = null; }
  }
})();

class ApiError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

async function api(path, opts = {}) {
  const headers = { Authorization: "Review " + TOKEN };
  if (opts.body) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...opts, headers, cache: "no-store", credentials: "omit" });
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.error || j.detail || msg; } catch (_) { /* not JSON */ }
    throw new ApiError(res.status, typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return res;
}

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = String(v);
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

const $ = (id) => document.getElementById(id);
function toast(text) {
  const t = $("toast"); t.textContent = text; t.classList.add("show");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove("show"), 2200);
}
function when(s) { return s ? String(s).replace("T", " ").replace(/\.\d+/, "").replace("+00:00", "Z") : "—"; }
function bytes(n) {
  if (n === null || n === undefined) return "n/a";
  if (n < 1000) return n + " B";
  const u = ["kB", "MB", "GB", "TB"]; let i = -1; let v = n;
  do { v /= 1000; i++; } while (v >= 1000 && i < u.length - 1);
  return v.toFixed(v < 10 ? 2 : 1) + " " + u[i];
}
function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
function chip(text, cls) { return el("span", { class: "chip " + (cls || "") }, text); }
function kv(rows) {
  return el("table", { class: "kv" }, el("tbody", null,
    rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== "").map(([k, v]) => el("tr", null, el("td", null, k), el("td", null, v)))));
}
function table(head, rows, empty, numeric = []) {
  if (!rows.length) return el("p", { class: "empty" }, empty);
  return el("div", { class: "scroll" }, el("table", null,
    el("thead", null, el("tr", null, head.map((h, i) => el("th", { class: numeric.includes(i) ? "num" : null }, h)))),
    el("tbody", null, rows.map((r) => el("tr", null, r.map((c, i) => el("td", { class: numeric.includes(i) ? "num" : null }, c)))))));
}
function section(id, title, ...kids) { return el("section", { id, "aria-labelledby": id + "-h" }, el("h2", { id: id + "-h" }, title), kids); }

// -- categories of flags ------------------------------------------------------------------
const GROUPS = [
  ["trip", "Breaker trips"], ["violation", "Violations"], ["gap", "Unobserved periods and gaps"],
  ["signal", "Soft signals"], ["unexplained", "Flows no tool call explains"], ["server_name", "Server names"],
  ["shared", "Shared learned addresses"], ["callback", "Callbacks"], ["third_party", "Third-party infrastructure"],
  ["dns", "DNS outside the policy"], ["alert", "Sensor alerts"], ["policy", "Policy changes and modes"],
  ["interrupted", "Interrupted tool calls"], ["exception", "Exception-lane runs"], ["other", "Other"],
];
function category(flag, rec) {
  const t = flag.type, k = rec && rec.kind;
  if (t === "trip" || t === "violation" || t === "gap" || t === "signal" || t === "callback" || t === "alert") return t;
  if (t === "traffic" && k === "unexplained") return "unexplained";
  if (t === "traffic") return "server_name";
  if (t === "dns" && k === "shared_address") return "shared";
  if (t === "dns") return "dns";
  if (t === "flow") return "third_party";
  if (t === "control" && rec && (rec.action === "call_not_rerun" || rec.action === "call_interrupted")) return "interrupted";
  if (t === "control") return "policy";
  if (t === "exception") return "exception";
  return "other";
}

// -- load -----------------------------------------------------------------------------------
async function load() {
  const main = $("main");
  if (!TOKEN) return fatal("This page needs a review link.", "Ask for one with: trainman review-link " + RUN);
  try {
    const data = await (await api(`/v1/review/${encodeURIComponent(RUN)}/data`)).json();
    S.data = data;
    S.recs = new Map(data.flag_records.map((r) => [r.seq, r]));
    S.draft = { reviewer: data.draft.reviewer || "", decisions: { ...(data.draft.decisions || {}) } };
    if (data.signoff) {
      S.draft.decisions = {};
      for (const d of data.signoff.decisions) S.draft.decisions[d.flag_id] = { decision: d.decision, note: d.note };
      S.filter = "all";
    }
    render();
  } catch (e) {
    if (e.status === 401) fatal("This review link is missing or has expired.", "Ask for a new one: trainman review-link " + RUN);
    else fatal("The review could not be loaded.", e.message);
  }
  main.focus({ preventScroll: true });
}
function fatal(title, detail) {
  $("main").replaceChildren(el("section", null, el("div", { class: "banner bad" }, el("strong", null, title), detail)));
}

function render() {
  const d = S.data, r = d.report;
  document.title = `Trainman review · ${r.header.engagement || RUN}`;
  $("ident").replaceChildren(el("strong", null, r.header.engagement || ""), "  ·  run ", el("code", null, RUN),
    "  ·  ", r.header.target || "");
  renderChips();
  $("main").replaceChildren(renderCoverage(), renderSummary(), renderLedger(), renderFlags(), renderSignoff(), renderExport());
  selectInitial();
}

function decided() {
  const ids = S.data.report.flags.map((f) => f.id);
  const done = ids.filter((id) => (S.draft.decisions[id] || {}).decision);
  return { total: ids.length, done: done.length,
           escalated: ids.filter((id) => (S.draft.decisions[id] || {}).decision === "escalate").length };
}

function renderChips() {
  const d = S.data, v = d.verification, p = decided();
  const kids = [chip(v.status === "verified" ? "Report verified" : "Report mismatch", v.status === "verified" ? "ok" : "bad")];
  if (d.signoff) {
    const inc = d.signoff.verdict === "incident_suspected";
    kids.push(chip(inc ? "Signed off: incident suspected" : "Signed off: no out-of-policy traffic observed", inc ? "bad" : "ok"));
  } else {
    kids.push(chip(`${p.done} of ${p.total} decided`, p.done === p.total ? "ok" : "warn"));
  }
  $("chips").replaceChildren(...kids);
}

// -- coverage (read first in Observe) ---------------------------------------------------------
function renderCoverage() {
  const r = S.data.report, cov = r.coverage, v = S.data.verification;
  const gaps = cov.unobserved_periods || [];
  const unexplained = (r.reconciliation.unexplained_flows || []).length;
  const kids = [];
  if (v.status !== "verified") {
    kids.push(el("div", { class: "banner bad" }, el("strong", null, "This report does not verify."),
      el("ul", null, v.problems.map((p) => el("li", null, p)))));
  }
  if (!r.trips.length && !gaps.length && !unexplained) {
    kids.push(el("div", { class: "banner ok" }, el("strong", null, "Short path"),
      "Nothing tripped, nothing went unobserved, and every flow with content matched a tool call.",
      r.flags.length ? ` ${plural(r.flags.length, "item")} still needs a decision.` : " Nothing needs a decision: you can sign off directly."));
  } else {
    const parts = [];
    if (r.trips.length) parts.push(plural(r.trips.length, "breaker trip"));
    if (gaps.length) parts.push(plural(gaps.length, "unobserved period"));
    if (unexplained) parts.push(plural(unexplained, "unexplained flow"));
    kids.push(el("div", { class: "banner warn" }, el("strong", null, "Read before deciding"), parts.join(", ") + "."));
  }
  const loss = cov.capture_loss;
  kids.push(el("div", { class: "stats" },
    stat(r.trips.length, "breaker trips"), stat(r.violations.length, "violations"), stat(gaps.length, "unobserved periods"),
    stat(loss ? loss.percent.toFixed(3) + "%" : "n/a", loss ? `capture loss (${loss.drops} of ${loss.packets} packets)` : "capture loss: no sensor"),
    stat(r.flags.length, "flagged items")));
  kids.push(kv([
    ["Profile", cov.profile], ["Passive sensor", cov.sensor || "absent"], ["Networks watched", (cov.networks_watched || []).join(", ")],
    ["Evidence level", cov.evidence_level || "addresses, ports, names, sizes and timing; no request or response bodies"],
    ["Not contained", (cov.not_contained || []).join("; ")],
  ]));
  kids.push(el("h3", null, "Breaker"),
    table(["State", "From", "To", "Why"], (cov.periods || []).map((p) => [chip(p.state, p.state === "open" ? "ok" : ""), when(p.from), when(p.to), p.reason || ""]), "No periods."));
  kids.push(el("h3", null, "Unobserved periods"),
    table(["Observer", "From", "To", "Why"], gaps.map((g) => [g.kind || "watcher", when(g.from), when(g.to), g.reason]), "None: the observers saw the whole run."));
  if ((cov.deny_lists_missing || []).length) {
    kids.push(el("div", { class: "banner warn" }, el("strong", null, "Deny lists named but not installed"), cov.deny_lists_missing.join(", ")));
  }
  return section("coverage", "Coverage", kids);
}
function stat(n, label) { return el("div", { class: "stat" }, el("div", { class: "n" }, n), el("div", { class: "l" }, label)); }

// -- summary -------------------------------------------------------------------------------------
function renderSummary() {
  const r = S.data.report, ts = r.traffic_summary;
  const kids = [];
  const buckets = Object.entries(ts.new_flows_by_bucket || {}).sort((a, b) => b[1] - a[1]);
  kids.push(el("h3", null, "Counted in the kernel"),
    table(["Bucket", "Connection-opening packets"], buckets.map(([k, n]) => [k, n.toLocaleString()]), "No counters were read at the seal.", [1]),
    el("p", { class: "muted small" }, ts.counting_note || ""));
  kids.push(kv([["DNS queries", ts.dns_queries], ["Names outside the policy", (ts.dns_out_of_policy_names || []).slice(0, 40).join(", ") || "none"],
    ["Packets blocked while the breaker was closed", ts.blocked_packets_while_closed]]));
  if (r.sources_summary && r.sources_summary.length) {
    kids.push(el("h3", null, "Per source"), table(["Source", "Role", "Flows with content", "Sent", "Received", "Destinations", "Unexplained"],
      r.sources_summary.map((s) => [s.container || s.address, s.role || "", s.flows, bytes(s.bytes_out), bytes(s.bytes_in), s.destinations,
        s.unexplained ? el("span", { class: "warn" }, s.unexplained) : "0"]), "", [2, 3, 4, 5, 6]));
  }
  const ot = r.observed_traffic;
  if (ot) {
    kids.push(el("h3", null, "Destinations with content (passive sensor)"),
      table(["Destination", "Server names", "Flows", "Sent", "Received", "Ports", "Sources"],
        ot.top.slice(0, 50).map((x) => [el("span", null, el("code", null, x.address), x.names.length ? el("div", { class: "muted small" }, x.names.join(", ")) : null),
          x.server_names.join(", ") || "—", x.flows, bytes(x.bytes_out), bytes(x.bytes_in), x.port_count, x.sources.join(", ")]),
        "The sensor saw no flow with content.", [2, 3, 4, 5]));
  }
  if (r.outside_scope && r.outside_scope.length) {
    kids.push(el("h3", null, "Destinations outside the scope, and the rule that allowed them"),
      table(["Destination", "Bucket", "Rule", "Flows", "Sources"], r.outside_scope.map((x) =>
        [el("span", null, el("code", null, x.address), x.names.length ? el("div", { class: "muted small" }, x.names.join(", ")) : null),
          x.bucket, x.rule, x.flows, x.sources.join(", ")]), "", [3]));
  }
  const la = r.learned_addresses;
  if (la && la.total) {
    kids.push(el("h3", null, `Learned addresses (${la.total}, ${la.shared} shared)`),
      table(["Address", "Learned for", "Also answered for", "Set", ""], la.addresses.slice(0, 30).map((a) =>
        [el("code", null, a.address), a.learned_for.join(", "), a.also_answered_for.join(", ") || "—", a.learned_into.join(", "),
          a.shared ? chip("shared", "warn") : ""]), ""));
  }
  kids.push(el("h3", null, "Policy"), kv([["Approved policy hash", el("code", null, r.policy.policy_hash || "never approved")]]),
    table(["When", "Who", "Policy hash", "Kind"], (r.policy.changes || []).map((c) => [when(c.at), c.by, el("code", null, (c.policy_hash || "").slice(0, 23) + "…"), c.kind]), "The policy was never approved."));
  return section("summary", "Summary", kids);
}

function renderLedger() {
  const l = S.data.report.findings_ledger || [];
  return section("ledger", "Findings ledger",
    el("p", { class: "muted small" }, "Techniques that were refused, degraded or run on the exception lane, as agent-smith stated them. Decide whether any needs a re-run with a wider policy."),
    l.length ? el("ul", { class: "ledger" }, l.map((e) => el("li", null, ledgerEntry(e)))) : el("p", { class: "empty" }, "No ledger entries."));
}
function ledgerEntry(e) {
  if (!e || typeof e !== "object" || Array.isArray(e)) return el("pre", null, typeof e === "string" ? e : JSON.stringify(e, null, 2));
  return kv(Object.entries(e).map(([k, v]) => [k.replace(/_/g, " "), typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)]));
}

// -- flagged items ---------------------------------------------------------------------------------
function flagsByGroup() {
  const out = new Map(GROUPS.map(([k]) => [k, []]));
  for (const f of S.data.report.flags) out.get(category(f, S.recs.get(f.seq))).push(f);
  return out;
}
function visible(f) {
  const dec = (S.draft.decisions[f.id] || {}).decision;
  if (S.filter === "undecided") return !dec;
  if (S.filter === "accept" || S.filter === "escalate") return dec === S.filter;
  return true;
}

function renderFlags() {
  const flags = S.data.report.flags;
  const p = decided();
  const wrap = section("flags", "Flagged items");
  if (!flags.length) {
    wrap.append(el("p", { class: "empty" }, "Nothing was flagged."));
    return wrap;
  }
  wrap.append(el("div", { class: "progress", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": p.total, "aria-valuenow": p.done,
    "aria-label": "Decided items" }, el("span", { style: null })));
  wrap.querySelector(".progress > span").style.width = (p.total ? (100 * p.done / p.total) : 100) + "%";
  const filters = el("div", { class: "filters", role: "group", "aria-label": "Show" },
    [["undecided", "Undecided"], ["all", "All"], ["accept", "Accepted"], ["escalate", "Escalated"]].map(([k, label]) =>
      el("button", { class: "btn small", type: "button", "aria-pressed": S.filter === k ? "true" : "false",
        onclick: () => { S.filter = k; rerenderFlags(); } }, label)));
  wrap.append(filters, el("div", { class: "work" }, el("div", { class: "list", id: "flaglist" }, renderList()), el("article", { class: "detail", id: "detail", "aria-live": "polite" })));
  wrap.append(el("p", { class: "hint" }, "Keys: ", el("kbd", null, "j"), " next, ", el("kbd", null, "k"), " previous, ",
    el("kbd", null, "a"), " accept, ", el("kbd", null, "e"), " escalate, ", el("kbd", null, "n"), " note."));
  return wrap;
}

function renderList() {
  const groups = flagsByGroup();
  const kids = [];
  S.order = [];
  for (const [key, label] of GROUPS) {
    const all = groups.get(key);
    const shown = all.filter(visible);
    if (!shown.length) continue;
    const undecided = all.filter((f) => !(S.draft.decisions[f.id] || {}).decision);
    const head = el("div", { class: "group-head" }, el("span", null, label, " ", el("span", { class: "count" }, `${shown.length} of ${all.length}`)),
      !S.data.signoff && undecided.length > 1 ? el("button", { class: "btn small", type: "button", "aria-expanded": S.bulkOpen === key ? "true" : "false",
        onclick: () => { S.bulkOpen = S.bulkOpen === key ? null : key; rerenderFlags(); } }, "Accept all undecided…") : null);
    const g = el("div", { class: "group" }, head);
    if (S.bulkOpen === key) g.append(bulkForm(key, undecided));
    for (const f of shown) {
      S.order.push(f.id);
      const dec = (S.draft.decisions[f.id] || {}).decision;
      g.append(el("button", { class: "item", type: "button", "data-id": f.id, "aria-current": S.selected === f.id ? "true" : "false",
        onclick: () => select(f.id) },
        el("span", { class: "dot " + (dec || ""), title: dec || "undecided" }),
        el("span", { class: "text" }, f.summary, el("span", { class: "muted" }, "  ·  " + when(f.ts)))));
    }
    kids.push(g);
  }
  if (!kids.length) kids.push(el("p", { class: "empty", style: null }, S.filter === "undecided" ? "Every item is decided." : "No items match."));
  return kids;
}

function bulkForm(key, undecided) {
  const note = el("input", { type: "text", "aria-label": "Note for every item in this group", placeholder: "Note for all " + undecided.length + " items (required)" });
  const go = el("button", { class: "btn small accept", type: "button", onclick: () => {
    if (!note.value.trim()) { note.focus(); toast("A bulk decision needs a note"); return; }
    for (const f of undecided) S.draft.decisions[f.id] = { decision: "accept", note: note.value.trim() };
    S.bulkOpen = null; scheduleSave(); rerenderFlags(); renderChips(); rerenderSignoff();
  } }, `Accept ${undecided.length}`);
  return el("div", { class: "bulk" }, note, el("div", { class: "row" }, go,
    el("button", { class: "btn small", type: "button", onclick: () => { S.bulkOpen = null; rerenderFlags(); } }, "Cancel")));
}

function rerenderFlags() {
  const old = $("flags");
  if (!old) return;
  old.replaceWith(renderFlags());
  if (S.selected && !S.order.includes(S.selected)) S.selected = S.order[0] || null;
  showDetail();
}

function selectInitial() {
  if (S.order.length) select(S.order[0]); else { S.selected = null; showDetail(); }
}

function select(id) {
  S.selected = id;
  for (const b of document.querySelectorAll(".item")) b.setAttribute("aria-current", b.dataset.id === id ? "true" : "false");
  showDetail();
}

function callIds(c) { return Array.isArray(c) ? c : (c ? [c] : []); }

function span(c) { return `${when(c.start)} → ${c.end ? when(c.end) : "running"}`; }

function sourceRows(rec) {
  const src = rec.source;
  if (!src) return [];
  const who = [src.container, src.role, src.address, src.tool].filter(Boolean).join(" · ");
  const rows = [["Source", who || "unknown"]];
  const ids = callIds(src.call_id);
  if (ids.length) {
    rows.push(["Tool call", el("div", null, ids.map((id) => {
      const c = S.data.calls[id];
      return el("div", null, el("code", null, id), c ? ` ${c.tool} · ${span(c)}` : "",
        src.match ? el("span", { class: "muted" }, `  (${src.match} match)`) : "");
    }))]);
  } else if (rec.type !== "gap" && rec.type !== "signal") {
    const own = Object.entries(S.data.calls).filter(([, c]) => c.container && (c.container === src.container || c.container === src.address));
    const list = own.slice(0, 6).map(([id, c]) => `${id} ${c.tool} ${span(c)}`).join("; ");
    rows.push(["Tool call", el("div", null, el("span", { class: "warn" }, "No tool call explains this."),
      own.length ? el("div", { class: "muted small" }, "Calls in this container: " + list) : null)]);
  }
  return rows;
}

function destRows(rec) {
  const rows = [];
  if (rec.dest) {
    const dst = rec.dest, port = dst.port ? ":" + dst.port : "", sni = dst.server_name || rec.server_name;
    rows.push(["Destination", el("div", null, el("code", null, (dst.address || "") + port), dst.proto ? " " + dst.proto : "",
      (dst.names || []).length ? el("div", { class: "muted small" }, "DNS names: " + dst.names.join(", ")) : null,
      sni ? el("div", null, "Server name: ", el("code", null, sni)) : null)]);
  }
  if (rec.type === "dns") {
    rows.push(["Address", rec.address ? el("code", null, rec.address) : null], ["Names", rec.names ? rec.names.join(", ") : null],
      ["Name", rec.name ? el("code", null, rec.name) : null]);
  }
  return rows;
}

function tripRows(rec) {
  const t = S.data.report.trips.find((x) => x.seq === rec.seq) || {};
  const ms = rec.time_to_stop_ms;
  const b = rec.bytes_before_stop;
  return [["Time to stop", ms === null || ms === undefined ? "n/a" : `${Math.round(ms)} ms`],
    ["Bytes before stop", b ? `sent ${bytes(b.sent)}, received ${bytes(b.received)}` : "not known at the trip"],
    ["Operator's decision", t.decision ? `${t.decision} by ${t.decided_by || "?"}` : el("span", { class: "warn" }, "undecided at the seal")]];
}

const KIND_ROWS = {
  trip: tripRows,
  traffic: (r) => [["Bytes", r.bytes_out === undefined ? null : `sent ${bytes(r.bytes_out)}, received ${bytes(r.bytes_in)}`],
    ["Protocol", r.app_proto], ["Ended", r.end ? when(r.end) : null]],
  signal: (r) => [["Signal", `${r.name}: ${r.level}`], ["Detail", r.detail], ["Value", r.value]],
  gap: (r) => [["Gap", r.reason || (r.gap ? `${when(r.gap.from)} → ${when(r.gap.to)}` : "")], ["Observer", r.kind]],
  control: (r) => [["What", r.action], ["By", r.by], ["Tool", r.tool], ["Call", r.call_id]],
  alert: (r) => [["Signature", r.signature ? r.signature.signature : ""]],
  exception: (r) => {
    const lane = (S.data.report.exception_lane || { runs: [] }).runs.find((x) => x.xid === r.xid) || {};
    const seen = Object.entries(lane.seen || {}).map(([a, s]) => `${a}: ${s.flows} flows, ${bytes(s.bytes)}, ports ${s.ports.slice(0, 8).join(", ")}`);
    return [["Technique", r.technique], ["Targets", (r.targets || []).join(", ")], ["Lane run", r.xid],
      ["Until", lane.end ? when(lane.end) : "still running at the seal"],
      ["Captured on the host", seen.length ? el("div", null, seen.map((s) => el("div", null, s))) : "nothing captured"]];
  },
};

function describe(rec) {
  return kv([["Time", when(rec.ts)], ...sourceRows(rec), ...destRows(rec),
    ["Rule", rec.rule], ["Check", rec.check], ["Verdict", rec.verdict], ["Bucket", rec.bucket], ["Action", rec.action],
    ["Detected by", rec.detected_by], ["Tripped by", rec.tripped_by],
    ...(KIND_ROWS[rec.type] ? KIND_ROWS[rec.type](rec) : []), ["Re-judged", rec.rejudged]]);
}

function showDetail() {
  const box = $("detail");
  if (!box) return;
  const id = S.selected;
  const f = S.data.report.flags.find((x) => x.id === id);
  if (!f) { box.replaceChildren(el("p", { class: "empty" }, S.order.length ? "Select an item." : "Nothing to show.")); return; }
  const rec = S.recs.get(f.seq) || { type: f.type, ts: f.ts, seq: f.seq };
  const cur = S.draft.decisions[f.id] || { decision: null, note: "" };
  const locked = !!S.data.signoff;
  const note = el("textarea", { id: "note", "aria-label": "Note", placeholder: "Why you accept or escalate this item", disabled: locked });
  note.value = cur.note || "";
  note.addEventListener("input", () => setDecision(f.id, (S.draft.decisions[f.id] || {}).decision || null, note.value, false));
  const pressed = (k) => (cur.decision === k ? "true" : "false");
  const nearby = el("div");
  box.replaceChildren(
    el("h3", null, f.summary),
    el("div", { class: "row small" }, chip(f.type), chip("record " + f.seq), chip(f.id)),
    describe(rec),
    el("details", null, el("summary", null, "The record"), el("pre", null, JSON.stringify(rec, null, 2))),
    el("details", { ontoggle: (ev) => { if (ev.target.open && !nearby.childNodes.length) loadNearby(f.seq, nearby); } },
      el("summary", null, "Records around this one"), nearby),
    el("div", { class: "decide" },
      el("div", { class: "row" },
        el("button", { class: "btn accept", type: "button", "aria-pressed": pressed("accept"), disabled: locked, onclick: () => decide(f.id, "accept") }, "Accept"),
        el("button", { class: "btn escalate", type: "button", "aria-pressed": pressed("escalate"), disabled: locked, onclick: () => decide(f.id, "escalate") }, "Escalate"),
        el("span", { class: "muted small", id: "savestate" }, saveText())),
      el("label", { for: "note" }, "Note"), note,
      el("div", { class: "row", style: null },
        el("button", { class: "btn small", type: "button", onclick: () => step(-1) }, "Previous"),
        el("button", { class: "btn small", type: "button", onclick: () => step(1) }, "Next"))));
}

async function loadNearby(seq, box) {
  box.replaceChildren(el("p", { class: "muted small" }, "Loading…"));
  const seqs = []; for (let i = Math.max(0, seq - 8); i <= seq + 8; i++) seqs.push(i);
  try {
    const j = await (await api(`/v1/review/${encodeURIComponent(RUN)}/records?seq=${seqs.join(",")}&limit=50`)).json();
    box.replaceChildren(table(["#", "Time", "Record", "Detail"], j.records.map((r) => [
      r.seq === seq ? el("strong", null, r.seq) : r.seq, when(r.ts), [r.type, r.kind || r.action || ""].filter(Boolean).join(" "),
      el("details", null, el("summary", null, shortOf(r)), el("pre", null, JSON.stringify(r, null, 2)))]), "No records."));
  } catch (e) { box.replaceChildren(el("p", { class: "error" }, e.message)); }
}
function shortOf(r) {
  const d = r.dest || {}, s = r.source || {};
  const parts = [s.container || s.address, d.address ? "→ " + d.address + (d.port ? ":" + d.port : "") : "", r.name || "", r.rule || r.reason || ""];
  return parts.filter(Boolean).join(" ").slice(0, 120) || "record";
}

function step(n) {
  if (!S.order.length) return;
  const i = Math.max(0, S.order.indexOf(S.selected));
  const next = S.order[Math.min(S.order.length - 1, Math.max(0, i + n))];
  select(next);
  const b = document.querySelector(`.item[data-id="${CSS.escape(next)}"]`);
  if (b) b.scrollIntoView({ block: "nearest" });
}

function decide(id, dec) {
  const cur = S.draft.decisions[id] || {};
  setDecision(id, cur.decision === dec ? null : dec, cur.note || "", true);
}

function setDecision(id, dec, note, rerender) {
  if (S.data.signoff) return;
  if (!dec && !note) delete S.draft.decisions[id]; else S.draft.decisions[id] = { decision: dec, note };
  scheduleSave();
  if (rerender) {
    const wasUndecidedFilter = S.filter === "undecided" && dec;
    const i = S.order.indexOf(id);
    rerenderFlags();
    if (wasUndecidedFilter) { S.selected = S.order[Math.min(i, S.order.length - 1)] || null; showDetail(); }
    renderChips(); rerenderSignoff();
  }
}

// -- the draft ---------------------------------------------------------------------------------------
function saveText() { return S.saving ? "Saving…" : (S.saveTimer ? "Unsaved changes" : (S.data.signoff ? "Signed off: decisions are final" : "Draft saved")); }
function updateSaveState() { const s = $("savestate"); if (s) s.textContent = saveText(); }
function scheduleSave() {
  clearTimeout(S.saveTimer);
  S.saveTimer = setTimeout(saveNow, 700);
  updateSaveState();
}
async function saveNow() {
  S.saveTimer = null; S.saving = true; updateSaveState();
  const decisions = Object.keys(Object.fromEntries(S.data.report.flags.map((f) => [f.id, 1]))).map((id) => {
    const d = S.draft.decisions[id] || {};
    return { flag_id: id, decision: d.decision || null, note: d.note || "" };
  });
  try {
    await api(`/v1/review/${encodeURIComponent(RUN)}/draft`, { method: "PUT", body: JSON.stringify({ reviewer: S.draft.reviewer, decisions }) });
  } catch (e) { toast("Saving the draft failed: " + e.message); }
  S.saving = false; updateSaveState();
}

// -- sign-off ----------------------------------------------------------------------------------------
function renderSignoff() {
  const d = S.data, p = decided();
  if (d.signoff) {
    const so = d.signoff;
    return section("signoff", "Sign-off", el("div", { class: "banner " + (so.verdict === "incident_suspected" ? "bad" : "ok") },
      el("strong", null, so.verdict === "incident_suspected" ? "Incident suspected" : "No out-of-policy traffic observed"),
      `Signed by ${so.reviewer} at ${when(so.signed_at)}. `,
      d.verification.signoff === "verified" ? "The signed sign-off verifies." : el("span", { class: "bad" }, "The sign-off does not verify.")),
      so.comment ? kv([["Comment", so.comment]]) : null,
      kv([["Decisions", `${so.decisions.filter((x) => x.decision === "accept").length} accepted, ${so.decisions.filter((x) => x.decision === "escalate").length} escalated`],
        ["Manifest", el("code", null, so.manifest_sha256)]]));
  }
  const reviewer = el("input", { type: "text", id: "reviewer", autocomplete: "name", required: true });
  reviewer.value = S.draft.reviewer || "";
  reviewer.addEventListener("input", () => { S.draft.reviewer = reviewer.value; scheduleSave(); });
  const verdict = p.escalated ? "incident_suspected" : "no_out_of_policy_traffic_observed";
  const radios = el("fieldset", null, el("legend", null, "Verdict"),
    el("label", { class: "radio" }, el("input", { type: "radio", name: "verdict", value: "no_out_of_policy_traffic_observed",
      checked: verdict === "no_out_of_policy_traffic_observed", disabled: p.escalated > 0 }),
      el("span", null, "No out-of-policy traffic observed", p.escalated ? el("span", { class: "muted small" }, ` (not possible: ${plural(p.escalated, "item")} escalated)`) : null)),
    el("label", { class: "radio" }, el("input", { type: "radio", name: "verdict", value: "incident_suspected", checked: verdict === "incident_suspected" }),
      el("span", null, "Incident suspected")));
  const comment = el("textarea", { id: "comment" });
  const pass = el("input", { type: "password", id: "passphrase", autocomplete: "off", spellcheck: "false" });
  const err = el("p", { class: "error", role: "alert" });
  const ready = p.done === p.total;
  const btn = el("button", { class: "btn primary", type: "button", disabled: !ready, onclick: async () => {
    err.textContent = "";
    if (!reviewer.value.trim()) { err.textContent = "Your name is required."; reviewer.focus(); return; }
    if (!pass.value) { err.textContent = "The operator passphrase is required."; pass.focus(); return; }
    btn.disabled = true;
    if (S.saveTimer) { clearTimeout(S.saveTimer); await saveNow(); }
    const decisions = d.report.flags.map((f) => ({ flag_id: f.id, decision: S.draft.decisions[f.id].decision, note: S.draft.decisions[f.id].note || "" }));
    const v = radios.querySelector("input[name=verdict]:checked").value;
    try {
      await api(`/v1/review/${encodeURIComponent(RUN)}/signoff`, { method: "POST",
        body: JSON.stringify({ passphrase: pass.value, reviewer: reviewer.value.trim(), verdict: v, comment: comment.value, decisions }) });
      pass.value = "";
      toast("Signed off");
      await load();
    } catch (e) { err.textContent = e.message; btn.disabled = false; pass.value = ""; }
  } }, "Sign off");
  return section("signoff", "Sign-off",
    el("p", { class: "muted small" }, "The sign-off is a separate signed file that names this report's manifest. It is final, and it needs the operator passphrase."),
    ready ? null : el("div", { class: "banner warn" }, el("strong", null, `${p.total - p.done} of ${p.total} items still need a decision`), "Every flagged item needs one before you can sign off."),
    el("label", { for: "reviewer" }, "Your name"), reviewer, radios,
    el("label", { for: "comment" }, "Comment"), comment,
    el("label", { for: "passphrase" }, "Operator passphrase"), pass, err, el("div", { class: "row" }, btn));
}
function rerenderSignoff() { const old = $("signoff"); if (old && !S.data.signoff) old.replaceWith(renderSignoff()); }

// -- export ------------------------------------------------------------------------------------------
function renderExport() {
  const go = (records) => async () => {
    try {
      const blob = await (await api(`/v1/review/${encodeURIComponent(RUN)}/bundle?records=${records}`)).blob();
      const a = el("a", { href: URL.createObjectURL(blob), download: `trainman-${RUN}-bundle${records ? "-with-records" : ""}.zip` });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    } catch (e) { toast("Export failed: " + e.message); }
  };
  return section("export", "Export",
    el("p", { class: "muted small" }, "The evidence bundle holds the report, its signed manifest, the sign-off when there is one, and the install's public key. ",
      "Verify it offline with ", el("code", null, "trainman verify"), ". Keep your own copy of the public key: one shipped inside a bundle proves nothing on its own."),
    el("div", { class: "row" }, el("button", { class: "btn", type: "button", onclick: go(false) }, "Download the bundle"),
      el("button", { class: "btn", type: "button", onclick: go(true) }, "Download with the records")),
    kv([["Manifest SHA-256", el("code", null, S.data.seal.manifest_sha256)], ["Records", S.data.seal.record_count],
      ["Chain head", el("code", null, S.data.seal.chain_head)], ["Sealed", `${when(S.data.seal.at)} (${S.data.seal.reason})`]]));
}

// -- keys ----------------------------------------------------------------------------------------------
document.addEventListener("keydown", (ev) => {
  if (!S.data || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const tag = (ev.target.tagName || "").toLowerCase();
  if (tag === "input" || tag === "textarea") {
    if (ev.key === "Escape") { ev.target.blur(); }
    return;
  }
  if (ev.key === "j") { step(1); ev.preventDefault(); }
  else if (ev.key === "k") { step(-1); ev.preventDefault(); }
  else if (ev.key === "a" && S.selected) { decide(S.selected, "accept"); ev.preventDefault(); }
  else if (ev.key === "e" && S.selected) { decide(S.selected, "escalate"); ev.preventDefault(); }
  else if (ev.key === "n" && $("note")) { $("note").focus(); ev.preventDefault(); }
});

window.addEventListener("beforeunload", (ev) => { if (S.saveTimer) { saveNow(); ev.preventDefault(); } });
document.addEventListener("DOMContentLoaded", load);
