"""Build the sealed scan report (design: 'Scan report'), as JSON and as one HTML page.

The report is built from Trainman's own records only. agent-smith's tool calls appear as
agent-smith's statements, never as Trainman's evidence. Nothing here can carry a body:
Observe records addresses, ports, names, sizes and timing. URLs, should a record ever
hold one, have their query strings masked.
"""
from __future__ import annotations

import collections
import html
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

REPORT_SCHEMA = "trainman.report/1"
LEARNED_LIMIT = 1000
LEARNED_NOTE = ("addresses the DNS forwarder wrote into the run's allow sets. Each stays allowed until the run "
                "ends. A listed name teaches the forwarder its own addresses and those of every name below it. "
                "A shared address lets the run reach any other host on it; the kernel sees only addresses, so "
                "the passive sensor checks the server name of each connection to such an address")
NOT_CONTAINED = (
    "the client's connection to its model",
    "techniques on the exception lane (host network)",
    "traffic inside pivot tunnels",
    "the first packets of a violation, before the breaker closed",
)
FLAG_TYPES = {"violation", "trip", "gap", "signal", "callback"}


def mask_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[unparseable url]"
    query = "&".join(f"{kv.split('=', 1)[0]}=***" for kv in parts.query.split("&") if kv) if parts.query else ""
    netloc = parts.hostname or ""
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _masked(obj):
    if isinstance(obj, dict):
        return {k: (mask_url(v) if k == "url" and isinstance(v, str) else _masked(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_masked(v) for v in obj]
    return obj


def _is_flag(r: dict) -> bool:
    # A gap is one item: the record that opens it. The record that closes it ('observer
    # back') carries the period, but needs no decision of its own.
    if r["type"] == "gap" and r.get("action"):
        return False
    return r["type"] in FLAG_TYPES or bool(r.get("flag"))


def _where(r: dict) -> str:
    dest = r.get("dest") or {}
    where = dest.get("address") or ", ".join(dest.get("names") or []) or ""
    return where + (f":{dest['port']}" if dest.get("port") and where else "")


def _sum_hit(r: dict) -> str:
    return f"{r['type']}: {_where(r)} - {r.get('rule')}" if _where(r) else f"{r['type']}: {r.get('rule')}"


def _sum_gap(r: dict) -> str:
    return f"unobserved ({r.get('kind') or 'watcher'}): {r.get('reason') or (r.get('gap') or {}).get('reason') or ''}"


def _sum_dns(r: dict) -> str:
    if r.get("kind") == "shared_address":
        return f"shared address {r.get('address')}: {', '.join(r.get('names') or [])}"
    return f"dns {r.get('kind')}: {r.get('name') or _where(r)} - {r.get('rule')}"


def _sum_traffic(r: dict) -> str:
    name = (r.get("dest") or {}).get("server_name") or r.get("server_name")
    src = r.get("source") or {}
    return (f"{r.get('kind')}: {src.get('container') or src.get('address')} to {_where(r)}"
            f"{f' ({name})' if name else ''} - {r.get('rule')}")


def _sum_control(r: dict) -> str:
    if r.get("action") == "call_not_rerun":
        return f"tool call {r.get('call_id')} ({r.get('tool')}) was interrupted and not run again"
    if r.get("action") in ("monitor_mode", "policy_widened"):
        return r.get("rule") or r["action"]
    return f"{r.get('action')}: {r.get('rule') or r.get('reason') or ''}".rstrip(": ")


_SUMMARIES = {
    "violation": _sum_hit, "trip": _sum_hit, "gap": _sum_gap, "dns": _sum_dns, "traffic": _sum_traffic,
    "control": _sum_control,
    "exception": lambda r: f"exception lane: {r.get('technique')} against {', '.join(r.get('targets') or [])}",
    "callback": lambda r: f"callback from {(r.get('source') or {}).get('address')} - {r.get('rule')}",
    "signal": lambda r: f"{r.get('level')} on {r.get('name')}: {r.get('detail')}",
    "flow": lambda r: f"{r.get('bucket')}: {_where(r)} - {r.get('rule')}",
    "alert": lambda r: f"sensor alert to {_where(r)}: {(r.get('signature') or {}).get('signature')}",
}


def _flag_summary(r: dict) -> str:
    fn = _SUMMARIES.get(r["type"])
    return fn(r) if fn else f"{r['type']}: {r.get('reason') or r.get('rule') or ''}"


def observed_traffic(traffic: list[dict], limit: int = 200) -> dict:
    """The sensor's flow summaries, per destination: what carried content, and how much."""
    per: dict[str, dict] = {}
    for r in traffic:
        if r.get("kind") != "summary":
            continue
        d = r.get("dest") or {}
        e = per.setdefault(d.get("address"), {"address": d.get("address"), "flows": 0, "bytes_out": 0, "bytes_in": 0,
                                              "names": set(), "server_names": set(), "sources": set(), "ports": set(),
                                              "unexplained": 0, "inbound_flows": 0})
        e["flows"] += r.get("flows", 0)
        if r.get("direction") == "in":
            e["inbound_flows"] += r.get("flows", 0)
        e["bytes_out"] += r.get("bytes_out", 0)
        e["bytes_in"] += r.get("bytes_in", 0)
        e["names"].update(d.get("names") or [])
        e["server_names"].update(d.get("server_names") or [])
        src = r.get("source") or {}
        e["sources"].add(src.get("container") or src.get("address"))
        e["ports"].update(r.get("ports") or [])
        e["unexplained"] += r.get("unexplained", 0)
    rows = sorted(per.values(), key=lambda e: (-e["bytes_out"], -e["flows"]))
    out = [{**e, "names": sorted(e["names"])[:8], "server_names": sorted(e["server_names"])[:8],
            "sources": sorted(x for x in e["sources"] if x)[:8], "port_count": len(e["ports"]),
            "ports": sorted(e["ports"])[:16]} for e in rows[:limit]]
    return {"destinations": len(rows), "flows": sum(e["flows"] for e in rows),
            "bytes_out": sum(e["bytes_out"] for e in rows), "bytes_in": sum(e["bytes_in"] for e in rows),
            "top": out, "truncated": len(rows) > limit}


EVIDENCE_LEVEL = ("addresses, ports, names, sizes and timing; no request or response bodies. What agent-smith's "
                  "own artefacts hold about a request is agent-smith's statement, not Trainman's evidence")


def sources_summary(meta: dict, traffic: list[dict]) -> list[dict]:
    """Per source: what each registered container sent, as the sensor saw it."""
    per: dict[str, dict] = {}
    for ip, s in (meta.get("sources") or {}).items():
        per[ip] = {"address": ip, "container": s.get("name") or None, "role": s.get("role"), "flows": 0,
                   "bytes_out": 0, "bytes_in": 0, "destinations": set(), "unexplained": 0}
    for r in traffic:
        if r.get("kind") != "summary" or r.get("direction") != "out":
            continue
        src = r.get("source") or {}
        e = per.setdefault(src.get("address"), {"address": src.get("address"), "container": src.get("container"),
                                                 "role": src.get("role"), "flows": 0, "bytes_out": 0, "bytes_in": 0,
                                                 "destinations": set(), "unexplained": 0})
        e["flows"] += r.get("flows", 0)
        e["bytes_out"] += r.get("bytes_out", 0)
        e["bytes_in"] += r.get("bytes_in", 0)
        e["destinations"].add((r.get("dest") or {}).get("address"))
        e["unexplained"] += r.get("unexplained", 0)
    rows = [{**e, "destinations": len(e["destinations"])} for e in per.values()]
    return sorted(rows, key=lambda e: (-e["bytes_out"], -e["flows"], e["address"] or ""))


def outside_scope(traffic: list[dict], flows: list[dict]) -> list[dict]:
    """Every destination outside the scope that traffic reached, with the rule that allowed
    it (design: 'Traffic summary')."""
    per: dict[tuple, dict] = {}

    def add(address, bucket, rule, names, source, n):
        e = per.setdefault((address, bucket), {"address": address, "bucket": bucket, "rule": rule, "names": set(),
                                               "sources": set(), "flows": 0})
        e["names"].update(names or [])
        e["sources"].add(source)
        e["flows"] += n

    for r in traffic:
        if r.get("kind") == "summary" and r.get("direction") == "out" and r.get("bucket") not in (None, "in_scope"):
            src = r.get("source") or {}
            add((r.get("dest") or {}).get("address"), r["bucket"], r.get("rule"), (r.get("dest") or {}).get("names"),
                src.get("container") or src.get("address"), r.get("flows", 0))
    for r in flows:
        if r.get("bucket") not in (None, "in_scope"):
            src = r.get("source") or {}
            add((r.get("dest") or {}).get("address"), r["bucket"], r.get("rule"), (r.get("dest") or {}).get("names"),
                src.get("container") or src.get("address"), 1)
    rows = [{**e, "names": sorted(e["names"])[:8], "sources": sorted(x for x in e["sources"] if x)[:8]}
            for e in per.values()]
    return sorted(rows, key=lambda e: (e["bucket"], -e["flows"]))


def exception_lane(records: list[dict]) -> dict:
    """Every run on the exception lane, with what the host capture saw, and every refusal."""
    runs: dict[str, dict] = {}
    refused = []
    for r in records:
        if r.get("kind") == "refused":
            refused.append({k: r.get(k) for k in ("ts", "technique", "targets", "call_id", "reason")})
        elif r.get("kind") == "start":
            runs[r["xid"]] = {"xid": r["xid"], "technique": r.get("technique"), "targets": r.get("targets"),
                              "call_id": r.get("call_id"), "start": r.get("ts"), "end": None, "seen": {}}
        elif r.get("kind") == "end" and r.get("xid") in runs:
            runs[r["xid"]].update(end=r.get("end"), seen=r.get("seen") or {})
    return {"runs": list(runs.values()), "refused": refused}


def capture_coverage(meta: dict, sensor: bool) -> tuple[dict | None, str]:
    if not sensor:
        return None, ("not measured: no passive sensor was installed; violations are judged in the kernel per new "
                      "flow and do not depend on capture")
    cap = meta.get("capture") or {}
    packets, drops = cap.get("packets", 0), cap.get("drops", 0)
    restarts = max(cap.get("restarts", 0), len(cap.get("starts", [])) - 1)
    loss = {"packets": packets, "drops": drops, "percent": round(100.0 * drops / packets, 4) if packets else 0.0,
            "restarts": restarts}
    return loss, ("the sensor's kernel counters for the packets that can carry content (TCP data, SYN-ACK, "
                  "FIN-ACK, UDP with a payload); bare scan probes are counted in the kernel instead")


def _ip_key(address: str):
    ip = ipaddress.ip_address(address)
    return ip.version, int(ip)


def learned_addresses(dns_records: list[dict]) -> dict:
    """Every learned address with the names that taught it, built from the answer records.
    An address is listed when at least one answer for it was learned into an allow set."""
    shared = {r.get("address") for r in dns_records if r.get("kind") == "shared_address"}
    table: dict[str, dict] = {}
    for r in dns_records:
        if r.get("kind") != "answer":
            continue
        try:
            addr = str(ipaddress.ip_address(r.get("answer") or ""))
        except ValueError:
            continue
        question = r.get("question") or r["name"]
        e = table.setdefault(addr, {"learned_for": set(), "other": set(), "via": set(), "into": set(),
                                    "first": r.get("ts"), "last": r.get("ts"), "answers": 0})
        e["answers"] += 1
        e["last"] = r.get("ts")
        if r.get("learned_into"):
            e["learned_for"].add(question)
            e["into"].add(r["learned_into"])
        else:
            e["other"].add(question)
        if r.get("question"):
            e["via"].add(r["name"])
    rows = [{"address": a, "learned_for": sorted(e["learned_for"]),
             "also_answered_for": sorted(e["other"] - e["learned_for"]), "via": sorted(e["via"]),
             "learned_into": sorted(e["into"]), "first_seen": e["first"], "last_seen": e["last"],
             "answers": e["answers"], "shared": a in shared}
            for a, e in table.items() if e["learned_for"]]
    rows.sort(key=lambda x: (not x["shared"], _ip_key(x["address"])))
    return {"total": len(rows), "shared": sum(1 for x in rows if x["shared"]),
            "truncated": len(rows) > LEARNED_LIMIT, "addresses": rows[:LEARNED_LIMIT], "note": LEARNED_NOTE}


def build_report(*, meta: dict, records: list[dict], counters: dict, seal_reason: str, sealed_at: str,
                 image_digest: str, chain_head: str, record_count: int, sensor: bool = False) -> tuple[dict, str]:
    by_type = collections.defaultdict(list)
    for r in records:
        by_type[r["type"]].append(r)
    flags = [
        {"id": f"f-{r['seq']}", "seq": r["seq"], "type": r["type"], "ts": r.get("ts"), "summary": _flag_summary(r)}
        for r in records if _is_flag(r)
    ]
    chatter = collections.Counter()
    for r in by_type["flow"]:
        if r.get("bucket") == "chatter":
            chatter[", ".join(r["dest"].get("names") or []) or r["dest"].get("address")] += 1
    queries = [r for r in by_type["dns"] if r.get("kind") == "query"]
    out_of_policy_names = sorted({r["name"] for r in queries if r.get("verdict") not in (None, "allow")})
    explained = [r for r in by_type["flow"] if (r.get("source") or {}).get("match")]
    unexplained = [r for r in by_type["flow"] if not (r.get("source") or {}).get("match") and r.get("bucket") != "chatter"]
    calls = meta.get("calls", {})
    flow_counts = {k[2:]: v.get("packets", 0) for k, v in counters.items() if k.startswith("n_")}
    gaps = meta.get("gaps", [])
    capture_loss, capture_note = capture_coverage(meta, sensor)
    sensed = [r for r in by_type["traffic"] if r.get("kind") == "summary" and r.get("direction") == "out"]
    sensed_unexplained = [r for r in by_type["traffic"] if r.get("kind") == "unexplained"]
    if sensor:
        recon_note = ("flows that carried content were seen by the passive sensor and matched to tool calls; "
                      "scan probes without content are counted in the kernel, not matched one by one")
    else:
        recon_note = ("in-policy flows are counted in the kernel, not recorded one by one; "
                      "flow-level reconciliation needs the passive sensor")

    report = {
        "schema": REPORT_SCHEMA,
        "header": {
            "run_id": meta["run_id"], "engagement": meta.get("engagement"), "target": meta.get("target"),
            "start": meta.get("created"), "end": sealed_at, "start_path": meta.get("start_path"),
            "client": meta.get("client"), "model": meta.get("model"), "image_digest": image_digest,
        },
        "coverage": {
            "profile": "observe",
            "periods": meta.get("periods", []),
            "networks_watched": [meta.get("bridge")],
            "unobserved_periods": gaps,
            "sensor": "on" if sensor else "absent",
            "evidence_level": EVIDENCE_LEVEL,
            "capture_loss": capture_loss,
            "capture_loss_note": capture_note,
            "deny_lists_missing": meta.get("deny_missing", []),
            "deny_lists": meta.get("deny_lists", {}),
            "not_contained": list(NOT_CONTAINED),
            "complete": not gaps and not by_type["gap"],
        },
        "policy": {
            "policy_hash": meta.get("policy_hash"), "approved": meta.get("policy"),
            "changes": meta.get("approvals", []),
        },
        "traffic_summary": {
            "new_flows_by_bucket": flow_counts,
            "counting_note": "counted in the kernel as connection-opening packets: a flow's first packet, "
                             "plus any retransmission sent before the first reply",
            "violation_bytes": {"sent": counters.get("vb_out", {}).get("bytes"),
                                "received": counters.get("vb_in", {}).get("bytes")},
            "blocked_packets_while_closed": counters.get("blk", {}).get("packets", meta.get("blocked", 0)),
            "dns_queries": len(queries), "dns_out_of_policy_names": out_of_policy_names[:500],
            "chatter_by_host": dict(chatter.most_common()),
        },
        "learned_addresses": learned_addresses(by_type["dns"]),
        "observed_traffic": observed_traffic(by_type["traffic"]) if sensor else None,
        "exception_lane": exception_lane(by_type["exception"]),
        "sources_summary": sources_summary(meta, by_type["traffic"]),
        "outside_scope": outside_scope(by_type["traffic"], by_type["flow"]),
        "violations": [_masked(r) for r in by_type["violation"]],
        "trips": [
            {**_masked(r), "decision": next((t.get("decision") for t in meta.get("trips", []) if t["seq"] == r["seq"]), None),
             "decided_by": next((t.get("decided_by") for t in meta.get("trips", []) if t["seq"] == r["seq"]), None)}
            for r in by_type["trip"]
        ],
        "interrupted_calls": [{"call_id": c, **calls.get(c, {})} for c in meta.get("interrupted", [])],
        "flags": flags,
        "reconciliation": {
            "tool_calls": len(calls), "recorded_flows_explained": len(explained),
            "unexplained_flows": [_masked(r) for r in unexplained + sensed_unexplained],
            "sensor_flows": sum(r.get("flows", 0) for r in sensed),
            "sensor_flows_unexplained": sum(r.get("unexplained", 0) for r in sensed),
            "note": recon_note,
        },
        "findings_ledger": [r.get("detail") for r in by_type["statement"] if r.get("kind") == "ledger"],
        "integrity": {"record_count": record_count, "chain_head": chain_head, "seal_reason": seal_reason,
                      "sealed_at": sealed_at},
    }
    return report, render_html(report)


# -- HTML ---------------------------------------------------------------------------------

# The NullPointer palette, as agent-smith's dashboard and the review page use it. Dark on
# screen; printed, it turns light, since a browser leaves dark backgrounds out by default.
_CSS = """
:root{color-scheme:dark;--bg:#13112e;--panel:#191735;--fg:#e8e6f0;--bright:#fff;--muted:#9b98b8;--dim:#8683ad;
--line:rgba(123,120,255,.14);--line-strong:rgba(123,120,255,.28);--green:#5bf29b;--purple:#7b78ff;
--ok:#5bf29b;--warn:#ffab70;--bad:#ff8587;--code:#cfcdf0;
--font:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 var(--font);-webkit-font-smoothing:antialiased}
main{max-width:1080px;margin:0 auto;padding:28px 24px 64px}a{color:var(--purple)}
.brand{display:flex;align-items:center;gap:10px;padding-bottom:18px;margin-bottom:22px;border-bottom:1px solid var(--line)}
.brand svg{width:34px;height:34px;flex:none}.brand b{display:block;color:var(--bright);font-size:16px;letter-spacing:-.01em}
.brand small{display:block;color:var(--green);font-size:11px;font-weight:600;letter-spacing:.12em;text-transform:uppercase}
h1,h2{color:var(--bright);font-weight:600;letter-spacing:-.005em}h1{font-size:24px;margin:0 0 4px}
h2{font-size:16px;margin:34px 0 10px;padding-top:16px;border-top:1px solid var(--line)}
.muted{color:var(--muted)}.bad{color:var(--bad)}.warn{color:var(--warn)}.ok{color:var(--ok)}
.lead{font-size:15px;margin:18px 0 0;padding:12px 16px;background:var(--panel);border:1px solid var(--line);
border-left:3px solid var(--ok);border-radius:10px}.lead:has(.warn){border-left-color:var(--warn)}.lead:has(.bad){border-left-color:var(--bad)}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font:700 11px/1.6 var(--mono);letter-spacing:.03em;color:var(--muted);
border:1px solid currentColor;background:color-mix(in srgb,currentColor 12%,transparent);margin-right:6px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font:600 11px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.05em;border-bottom-color:var(--line-strong)}
code{font:12.5px var(--mono);word-break:break-all;color:var(--code)}
.kv td:first-child{width:230px;color:var(--dim);font:600 11px/1.8 var(--mono);text-transform:uppercase;letter-spacing:.05em}
@media print{:root{color-scheme:light;--bg:#fff;--panel:#f6f6fb;--fg:#1a1840;--bright:#13112e;--muted:#55527a;--dim:#55527a;
--line:#e0dff0;--line-strong:#c4c2e2;--green:#0e8a4d;--purple:#4c48d6;--ok:#0e8a4d;--warn:#b45309;--bad:#c4161c;--code:#1a1840}
main{max-width:none;padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
"""
# The Trainman mark (the review page's logo), inline so the report stays one file.
try:
    _MARK = (Path(__file__).resolve().parent.parent / "review" / "ui" / "logo.svg").read_text(encoding="utf-8").strip()
except OSError:
    _MARK = ""


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def _kv(rows: list[tuple[str, object]]) -> str:
    return "<table class='kv'>" + "".join(f"<tr><td>{_e(k)}</td><td>{v}</td></tr>" for k, v in rows) + "</table>"


def _table(head: list[str], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f"<p class='muted'>{_e(empty)}</p>"
    th = "".join(f"<th>{_e(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>"


def _dest(d: dict | None) -> str:
    if not d:
        return ""
    names = ", ".join(d.get("names") or [])
    port = f":{d['port']}" if d.get("port") else ""
    return f"<code>{_e(d.get('address'))}{_e(port)}</code>" + (f"<br><span class='muted'>{_e(names)}</span>" if names else "")


def _capture_html(cov: dict) -> str:
    cl = cov.get("capture_loss")
    if not cl:
        return f"<p class='muted'>Capture loss: {_e(cov['capture_loss_note'])}.</p>"
    cls = "ok" if cl["drops"] == 0 else "warn"
    return (f"<p>Capture loss: <span class='{cls}'>{cl['percent']:.4f}%</span> ({_e(cl['drops'])} of "
            f"{_e(cl['packets'])} packets dropped; {_e(cl['restarts'])} sensor restart(s)).</p>"
            f"<p class='muted'>Counted over {_e(cov['capture_loss_note'])}.</p>")


def _mb(n: int) -> str:
    return f"{n / 1_000_000:.2f} MB" if n >= 100_000 else f"{n} B"


def _observed_html(ot: dict | None) -> list[str]:
    if ot is None:
        return []
    rows = [[f"<code>{_e(d['address'])}</code>"
             + (f"<br><span class='muted'>{_e(', '.join(d['names']))}</span>" if d["names"] else ""),
             _e(", ".join(d["server_names"])) or "<span class='muted'>none</span>",
             _e(d["flows"]), _e(_mb(d["bytes_out"])), _e(_mb(d["bytes_in"])), _e(d["port_count"]),
             _e(", ".join(d["sources"])),
             f"<span class='warn'>{_e(d['unexplained'])}</span>" if d["unexplained"] else "0"] for d in ot["top"]]
    lead = (f"{ot['flows']} flow(s) with content to {ot['destinations']} destination(s): "
            f"{_mb(ot['bytes_out'])} sent, {_mb(ot['bytes_in'])} received.")
    return ["<h2>Observed traffic</h2>", f"<p>{_e(lead)}</p>",
            _table(["Destination", "Server names", "Flows", "Sent", "Received", "Ports", "Sources", "Unexplained"],
                   rows, "The sensor saw no flow with content."),
            "<p class='muted'>Seen by the passive sensor: flows that carried content, summarised per source and "
            "destination. Scan probes without content are in the kernel counts above.</p>"
            + ("<p class='muted'>Only the destinations with the most traffic are listed.</p>" if ot["truncated"] else "")]


def _sources_html(sources: list[dict], outside: list[dict]) -> list[str]:
    out = []
    if sources:
        out += ["<h2>Per source</h2>", _table(
            ["Source", "Role", "Flows with content", "Sent", "Received", "Destinations", "Unexplained"],
            [[_e(s["container"] or s["address"]), _e(s["role"]), _e(s["flows"]), _e(_mb(s["bytes_out"])),
              _e(_mb(s["bytes_in"])), _e(s["destinations"]),
              f"<span class='warn'>{_e(s['unexplained'])}</span>" if s["unexplained"] else "0"] for s in sources],
            "No sources were registered.")]
    if outside:
        out += ["<h2>Destinations outside the scope</h2>", _table(
            ["Destination", "Allowed as", "Rule", "Flows", "Sources"],
            [[f"<code>{_e(x['address'])}</code>" + (f"<br><span class='muted'>{_e(', '.join(x['names']))}</span>"
                                                    if x["names"] else ""),
              _e(x["bucket"]), _e(x["rule"]), _e(x["flows"]), _e(", ".join(x["sources"]))] for x in outside], "")]
    return out


def _lane_html(lane: dict) -> list[str]:
    runs, refused = lane.get("runs") or [], lane.get("refused") or []
    if not runs and not refused:
        return []
    rows = [[_e(x["technique"]), _e(", ".join(x["targets"] or [])), _e(x["call_id"]),
             f"{_e(x['start'])} &rarr; {_e(x['end'])}",
             _e("; ".join(f"{a}: {s['flows']} flows, {s['bytes']} B, ports {', '.join(map(str, s['ports'][:8]))}"
                          for a, s in sorted(x["seen"].items())) or "nothing captured")] for x in runs]
    return ["<h2>Exception lane</h2>",
            "<p class='warn'>Run on the host network, outside the breaker: recorded, not contained.</p>",
            _table(["Technique", "Targets", "Call", "When", "Captured on the host interface"], rows, "No run."),
            _table(["Refused", "Targets", "Why"],
                   [[_e(x["technique"]), _e(", ".join(x["targets"] or [])), _e(x["reason"])] for x in refused], "")]


def _learned_html(la: dict | None) -> list[str]:
    if la is None:
        return []
    names = lambda xs: _e(", ".join(xs)) or "<span class='muted'>none</span>"  # noqa: E731
    rows = [[f"<code>{_e(a['address'])}</code>", names(a["learned_for"]),
             names(a["also_answered_for"]) + (f"<br><span class='muted'>via {_e(', '.join(a['via']))}</span>"
                                             if a["via"] else ""),
             _e(", ".join(a["learned_into"])), _e(a["first_seen"]),
             "<span class='warn'>shared</span>" if a["shared"] else ""] for a in la["addresses"]]
    shown = (f"<p class='muted'>Showing the first {len(la['addresses'])} of {la['total']}.</p>"
             if la["truncated"] else "")
    lead = f"{la['total']} learned address(es), {la['shared']} shared."
    return ["<h2>Learned addresses</h2>", f"<p>{_e(lead)}</p>",
            _table(["Address", "Learned for", "Also answered for", "Set", "First seen", ""], rows,
                   "No address was learned."),
            shown, f"<p class='muted'>{_e(LEARNED_NOTE)}.</p>"]


def _who(rec: dict) -> str:
    src = rec.get("source") or {}
    return _e(src.get("container") or src.get("address"))


def _stop(t: dict) -> tuple[str, str]:
    ms = t.get("time_to_stop_ms")
    b = t.get("bytes_before_stop")
    return (_e(f"{ms:.0f} ms" if isinstance(ms, (int, float)) else "n/a"),
            _e(f"sent {b['sent']}, received {b['received']}" if b else "n/a"))


def _trips_html(trips: list[dict], violations: list[dict]) -> list[str]:
    return [
        "<h2>Violations and trips</h2>",
        _table(["Time", "Source", "Destination", "Rule", "Time to stop", "Bytes before stop", "Decision"],
               [[_e(t.get("ts")), _who(t), _dest(t.get("dest")), _e(t.get("rule")), *_stop(t),
                 _e(t.get("decision") or "undecided")] for t in trips], "No trips."),
        _table(["Time", "Source", "Destination", "Rule", "Action"],
               [[_e(v.get("ts")), _who(v), _dest(v.get("dest")), _e(v.get("rule")), _e(v.get("action"))]
                for v in violations], "No violations."),
    ]


def _coverage_html(cov: dict) -> list[str]:
    missing = cov["deny_lists_missing"]
    return [
        "<h2>Coverage statement</h2>",
        f"<p><span class='chip'>profile: {_e(cov['profile'])}</span>"
        f"<span class='chip'>networks: {_e(', '.join(cov['networks_watched']))}</span></p>",
        _table(["Breaker", "From", "To", "Why"],
               [[_e(p["state"]), _e(p["from"]), _e(p["to"]), _e(p.get("reason"))] for p in cov["periods"]], "No periods."),
        _table(["Unobserved from", "To", "Why"],
               [[_e(g["from"]), _e(g["to"]), _e(g["reason"])] for g in cov["unobserved_periods"]],
               "No unobserved period."),
        _capture_html(cov),
        f"<p class='warn'>Deny lists named by the policy but not installed: {_e(', '.join(missing))}</p>" if missing else "",
        "<p>Not contained by this profile: " + "; ".join(_e(x) for x in cov["not_contained"]) + ".</p>",
        f"<p class='muted'>Evidence level: {_e(cov.get('evidence_level', ''))}.</p>",
        _table(["Deny list", "Entries", "Fetched", "SHA-256"],
               [[_e(k), _e(v.get("entries")), _e(v.get("fetched")), f"<code>{_e((v.get('sha256') or '')[:16])}…</code>"]
                for k, v in sorted((cov.get("deny_lists") or {}).items())], "No deny list was installed."),
    ]


def render_html(r: dict) -> str:
    h, cov, ts = r["header"], r["coverage"], r["traffic_summary"]
    trips, violations = r["trips"], r["violations"]
    if trips:
        verdict = f"<span class='bad'>The breaker tripped {len(trips)} time(s).</span>"
    elif violations:
        verdict = f"<span class='warn'>{len(violations)} violation(s) were flagged without a trip.</span>"
    else:
        verdict = "<span class='ok'>No out-of-policy flow was seen.</span>"
    completeness = ("<span class='ok'>The observer saw the whole run.</span>" if cov["complete"]
                    else "<span class='warn'>Parts of the run were not observed; see coverage.</span>")
    parts = [
        f"<header class='brand'>{_MARK}<span><b>Trainman</b><small>Scan traffic report</small></span></header>",
        f"<h1>Trainman scan report</h1><p class='muted'>{_e(h['engagement'])} &middot; run <code>{_e(h['run_id'])}</code></p>",
        f"<p class='lead'>{verdict} {completeness}</p>",
        "<h2>Header</h2>",
        _kv([("Target", _e(h["target"])), ("Start / end", f"{_e(h['start'])} &rarr; {_e(h['end'])}"),
             ("Start path", _e(h["start_path"])), ("Client / model", f"{_e(h['client'])} / {_e(h['model'])}"),
             ("Observer image", f"<code>{_e(h['image_digest'])}</code>")]),
        *_coverage_html(cov),
        *_trips_html(trips, violations),
        "<h2>Interrupted tool calls</h2>",
        _table(["Call", "Tool", "Start", "End"],
               [[f"<code>{_e(c['call_id'])}</code>", _e(c.get("tool")), _e(c.get("start")), _e(c.get("end"))]
                for c in r["interrupted_calls"]], "No tool call overlapped a closed breaker."),
        "<h2>Traffic summary</h2>",
        _table(["Bucket", "Connection-opening packets"],
               [[_e(k), _e(v)] for k, v in sorted(ts["new_flows_by_bucket"].items())],
               "No counters were read at the seal."),
        f"<p class='muted'>{_e(ts['counting_note'])}.</p>",
        _kv([("DNS queries", _e(ts["dns_queries"])),
             ("Names outside the policy", _e(", ".join(ts["dns_out_of_policy_names"][:50]) or "none")),
             ("Packets blocked while the breaker was closed", _e(ts["blocked_packets_while_closed"]))]),
        _table(["Known tool chatter", "Flows"], [[_e(k), _e(v)] for k, v in ts["chatter_by_host"].items()],
               "No known tool chatter."),
        *_learned_html(r.get("learned_addresses")),
        *_observed_html(r.get("observed_traffic")),
        *_sources_html(r.get("sources_summary") or [], r.get("outside_scope") or []),
        *_lane_html(r.get("exception_lane") or {}),
        "<h2>Flags</h2>",
        _table(["Id", "Time", "What"], [[f"<code>{_e(f['id'])}</code>", _e(f["ts"]), _e(f["summary"])] for f in r["flags"]],
               "Nothing needs judgement."),
        "<h2>Reconciliation</h2>",
        _kv([("Tool calls stated by agent-smith", _e(r["reconciliation"]["tool_calls"])),
             ("Recorded flows matched to a tool call", _e(r["reconciliation"]["recorded_flows_explained"])),
             ("Flows with content seen by the sensor", _e(r["reconciliation"].get("sensor_flows", 0))),
             ("Flows no tool call explains", _e(len(r["reconciliation"]["unexplained_flows"])))]),
        f"<p class='muted'>{_e(r['reconciliation']['note'])}</p>",
        "<h2>Findings ledger</h2>",
        _table(["Entry"], [[f"<code>{_e(x)}</code>"] for x in r["findings_ledger"]], "No ledger entries."),
        "<h2>Policy</h2>",
        _kv([("Approved policy hash", f"<code>{_e(r['policy']['policy_hash'])}</code>")]),
        _table(["When", "Who", "Policy hash", "Kind"],
               [[_e(c["at"]), _e(c["by"]), f"<code>{_e(c['policy_hash'])}</code>", _e(c["kind"])] for c in r["policy"]["changes"]],
               "The policy was never approved."),
        "<h2>Integrity</h2>",
        _kv([("Records", _e(r["integrity"]["record_count"])), ("Chain head", f"<code>{_e(r['integrity']['chain_head'])}</code>"),
             ("Seal reason", _e(r["integrity"]["seal_reason"])), ("Sealed at", _e(r["integrity"]["sealed_at"]))]),
        "<p class='muted'>Verify this report with <code>trainman verify &lt;bundle&gt; --pubkey &lt;install key&gt;</code>. "
        "Verification proves the report is the one Trainman sealed; it proves nothing beyond what Trainman could see.</p>",
    ]
    title = f"Trainman report {r['header']['run_id']}"
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{_e(title)}</title><style>{_CSS}</style></head><body><main>{''.join(parts)}</main></body></html>\n")


def strip_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text)
