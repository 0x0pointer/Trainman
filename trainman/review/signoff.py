"""The sign-off record (design: 'Sign-off record').

A separate signed file that names the manifest hash. The sealed report never changes;
review decisions live here. Trainman signs it after checking the operator passphrase.
"""
from __future__ import annotations

from trainman.recorder.chain import now_iso
from trainman.report.manifest import SIGNOFF_SCHEMA, sign_document

VERDICTS = ("no_out_of_policy_traffic_observed", "incident_suspected")
DECISIONS = ("accept", "escalate")


class SignoffError(ValueError):
    pass


def build_signoff(key, *, run_id: str, manifest_sha256: str, reviewer: str, verdict: str, comment: str,
                  decisions: list[dict], flag_ids: set[str]) -> dict:
    if verdict not in VERDICTS:
        raise SignoffError(f"verdict must be one of {VERDICTS}")
    if not reviewer.strip():
        raise SignoffError("reviewer is required")
    seen: dict[str, dict] = {}
    for d in decisions:
        fid, dec = str(d.get("flag_id", "")), d.get("decision")
        if fid not in flag_ids:
            raise SignoffError(f"unknown flag {fid!r}")
        if dec not in DECISIONS:
            raise SignoffError(f"decision for {fid} must be one of {DECISIONS}")
        seen[fid] = {"flag_id": fid, "decision": dec, "note": str(d.get("note", ""))[:2000]}
    missing = sorted(flag_ids - set(seen))
    if missing:
        raise SignoffError(f"every flagged item needs a decision; missing: {', '.join(missing[:10])}")
    if verdict == "no_out_of_policy_traffic_observed" and any(d["decision"] == "escalate" for d in seen.values()):
        raise SignoffError("an escalated item contradicts 'no out-of-policy traffic observed'")
    return sign_document(key, {
        "schema": SIGNOFF_SCHEMA,
        "run_id": run_id,
        "manifest_sha256": manifest_sha256,
        "verdict": verdict,
        "reviewer": reviewer.strip()[:200],
        "comment": comment[:4000],
        "decisions": [seen[k] for k in sorted(seen)],
        "signed_at": now_iso(),
    })
