"""The review of a sealed run (design: 'Reviewer workflow', FR-21, FR-23).

The review page reads the sealed report, drills down into the records behind each flag,
keeps the reviewer's decisions as a draft, and ends in the signed sign-off. Nothing here
changes the sealed report or the records: the draft is a working file, and the sign-off is
the separate signed document that names the manifest hash.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import zipfile
from pathlib import Path

from trainman.recorder.chain import read_records
from trainman.report import keys
from trainman.report.builder import _masked
from trainman.report.manifest import verify_bundle
from trainman.review.links import DEFAULT_TTL, ReviewLinks
from trainman.review.signoff import DECISIONS

MAX_FLAG_RECORDS = 5000
MAX_PAGE = 500
BUNDLE_README = """Trainman evidence bundle for run {run_id}

Verify it offline with the install's public key (included as trainman-install.pub; keep
your own copy from the install, because a key shipped inside a bundle proves nothing on
its own):

    trainman verify . --pubkey trainman-install.pub{records}

'verified' means these files are the report Trainman sealed{and_records}. It proves
nothing beyond what Trainman could see.
"""


class ReviewError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class ReviewMixin:
    """Mixed into Service; uses its runs, key, clock and passphrase check."""

    @property
    def review_links(self) -> ReviewLinks:
        links = getattr(self, "_review_links", None)
        if links is None:
            links = self._review_links = ReviewLinks(self.state / "secrets" / "review-links.json",
                                                     clock=lambda: self.clock().timestamp())
        return links

    def _sealed(self, run_id: str):
        run = self._run(run_id)
        if not run.sealed or not (run.dir / "report" / "report.json").exists():
            raise ReviewError(409, "the run is not sealed yet; there is nothing to review")
        return run

    def review_link(self, run_id: str, ttl: int = DEFAULT_TTL) -> dict:
        self._sealed(run_id)
        token, expires = self.review_links.mint(run_id, ttl)
        return {"path": f"/review/{run_id}#t={token}",
                "expires": dt.datetime.fromtimestamp(expires, dt.timezone.utc).isoformat(timespec="seconds")}

    # -- reading -----------------------------------------------------------------------
    def review_data(self, run_id: str) -> dict:
        run = self._sealed(run_id)
        out = run.dir / "report"
        report = json.loads((out / "report.json").read_text())
        signoff = json.loads((out / "signoff.json").read_text()) if (out / "signoff.json").exists() else None
        verification = verify_bundle(out, keys.public_pem(self.key.public_key()), records=run.recorder.path,
                                     expected_manifest_sha256=run.meta["seal"]["manifest_sha256"]).to_dict()
        seqs = {f["seq"] for f in report.get("flags", [])}
        flag_records = [_masked(r) for r in read_records(run.recorder.path) if r.get("seq") in seqs]
        return {
            "run_id": run_id, "status": run.meta["status"], "seal": run.meta["seal"], "report": report,
            "draft": self._draft(run), "signoff": signoff, "verification": verification,
            "calls": run.meta.get("calls", {}),
            "sources": {ip: {k: s.get(k) for k in ("name", "role", "tool", "since", "until")}
                        for ip, s in run.meta.get("sources", {}).items()},
            "flag_records": flag_records[:MAX_FLAG_RECORDS],
        }

    def review_records(self, run_id: str, *, seqs: list[int] | None = None, rtype: str | None = None,
                       kind: str | None = None, address: str | None = None, offset: int = 0,
                       limit: int = 100) -> dict:
        run = self._sealed(run_id)
        limit = max(1, min(limit, MAX_PAGE))
        wanted = set(seqs or [])
        hits = []
        for r in read_records(run.recorder.path):
            if wanted and r.get("seq") not in wanted:
                continue
            if rtype and r.get("type") != rtype:
                continue
            if kind and r.get("kind") != kind:
                continue
            if address and address not in ((r.get("dest") or {}).get("address"), (r.get("source") or {}).get("address")):
                continue
            hits.append(r)
        return {"total": len(hits), "offset": offset, "records": [_masked(r) for r in hits[offset:offset + limit]]}

    # -- the draft ---------------------------------------------------------------------
    @staticmethod
    def _draft_path(run) -> Path:
        return run.dir / "review.json"

    def _draft(self, run) -> dict:
        p = self._draft_path(run)
        try:
            return json.loads(p.read_text())
        except (OSError, ValueError):
            return {"reviewer": "", "decisions": {}, "updated": None}

    def save_draft(self, run_id: str, reviewer: str, decisions: list[dict]) -> dict:
        run = self._sealed(run_id)
        if (run.dir / "report" / "signoff.json").exists():
            raise ReviewError(409, "the run is signed off; its decisions are final")
        flags = {f["id"] for f in json.loads((run.dir / "report" / "report.json").read_text()).get("flags", [])}
        draft = self._draft(run)
        for d in decisions:
            fid = str(d.get("flag_id", ""))
            if fid not in flags:
                raise ReviewError(400, f"unknown flag {fid[:40]!r}")
            dec = d.get("decision")
            if dec is not None and dec not in DECISIONS:
                raise ReviewError(400, f"decision must be one of {DECISIONS} or empty")
            note = str(d.get("note") or "")[:2000]
            if dec is None and not note:
                draft["decisions"].pop(fid, None)
            else:
                draft["decisions"][fid] = {"decision": dec, "note": note}
        draft["reviewer"] = str(reviewer or draft.get("reviewer") or "")[:200]
        draft["updated"] = self.clock().astimezone(dt.timezone.utc).isoformat(timespec="seconds")
        tmp = self._draft_path(run).with_suffix(".tmp")
        tmp.write_text(json.dumps(draft, indent=2, sort_keys=True))
        os.replace(tmp, self._draft_path(run))
        return draft

    # -- export --------------------------------------------------------------------------
    def bundle(self, run_id: str, *, with_records: bool) -> Path:
        """A zip of the evidence bundle: report, manifest, sign-off when there is one, the
        install's public key, and the record stream when asked for."""
        run = self._sealed(run_id)
        out = run.dir / "report"
        path = out / ("bundle-with-records.zip" if with_records else "bundle.zip")
        tmp = path.with_suffix(".tmp")
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for name in ("report.html", "report.json", "manifest.json", "signoff.json"):
                if (out / name).exists():
                    z.write(out / name, name)
            z.writestr("trainman-install.pub", keys.public_pem(self.key.public_key()))
            if with_records:
                z.write(run.recorder.path, "records.jsonl")
            z.writestr("README.txt", BUNDLE_README.format(
                run_id=run_id, records=" --records records.jsonl" if with_records else "",
                and_records=" and that the records behind it are unchanged" if with_records else ""))
        os.replace(tmp, path)
        return path
