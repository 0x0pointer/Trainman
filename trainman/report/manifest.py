"""Signed manifest of a sealed scan, and verification of an exported bundle.

The manifest fixes the policy hash, the record chain head and the hash and size of every
file. ``trainman verify`` checks a bundle offline against the install's public key
(FR-36): the signature, every listed file present in the bundle, and the record chain
when the records are available.
"""
from __future__ import annotations

import dataclasses as dc
import hashlib
import json
from pathlib import Path

from trainman.recorder.chain import canonical, verify_chain

from . import keys

MANIFEST_SCHEMA = "trainman.manifest/1"
SIGNOFF_SCHEMA = "trainman.signoff/1"


def file_digest(path: Path) -> dict:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
            size += len(chunk)
    return {"sha256": h.hexdigest(), "size": size}


def build_manifest(*, key, run_id: str, engagement: str, profile: str, policy_hash: str | None,
                   chain_head: str, record_count: int, seal_reason: str, sealed_at: str,
                   image_digest: str, files: dict[str, Path], records: Path | None) -> dict:
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "run_id": run_id,
        "engagement": engagement,
        "profile": profile,
        "policy_hash": policy_hash,
        "chain_head": chain_head,
        "record_count": record_count,
        "seal_reason": seal_reason,
        "sealed_at": sealed_at,
        "image_digest": image_digest,
        "files": {name: file_digest(p) for name, p in sorted(files.items())},
        "key_id": keys.key_id(key.public_key()),
    }
    if records is not None:
        manifest["files"]["records.jsonl"] = {**file_digest(records), "location": "record volume"}
    manifest["signature"] = keys.sign(key, canonical(manifest))
    return manifest


def manifest_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sign_document(key, doc: dict) -> dict:
    doc = {k: v for k, v in doc.items() if k != "signature"}
    doc["key_id"] = keys.key_id(key.public_key())
    doc["signature"] = keys.sign(key, canonical(doc))
    return doc


def check_signature(pub, doc: dict) -> bool:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return "signature" in doc and keys.verify(pub, canonical(body), doc["signature"])


@dc.dataclass
class Verification:
    status: str                      # verified | mismatch
    problems: list[str]
    manifest_sha256: str | None = None
    signoff: str | None = None       # none | verified | mismatch

    def to_dict(self) -> dict:
        return dc.asdict(self)


def verify_bundle(bundle: Path, pubkey_pem: bytes, records: Path | None = None,
                  expected_manifest_sha256: str | None = None) -> Verification:
    """Verify an exported bundle. ``records`` points at the record stream when available;
    ``expected_manifest_sha256`` is the hash Trainman holds, when it is running."""
    bundle = Path(bundle)
    problems: list[str] = []
    mpath = bundle / "manifest.json"
    if not mpath.exists():
        return Verification("mismatch", ["manifest.json is missing"])
    msha = manifest_sha256(mpath)
    try:
        manifest = json.loads(mpath.read_bytes())
    except ValueError:
        return Verification("mismatch", ["manifest.json is not JSON"], msha)
    pub = keys.load_public(pubkey_pem)
    if manifest.get("schema") != MANIFEST_SCHEMA:
        problems.append("unknown manifest schema")
    if not check_signature(pub, manifest):
        problems.append("manifest signature does not verify with this install's key")
    if expected_manifest_sha256 and expected_manifest_sha256 != msha:
        problems.append("manifest differs from the copy Trainman holds")
    for name, meta in (manifest.get("files") or {}).items():
        if meta.get("location") == "record volume":
            if records is not None:
                if file_digest(records) != {"sha256": meta["sha256"], "size": meta["size"]}:
                    problems.append("records.jsonl differs from the sealed record stream")
                chain = verify_chain(records)
                if not chain.ok:
                    problems.append(f"record chain broken: {chain.error}")
                elif chain.head != manifest.get("chain_head") or chain.count != manifest.get("record_count"):
                    problems.append("record chain head or count differs from the manifest")
            continue
        path = bundle / name
        if not path.exists():
            problems.append(f"{name} is missing")
        elif file_digest(path) != {"sha256": meta.get("sha256"), "size": meta.get("size")}:
            problems.append(f"{name} has changed since the seal")
    signoff_status = "none"
    spath = bundle / "signoff.json"
    if spath.exists():
        try:
            signoff = json.loads(spath.read_bytes())
        except ValueError:
            signoff = {}
        ok = (signoff.get("schema") == SIGNOFF_SCHEMA and check_signature(pub, signoff)
              and signoff.get("manifest_sha256") == msha)
        signoff_status = "verified" if ok else "mismatch"
        if not ok:
            problems.append("signoff.json does not verify or names another manifest")
    return Verification("verified" if not problems else "mismatch", problems, msha, signoff_status)
