"""Hash-chained JSONL record stream, one per run (design: 'Records and review').

Each line is one record with three fields added by the recorder:

  seq   -- 0, 1, 2, ...
  prev  -- the previous record's hash (64 zeros for the first)
  hash  -- sha256(prev || "\\n" || canonical JSON of the record without 'hash')

Changing, removing or reordering any record breaks every hash after it, so the chain
head in the signed manifest pins the whole stream.
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import hashlib
import json
import os
import threading
from pathlib import Path

GENESIS = "0" * 64


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def link(prev: str, record_without_hash: dict) -> str:
    return hashlib.sha256(prev.encode() + b"\n" + canonical(record_without_hash)).hexdigest()


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Recorder:
    """Appends records to a run's stream. Safe to reopen: it resumes from the last line."""

    def __init__(self, path: Path, *, engagement: str, session: str, profile: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.base = {"engagement": engagement, "session": session, "profile": profile}
        self._lock = threading.Lock()
        self.head, self.count = GENESIS, 0
        if self.path.exists():
            result = verify_chain(self.path)
            if not result.ok:
                raise RuntimeError(f"record stream {self.path} is broken: {result.error}")
            self.head, self.count = result.head, result.count
        self.sealed = False

    def append(self, record: dict) -> dict:
        with self._lock:
            if self.sealed:
                raise RuntimeError("the record stream is sealed")
            rec = {**self.base, **record}
            rec.setdefault("ts", now_iso())
            rec["seq"], rec["prev"] = self.count, self.head
            rec.pop("hash", None)
            rec["hash"] = link(self.head, rec)
            with open(self.path, "ab") as fh:
                fh.write(canonical(rec) + b"\n")
            self.head, self.count = rec["hash"], self.count + 1
            return rec

    def seal(self) -> tuple[str, int]:
        with self._lock:
            if self.path.exists():
                with open(self.path, "ab") as fh:
                    os.fsync(fh.fileno())
            self.sealed = True
            return self.head, self.count


@dc.dataclass
class ChainResult:
    ok: bool
    count: int
    head: str
    error: str | None = None


def verify_chain(path: Path) -> ChainResult:
    head, count = GENESIS, 0
    with open(path, "rb") as fh:
        for lineno, raw in enumerate(fh, start=1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                return ChainResult(False, count, head, f"line {lineno}: not JSON")
            if rec.get("seq") != count or rec.get("prev") != head:
                return ChainResult(False, count, head, f"line {lineno}: sequence or link broken")
            claimed = rec.pop("hash", None)
            if claimed != link(head, rec):
                return ChainResult(False, count, head, f"line {lineno}: hash does not match its content")
            head, count = claimed, count + 1
    return ChainResult(True, count, head)


def read_records(path: Path) -> list[dict]:
    if not Path(path).exists():
        return []
    with open(path, "rb") as fh:
        return [json.loads(line) for line in fh if line.strip()]
