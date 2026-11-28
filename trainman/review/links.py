"""Review links: short-lived capabilities to open one run's review page.

A browser cannot present the service token, and the review page must not hold it: the
token can register containers and seal runs. agent-smith (or ``trainman review-link`` on
the host) mints a link instead. It is good for one run, for a limited time, and only for
reading the review and saving draft decisions. Signing off still needs the passphrase.

Only a hash of each link is stored, in Trainman's secrets directory. The link travels in
the URL fragment, so it never reaches a server log or a Referer header.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

DEFAULT_TTL = 8 * 3600
MAX_TTL = 7 * 24 * 3600
MAX_LINKS = 500


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class ReviewLinks:
    def __init__(self, path: Path, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(data))
        os.replace(tmp, self.path)

    def mint(self, run_id: str, ttl: int = DEFAULT_TTL) -> tuple[str, float]:
        ttl = max(60, min(int(ttl), MAX_TTL))
        now = self.clock()
        data = {k: v for k, v in self._load().items() if v.get("expires", 0) > now}
        if len(data) >= MAX_LINKS:
            for k in sorted(data, key=lambda k: data[k]["expires"])[: len(data) - MAX_LINKS + 1]:
                del data[k]
        token = secrets.token_urlsafe(32)
        expires = now + ttl
        data[_digest(token)] = {"run_id": run_id, "expires": expires}
        self._save(data)
        return token, expires

    def check(self, token: str | None, run_id: str) -> bool:
        if not token or len(token) > 200:
            return False
        entry = self._load().get(_digest(token))
        if not isinstance(entry, dict):
            return False
        return hmac.compare_digest(str(entry.get("run_id", "")), run_id) and entry.get("expires", 0) > self.clock()

    def revoke_run(self, run_id: str) -> None:
        with contextlib.suppress(OSError):
            data = {k: v for k, v in self._load().items() if v.get("run_id") != run_id}
            self._save(data)
