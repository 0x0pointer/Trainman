"""Who may do what (design: FR-31, FR-39; 'The approver must be a person').

* A service token lets agent-smith read status, register containers, report tool calls
  and ask for a seal. It cannot approve anything.
* The operator passphrase is the only key to approving or widening a policy, reopening a
  tripped breaker, stopping a run as an incident and signing off. Only its argon2id hash
  is stored, in Trainman's own volume, and it can only be set from the command line on
  the host. There is no API to set it, so no process that holds the token can.
"""
from __future__ import annotations

import collections
import hmac
import os
import secrets
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSPHRASE = 12
LOCK_AFTER = 5            # failures within the window before attempts are refused
LOCK_WINDOW = 300.0       # seconds
LOCK_BASE = 60.0          # first lock-out; doubles with each further failure


class AuthError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _write_secret(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


class Auth:
    def __init__(self, secrets_dir: Path, clock=time.monotonic):
        self.dir = Path(secrets_dir)
        self.token_path = self.dir / "service.token"
        self.hash_path = self.dir / "passphrase.argon2"
        self.hasher = PasswordHasher()           # argon2id
        self.clock = clock
        self._failures: collections.deque = collections.deque()
        self._locked_until = 0.0
        if not self.token_path.exists():
            _write_secret(self.token_path, secrets.token_urlsafe(32).encode())
        self.token = self.token_path.read_text().strip()

    # -- service token ---------------------------------------------------------------
    def check_token(self, presented: str | None) -> bool:
        return bool(presented) and hmac.compare_digest(presented.encode(), self.token.encode())

    # -- operator passphrase -----------------------------------------------------------
    def passphrase_set(self) -> bool:
        return self.hash_path.exists()

    def set_passphrase(self, passphrase: str) -> None:
        if len(passphrase) < MIN_PASSPHRASE:
            raise AuthError(400, f"the passphrase needs at least {MIN_PASSPHRASE} characters")
        _write_secret(self.hash_path, self.hasher.hash(passphrase).encode())

    def check_passphrase(self, passphrase: str | None) -> None:
        if not self.passphrase_set():
            raise AuthError(409, "no operator passphrase is set; run 'trainman passphrase set' on the host")
        now = self.clock()
        if now < self._locked_until:
            raise AuthError(429, f"too many wrong passphrases; try again in {int(self._locked_until - now) + 1}s")
        try:
            ok = bool(passphrase) and self.hasher.verify(self.hash_path.read_text().strip(), passphrase)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            ok = False
        if ok:
            self._failures.clear()
            return
        self._failures.append(now)
        while self._failures and now - self._failures[0] > LOCK_WINDOW:
            self._failures.popleft()
        if len(self._failures) >= LOCK_AFTER:
            self._locked_until = now + LOCK_BASE * 2 ** (len(self._failures) - LOCK_AFTER)
        raise AuthError(403, "wrong operator passphrase")
