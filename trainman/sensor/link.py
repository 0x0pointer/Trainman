"""The control daemon's side of the sensor: say what to watch, read what was seen.

Both halves share one volume and nothing else. The control daemon writes
``want/<run_id>.json`` and reads ``status.json`` and ``runs/<run_id>/eve-<epoch>.json``.
Suricata starts a new output file every ``ROTATE_SECONDS``; a file that is older than the
newest is complete, so once read it is deleted. Only the newest file is read up to its last
complete line.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import time
from pathlib import Path

from .config import SensorSpec

STALE = 3.0                         # seconds without a supervisor heartbeat: the sensor is down
READ_LIMIT = 8 << 20                # bytes per run per call; the rest is read on the next tick
_EVE = re.compile(r"^eve-(\d{1,12})\.json$")
OUTPUT_FILES = re.compile(r"^(eve-\d{1,12}\.json|suricata\.yaml|suricata\.log)$")


class SensorLink:
    def __init__(self, root: Path, clock=time.time):
        self.root = Path(root)
        self.clock = clock

    # -- what to watch -------------------------------------------------------------------
    def watch(self, run_id: str, bridge: str, subnets: list[str]) -> None:
        spec = SensorSpec.from_dict({"run_id": run_id, "bridge": bridge, "subnets": subnets})
        want = self.root / "want"
        want.mkdir(parents=True, exist_ok=True)
        tmp = want / f".{run_id}.tmp"
        tmp.write_text(json.dumps(spec.to_dict()))
        os.replace(tmp, want / f"{run_id}.json")

    def watch_host(self, capture_id: str, interface: str, targets: list[str]) -> None:
        """An exception-lane capture: a host interface, filtered to the declared targets."""
        spec = SensorSpec.from_dict({"run_id": capture_id, "bridge": interface, "kind": "host", "targets": targets})
        want = self.root / "want"
        want.mkdir(parents=True, exist_ok=True)
        tmp = want / f".{capture_id}.tmp"
        tmp.write_text(json.dumps(spec.to_dict()))
        os.replace(tmp, want / f"{capture_id}.json")

    def unwatch(self, run_id: str) -> None:
        with contextlib.suppress(FileNotFoundError):
            (self.root / "want" / f"{run_id}.json").unlink()

    # -- health ----------------------------------------------------------------------------
    def status(self) -> dict | None:
        try:
            doc = json.loads((self.root / "status.json").read_text())
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) else None

    def capture(self, run_id: str) -> tuple[bool, str]:
        """(capturing, why not). Capturing means the supervisor is alive and this run's
        Suricata has started its engine."""
        doc = self.status()
        if doc is None:
            return False, "the sensor has not started"
        if self.clock() - float(doc.get("ts", 0)) > STALE:
            return False, "the sensor's heartbeat stopped"
        cap = (doc.get("captures") or {}).get(run_id)
        if not isinstance(cap, dict):
            return False, "the sensor is not watching this run yet"
        if cap.get("state") != "running":
            return False, f"capture {cap.get('state')}: {cap.get('error') or 'no error given'}"[:200]
        return True, ""

    def capture_since(self, run_id: str) -> float | None:
        """When the run's current Suricata process was started, by the supervisor's clock."""
        cap = ((self.status() or {}).get("captures") or {}).get(run_id)
        since = cap.get("since") if isinstance(cap, dict) else None
        return float(since) if isinstance(since, (int, float)) else None

    # -- output ----------------------------------------------------------------------------
    def eve_files(self, run_id: str) -> list[Path]:
        d = self.root / "runs" / run_id
        if not d.is_dir():
            return []
        files = [(int(m.group(1)), p) for p in d.iterdir() if (m := _EVE.match(p.name))]
        return [p for _, p in sorted(files)]

    def read(self, run_id: str, pos: dict | None) -> tuple[list[bytes], dict]:
        """New complete lines since ``pos`` ({file, offset}), and the new position.
        Complete files before the newest are deleted once read."""
        pos = dict(pos or {"file": None, "offset": 0})
        lines: list[bytes] = []
        budget = READ_LIMIT
        files = self.eve_files(run_id)
        for i, path in enumerate(files):
            if pos["file"] is not None and _key(path.name) < _key(pos["file"]):
                with contextlib.suppress(OSError):
                    path.unlink()                   # read before a restart of this daemon
                continue
            newest = i == len(files) - 1
            offset = pos["offset"] if path.name == pos["file"] else 0
            try:
                with open(path, "rb") as fh:
                    fh.seek(offset)
                    data = fh.read(budget)
            except OSError:
                continue
            end = offset + len(data)
            complete = len(data) < budget and not newest
            if not complete:
                cut = data.rfind(b"\n") + 1
                data, end = data[:cut], offset + cut
            lines += data.splitlines()
            budget -= len(data)
            if complete:
                with contextlib.suppress(OSError):
                    path.unlink()
                pos = {"file": path.name, "offset": 0, "done": True}
                continue
            pos = {"file": path.name, "offset": end}
            break
        return lines, pos

    def remove_run(self, run_id: str) -> None:
        """Delete what the sensor wrote for a run that has been detached."""
        d = self.root / "runs" / run_id
        if not d.is_dir():
            return
        for p in d.iterdir():
            if OUTPUT_FILES.match(p.name):
                with contextlib.suppress(OSError):
                    p.unlink()
        with contextlib.suppress(OSError):
            d.rmdir()


def _key(name: str) -> int:
    m = _EVE.match(name or "")
    return int(m.group(1)) if m else -1
