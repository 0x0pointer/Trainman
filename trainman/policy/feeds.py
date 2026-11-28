"""Deny-list feed sync (FR-05, FR-27): optional, run by the operator, never by a run.

Trainman needs no internet to run. Deny lists are files in its state volume,
``feeds/<name>.txt`` and ``geo/<CC>.txt``, one network per line. ``trainman feeds sync``
fills them from the sources the operator lists in ``feeds/sources.yaml``:

    feeds:
      spamhaus-drop: https://www.spamhaus.org/drop/drop_v4.json
    geo:
      CN: https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone

The URLs are the operator's choice; check them against the provider's terms. Sources are
fetched over HTTPS only, capped in size, and parsed strictly: each list is written
atomically with its source, time and hash, and a list that parses to nothing is refused,
so a broken download never empties a deny list.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import urllib.request
from pathlib import Path

import yaml

MAX_BYTES = 20 << 20
TIMEOUT = 30
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
KINDS = ("feeds", "geo")


class FeedError(ValueError):
    pass


def parse_feed(text: str) -> list[str]:
    """Networks from a plain list, a Spamhaus text list ('1.2.3.0/24 ; SBL1') or JSON lines
    with a 'cidr' field. Comments and anything that is not a network are skipped."""
    nets = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("{"):
            try:
                cidr = json.loads(line).get("cidr")
            except (ValueError, AttributeError):
                continue
            line = cidr if isinstance(cidr, str) else ""
        token = line.split(";")[0].split("#")[0].split()[0] if line.split() else ""
        try:
            nets.append(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            continue
    return list(dict.fromkeys(nets))


def _fetch(url: str, opener) -> str:
    if not url.startswith("https://"):
        raise FeedError("sources are fetched over HTTPS only")
    req = urllib.request.Request(url, headers={"User-Agent": "trainman-feed-sync"})
    with opener(req, timeout=TIMEOUT) as resp:
        data = resp.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise FeedError(f"larger than {MAX_BYTES >> 20} MB")
    return data.decode("utf-8", "replace")


def write_list(path: Path, nets: list[str], source: str) -> str:
    body = "\n".join(nets) + "\n"
    digest = hashlib.sha256(body.encode()).hexdigest()
    head = (f"# source: {source}\n# fetched: {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}\n"
            f"# entries: {len(nets)}\n# sha256: {digest}\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(head + body)
    os.replace(tmp, path)
    return digest


def sync(state: Path, opener=urllib.request.urlopen) -> list[dict]:
    """Fetch every listed source. One failure does not stop the others; it keeps the old list."""
    cfg_path = Path(state) / "feeds" / "sources.yaml"
    if not cfg_path.exists():
        raise FeedError(f"no sources listed; write {cfg_path} first")
    cfg = yaml.safe_load(cfg_path.read_text()) or {}
    results = []
    for kind in KINDS:
        for name, url in (cfg.get(kind) or {}).items():
            out = {"list": f"{kind}/{name}", "source": url}
            try:
                if not isinstance(name, str) or not NAME_RE.match(name) or not isinstance(url, str):
                    raise FeedError("bad name or source")
                nets = parse_feed(_fetch(url, opener))
                if not nets:
                    raise FeedError("no network found in the download; the old list is kept")
                out.update(ok=True, entries=len(nets),
                           sha256=write_list(Path(state) / kind / f"{name}.txt", nets, url))
            except (OSError, FeedError) as exc:
                out.update(ok=False, error=f"{type(exc).__name__}: {exc}"[:300])
            results.append(out)
    return results


def list_info(path: Path) -> dict:
    """The header facts of an installed list, for the report."""
    info = {"entries": None, "sha256": None, "fetched": None, "source": None}
    try:
        with open(path) as fh:
            for line in fh:
                if not line.startswith("#"):
                    break
                key, _, value = line[1:].strip().partition(": ")
                if key in info:
                    info[key] = value
    except OSError:
        return info
    if info["sha256"] is None:
        info["sha256"] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return info
