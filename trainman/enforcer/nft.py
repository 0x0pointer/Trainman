"""Run nft. Scripts are passed on stdin; every change is one atomic transaction."""
from __future__ import annotations

import json
import subprocess

TABLE = ("inet", "trainman")


class NftError(RuntimeError):
    pass


class NftRunner:
    def __init__(self, binary: str = "nft"):
        self.binary = binary

    def run(self, script: str) -> None:
        proc = subprocess.run([self.binary, "-f", "-"], input=script, capture_output=True, text=True)
        if proc.returncode != 0:
            raise NftError(proc.stderr.strip() or f"nft exited {proc.returncode}")

    def _json(self, *args: str) -> list[dict]:
        proc = subprocess.run([self.binary, "-j", "list", *args], capture_output=True, text=True)
        if proc.returncode != 0:
            raise NftError(proc.stderr.strip())
        return json.loads(proc.stdout or "{}").get("nftables", [])

    def table_exists(self) -> bool:
        proc = subprocess.run([self.binary, "list", "table", *TABLE], capture_output=True, text=True)
        return proc.returncode == 0

    def set_names(self) -> set[str]:
        return {o["set"]["name"] for o in self._json("sets", "table", *TABLE) if "set" in o}

    def counters(self, prefix: str) -> dict[str, dict]:
        out = {}
        for o in self._json("counters", "table", *TABLE):
            c = o.get("counter")
            if c and c["name"].startswith(prefix):
                out[c["name"][len(prefix):]] = {"packets": c.get("packets", 0), "bytes": c.get("bytes", 0)}
        return out

    def table_objects(self) -> dict:
        """Sets, chains and counters of the table, and every map element with its jump target."""
        out: dict = {"sets": set(), "chains": set(), "counters": set(), "maps": {}}
        if not self.table_exists():
            return out
        for o in self._json("table", *TABLE):
            if "set" in o:
                out["sets"].add(o["set"]["name"])
            elif "chain" in o:
                out["chains"].add(o["chain"]["name"])
            elif "counter" in o:
                out["counters"].add(o["counter"]["name"])
            elif "map" in o:
                elems = {}
                for elem in o["map"].get("elem", []):
                    if isinstance(elem, list) and len(elem) == 2 and isinstance(elem[0], str):
                        elems[elem[0]] = (elem[1].get("jump") or {}).get("target")
                out["maps"][o["map"]["name"]] = elems
        return out

    def map_keys(self, name: str) -> set[str]:
        keys: set[str] = set()
        for o in self._json("map", *TABLE, name):
            for elem in (o.get("map") or {}).get("elem", []):
                key = elem[0] if isinstance(elem, list) else elem
                if isinstance(key, str):
                    keys.add(key)
        return keys
