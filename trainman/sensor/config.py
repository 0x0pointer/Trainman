"""One run's Suricata configuration and capture filter.

What the O3 spike measured on Docker Desktop (Suricata 7.0.10, Linux 6.12) shapes it:

* The sensor holds the capture capability only, so it cannot switch off NIC offloading.
  It therefore sees merged packets of up to 64 KB whose checksums are not filled in yet.
  Checksum checks are off and the packet size is 64 KB; with a capture filter, a smaller
  size truncates those packets and the TLS handshake can no longer be read.
* A scan opens one flow per probe. Logging every flow wrote 495 MB of output for a scan of
  512,000 probes. The capture filter therefore passes only packets that can carry content:
  TCP data, SYN-ACK and FIN-ACK, and UDP with a payload. Bare probes (SYN, RST, empty UDP)
  never reach Suricata; the kernel already counts them. With the filter, a million probes
  left Suricata at 16 MB of memory and a few hundred kilobytes of output.
* Traffic that stays inside the run network (a container and its DNS forwarder, two
  containers) is not egress and is left out.
* Only the parsers that yield server names and request metadata are enabled (TLS, HTTP,
  SSH, QUIC). Every parser left out is attack surface the sensor does not carry.
"""
from __future__ import annotations

import dataclasses as dc
import ipaddress
from pathlib import Path

import yaml

from trainman.enforcer.watcher import IFNAME_RE, RUN_ID_RE

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

STATS_INTERVAL = 5            # seconds between Suricata's capture counters
ROTATE_SECONDS = 30           # a new output file this often; the control daemon deletes read ones
MAX_SUBNETS = 8
APP_LAYER = ("tls", "http", "ssh", "quic")
APP_LAYER_OFF = ("http2", "dns", "smtp", "imap", "ftp", "smb", "dcerpc", "nfs", "ntp", "tftp", "ike", "krb5",
                 "dhcp", "snmp", "sip", "rfb", "mqtt", "pgsql", "telnet", "rdp", "modbus", "dnp3", "enip",
                 "bittorrent-dht")

# Packets that can carry content. Offsets assume no IPv6 extension headers; a packet with
# them is left out, and its flow is still judged in the kernel.
_TCP4 = ("(ip and tcp and ((tcp[13] & 0x12) == 0x12 or (tcp[13] & 0x15) == 0x11 or ((tcp[13] & 0x06) == 0 "
         "and (ip[2:2] - ((ip[0] & 0x0f) << 2) - ((tcp[12] & 0xf0) >> 2)) > 0)))")
_TCP6 = ("(ip6 and ip6[6] == 6 and ((ip6[53] & 0x12) == 0x12 or (ip6[53] & 0x15) == 0x11 or ((ip6[53] & 0x06) == 0 "
         "and (ip6[4:2] - ((ip6[52] & 0xf0) >> 2)) > 0)))")
_UDP4 = "(ip and udp and udp[4:2] > 8)"
_UDP6 = "(ip6 and ip6[6] == 17 and ip6[44:2] > 8)"


class SensorSpecError(ValueError):
    pass


MAX_TARGETS = 64
AUTO = "auto"


def _networks(raw, limit: int, what: str) -> tuple[IPNet, ...]:
    if not isinstance(raw, list) or not 1 <= len(raw) <= limit:
        raise SensorSpecError(f"a capture needs 1 to {limit} {what}")
    try:
        nets = tuple(ipaddress.ip_network(s, strict=False) for s in raw if isinstance(s, str))
    except ValueError:
        raise SensorSpecError(f"bad {what[:-1]}") from None
    if len(nets) != len(raw):
        raise SensorSpecError(f"bad {what[:-1]}")
    return nets


@dc.dataclass(frozen=True)
class SensorSpec:
    """What one capture watches. Every value is checked before it reaches a file.

    ``kind`` is ``run`` (a run bridge: content that crosses the run network's edge) or
    ``host`` (the exception lane: everything to and from the declared targets on a host
    interface, ARP included, while one technique runs). For a host capture, ``bridge`` is
    the interface, or ``auto`` for the one the host routes the first target through."""

    run_id: str
    bridge: str
    subnets: tuple[IPNet, ...]
    kind: str = "run"
    targets: tuple[IPNet, ...] = ()

    @classmethod
    def from_dict(cls, d: dict) -> "SensorSpec":
        if not isinstance(d, dict):
            raise SensorSpecError("a capture spec is an object")
        run_id, bridge, kind = d.get("run_id"), d.get("bridge"), d.get("kind", "run")
        if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
            raise SensorSpecError("bad run id")
        if kind not in ("run", "host"):
            raise SensorSpecError("kind must be run or host")
        if not isinstance(bridge, str) or not IFNAME_RE.match(bridge) or (kind == "run" and bridge == AUTO):
            raise SensorSpecError("bad interface name")         # 'auto' is for host captures only
        if kind == "host":
            return cls(run_id, bridge, (), "host", _networks(d.get("targets"), MAX_TARGETS, "targets"))
        return cls(run_id, bridge, _networks(d.get("subnets"), MAX_SUBNETS, "subnets"))

    def to_dict(self) -> dict:
        if self.kind == "host":
            return {"run_id": self.run_id, "bridge": self.bridge, "kind": "host",
                    "targets": [str(n) for n in self.targets]}
        return {"run_id": self.run_id, "bridge": self.bridge, "subnets": [str(n) for n in self.subnets]}

    def with_interface(self, ifname: str) -> "SensorSpec":
        if not IFNAME_RE.match(ifname):
            raise SensorSpecError("bad interface name")
        return dc.replace(self, bridge=ifname)


def render_bpf(subnets: tuple[IPNet, ...]) -> str:
    """The capture filter: content-carrying packets that cross the run network's edge."""
    src = " or ".join(f"src net {n}" for n in subnets)
    dst = " or ".join(f"dst net {n}" for n in subnets)
    return f"not (({src}) and ({dst})) and ({_TCP4} or {_TCP6} or {_UDP4} or {_UDP6})"


def render_host_bpf(targets: tuple[IPNet, ...]) -> str:
    """The exception lane's filter: every packet to or from a declared target, and ARP.
    Its techniques are probes (layer 2, decoys, fragments), so nothing is left out."""
    return "arp or " + " or ".join(f"net {n}" for n in targets)


def render_config(spec: SensorSpec, *, cluster_id: int, rule_dir: Path | None = None,
                  rule_files: tuple[str, ...] = ()) -> str:
    """Suricata's YAML for one capture. The output directory is given on the command line."""
    if not 1 <= cluster_id <= 65535:
        raise SensorSpecError("cluster id out of range")
    if spec.kind == "host" and spec.bridge == AUTO:
        raise SensorSpecError("resolve the interface before rendering")
    nets = spec.targets if spec.kind == "host" else spec.subnets
    bpf = render_host_bpf(spec.targets) if spec.kind == "host" else render_bpf(spec.subnets)
    timeouts = {"new": 10, "established": 120, "closed": 0,
                "emergency-new": 5, "emergency-established": 30, "emergency-closed": 0}
    protocols = {p: {"enabled": "yes"} for p in APP_LAYER}
    protocols["tls"]["detection-ports"] = {"dp": 443}
    protocols.update({p: {"enabled": "no"} for p in APP_LAYER_OFF})
    eve_types = [{"tls": {"extended": "yes"}}, {"http": {"extended": "yes"}}, "ssh", "quic", "flow",
                 {"stats": {"totals": "yes", "threads": "no", "deltas": "no"}}]
    if rule_files:
        eve_types.insert(0, {"alert": {"tagged-packets": "no"}})
    home = "[" + ",".join(str(n) for n in nets) + "]"
    doc = {
        "vars": {"address-groups": {"HOME_NET": home, "EXTERNAL_NET": "!$HOME_NET"},
                 "port-groups": {"HTTP_PORTS": "80"}},
        "host-mode": "sniffer-only",
        "default-packet-size": 65536,
        "max-pending-packets": 256,
        "stats": {"enabled": "yes", "interval": STATS_INTERVAL},
        "outputs": [{"eve-log": {"enabled": "yes", "filetype": "regular", "filename": "eve-%s.json",
                                 "rotate-interval": f"{ROTATE_SECONDS}s", "types": eve_types}}],
        "logging": {"default-log-level": "notice", "outputs": [{"console": {"enabled": "yes"}}]},
        "af-packet": [{"interface": spec.bridge, "cluster-id": cluster_id, "cluster-type": "cluster_flow",
                       "defrag": "yes", "use-mmap": "yes", "tpacket-v3": "yes", "threads": 1,
                       "checksum-checks": "no", "bpf-filter": bpf}],
        "stream": {"memcap": "32mb", "checksum-validation": "no", "midstream": "true", "prealloc-sessions": 512,
                   "reassembly": {"memcap": "64mb", "depth": "256kb"}},
        "flow": {"memcap": "32mb", "hash-size": 16384, "prealloc": 2000, "emergency-recovery": 30},
        "flow-timeouts": {"default": timeouts, "tcp": timeouts,
                          "udp": {"new": 10, "established": 60, "emergency-new": 5, "emergency-established": 30}},
        "defrag": {"memcap": "16mb", "max-frags": 16384, "prealloc": "no"},
        "host": {"hash-size": 1024, "prealloc": 64, "memcap": "4mb"},
        "ippair": {"hash-size": 1024, "prealloc": 64, "memcap": "4mb"},
        "app-layer": {"protocols": protocols},
        "detect": {"profile": "low", "sgh-mpm-context": "single"},
        "unix-command": {"enabled": "no"},
        "rule-files": list(rule_files),
    }
    if rule_dir is not None and rule_files:
        doc["default-rule-path"] = str(rule_dir)
    return "%YAML 1.1\n---\n" + yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)
