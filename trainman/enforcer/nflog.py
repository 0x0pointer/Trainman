"""NFLOG reader: receives the kernel's reports of judged flows over netlink.

Pure Python over ``AF_NETLINK``/``NETLINK_NETFILTER`` so the privileged watcher needs no
extra library. It decodes the nfnetlink_log message, the log prefix the rules set
(``tm:<run>:<kind>[:<code>]``) and the IP and transport headers of the copied packet.
It never looks past the transport header: no content is parsed.
"""
from __future__ import annotations

import dataclasses as dc
import errno
import ipaddress
import socket
import struct
import time

NETLINK_NETFILTER = 12
NFNL_SUBSYS_ULOG = 4
NFULNL_MSG_PACKET = 0
NFULNL_MSG_CONFIG = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLM_F_REQUEST = 0x1
NLM_F_ACK = 0x4
NLA_TYPE_MASK = 0x3FFF

NFULA_CFG_CMD = 1
NFULA_CFG_MODE = 2
NFULA_CFG_NLBUFSIZ = 3
NFULA_CFG_TIMEOUT = 4
NFULA_CFG_QTHRESH = 5
NFULNL_CFG_CMD_BIND = 1
NFULNL_COPY_PACKET = 2

NFULA_PACKET_HDR = 1
NFULA_MARK = 2
NFULA_TIMESTAMP = 3
NFULA_IFINDEX_INDEV = 4
NFULA_IFINDEX_OUTDEV = 5
NFULA_PAYLOAD = 9
NFULA_PREFIX = 10

_NLMSGHDR = struct.Struct("=IHHII")
_NLATTR = struct.Struct("=HH")
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}
_V6_EXT = {0, 43, 44, 50, 51, 60}   # hop-by-hop, routing, fragment, ESP, AH, destination options


def _align(n: int) -> int:
    return (n + 3) & ~3


def _attr(atype: int, payload: bytes) -> bytes:
    ln = _NLATTR.size + len(payload)
    return _NLATTR.pack(ln, atype) + payload + b"\0" * (_align(ln) - ln)


def config_message(group: int, attrs: list[bytes], seq: int) -> bytes:
    """An NFULNL_MSG_CONFIG request for one log group."""
    nfgen = struct.pack("=BB", socket.AF_UNSPEC, 0) + struct.pack(">H", group)
    body = nfgen + b"".join(attrs)
    msg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG
    return _NLMSGHDR.pack(_NLMSGHDR.size + len(body), msg_type, NLM_F_REQUEST | NLM_F_ACK, seq, 0) + body


def bind_messages(group: int, seq: int, copy_range: int = 128) -> list[bytes]:
    return [
        config_message(group, [_attr(NFULA_CFG_CMD, struct.pack("=B", NFULNL_CFG_CMD_BIND))], seq),
        # Copy the headers only, and deliver every packet at once (queue threshold 1).
        config_message(group, [
            _attr(NFULA_CFG_MODE, struct.pack(">IBB", copy_range, NFULNL_COPY_PACKET, 0)),
            _attr(NFULA_CFG_QTHRESH, struct.pack(">I", 1)),
            _attr(NFULA_CFG_TIMEOUT, struct.pack(">I", 1)),
        ], seq + 1),
    ]


@dc.dataclass(frozen=True)
class Report:
    """One packet the kernel reported, decoded."""

    group: int
    prefix: str
    run_idx: int | None
    kind: str           # v (violation) | b (breaker drop) | r (recorded) | cb (callback) | rs (resolver) | ?
    code: str           # check id for 'v', class code for 'r', '' otherwise
    ts: float           # kernel timestamp when present, else receive time (seconds since epoch)
    ts_source: str      # kernel | received
    indev: int | None
    outdev: int | None
    mark: int | None
    family: int | None
    proto: str
    src: str | None
    dst: str | None
    sport: int | None
    dport: int | None
    length: int | None  # length of the original packet from the IP header

    def to_dict(self) -> dict:
        return dc.asdict(self)


def parse_prefix(prefix: str) -> tuple[int | None, str, str]:
    parts = prefix.split(":")
    if len(parts) < 3 or parts[0] != "tm" or not parts[1].isdigit():
        return None, "?", ""
    return int(parts[1]), parts[2], parts[3] if len(parts) > 3 else ""


def parse_ip(payload: bytes) -> dict:
    out: dict = {"family": None, "proto": "other", "src": None, "dst": None, "sport": None, "dport": None, "length": None}
    if not payload:
        return out
    version = payload[0] >> 4
    if version == 4 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        total, proto = struct.unpack(">H", payload[2:4])[0], payload[9]
        out.update(family=4, length=total, src=str(ipaddress.IPv4Address(payload[12:16])),
                   dst=str(ipaddress.IPv4Address(payload[16:20])))
        frag_offset = struct.unpack(">H", payload[6:8])[0] & 0x1FFF
        _transport(out, proto, payload, ihl if frag_offset == 0 else None)
    elif version == 6 and len(payload) >= 40:
        plen, nxt = struct.unpack(">H", payload[4:6])[0], payload[6]
        out.update(family=6, length=plen + 40, src=str(ipaddress.IPv6Address(payload[8:24])),
                   dst=str(ipaddress.IPv6Address(payload[24:40])))
        off = 40
        while nxt in _V6_EXT and off + 8 <= len(payload):
            if nxt == 44:     # fragment header: fixed 8 bytes; later fragments carry no ports
                fragoff = struct.unpack(">H", payload[off + 2:off + 4])[0] >> 3
                nxt, off = payload[off], off + 8
                if fragoff:
                    off = None
                    break
                continue
            hdrlen = (payload[off + 1] + 2) * 4 if nxt == 51 else (payload[off + 1] + 1) * 8
            nxt, off = payload[off], off + hdrlen
        _transport(out, nxt, payload, off)
    return out


def _transport(out: dict, proto: int, payload: bytes, off: int | None) -> None:
    out["proto"] = PROTO_NAMES.get(proto, str(proto))
    if off is not None and proto in (6, 17, 132) and len(payload) >= off + 4:
        out["sport"], out["dport"] = struct.unpack(">HH", payload[off:off + 4])


def parse_messages(buf: bytes, received: float | None = None) -> list[Report]:
    """Decode every NFULNL_MSG_PACKET in a netlink receive buffer."""
    reports: list[Report] = []
    received = time.time() if received is None else received
    off = 0
    while off + _NLMSGHDR.size <= len(buf):
        length, mtype, _flags, _seq, _pid = _NLMSGHDR.unpack_from(buf, off)
        if length < _NLMSGHDR.size or off + length > len(buf):
            break
        if mtype == ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET):
            reports.append(_packet(buf[off + _NLMSGHDR.size: off + length], received))
        off += _align(length)
    return reports


def _packet(body: bytes, received: float) -> Report:
    group = struct.unpack(">H", body[2:4])[0]
    attrs: dict[int, bytes] = {}
    off = 4
    while off + _NLATTR.size <= len(body):
        ln, atype = _NLATTR.unpack_from(body, off)
        if ln < _NLATTR.size:
            break
        attrs[atype & NLA_TYPE_MASK] = body[off + _NLATTR.size: off + ln]
        off += _align(ln)
    prefix = attrs.get(NFULA_PREFIX, b"").split(b"\0", 1)[0].decode("ascii", "replace")
    run_idx, kind, code = parse_prefix(prefix)
    ts, ts_source = received, "received"
    if NFULA_TIMESTAMP in attrs and len(attrs[NFULA_TIMESTAMP]) >= 16:
        sec, usec = struct.unpack(">QQ", attrs[NFULA_TIMESTAMP][:16])
        if sec:
            ts, ts_source = sec + usec / 1e6, "kernel"
    ip = parse_ip(attrs.get(NFULA_PAYLOAD, b""))
    return Report(
        group=group, prefix=prefix, run_idx=run_idx, kind=kind, code=code, ts=ts, ts_source=ts_source,
        indev=_u32(attrs.get(NFULA_IFINDEX_INDEV)), outdev=_u32(attrs.get(NFULA_IFINDEX_OUTDEV)),
        mark=_u32(attrs.get(NFULA_MARK)), **ip)


def _u32(raw: bytes | None) -> int | None:
    return struct.unpack(">I", raw[:4])[0] if raw and len(raw) >= 4 else None


class NflogSocket:
    """A netlink socket bound to one or more NFLOG groups."""

    def __init__(self, groups: tuple[int, ...], rcvbuf: int = 8 * 1024 * 1024):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            # SO_RCVBUFFORCE (33) lets a privileged process exceed rmem_max.
            self.sock.setsockopt(socket.SOL_SOCKET, 33, rcvbuf)
        except OSError:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.bind((0, 0))
        seq = 1
        for g in groups:
            for msg in bind_messages(g, seq):
                self.sock.send(msg)
                self._expect_ack()
                seq += 1
        self.sock.setblocking(False)
        self.overruns = 0

    def _expect_ack(self) -> None:
        data = self.sock.recv(65536)
        if len(data) >= _NLMSGHDR.size + 4:
            _ln, mtype, *_ = _NLMSGHDR.unpack_from(data, 0)
            if mtype == NLMSG_ERROR:
                err = struct.unpack_from("=i", data, _NLMSGHDR.size)[0]
                if err != 0:
                    raise OSError(-err, f"NFLOG bind failed: {errno.errorcode.get(-err, err)}")

    def fileno(self) -> int:
        return self.sock.fileno()

    def read(self) -> list[Report]:
        """Read whatever is queued. A receive-buffer overrun is counted: those reports are lost."""
        out: list[Report] = []
        while True:
            try:
                data = self.sock.recv(1 << 20)
            except BlockingIOError:
                return out
            except OSError as exc:
                if exc.errno == errno.ENOBUFS:
                    self.overruns += 1
                    continue
                raise
            out += parse_messages(data)

    def close(self) -> None:
        self.sock.close()
