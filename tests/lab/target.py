#!/usr/bin/env python3
"""A lab target: listens on the TCP and UDP ports given on the command line.

    lab-target tcp:22,80,443,8080 udp:53,161
TCP ports answer one line and close; UDP ports echo. Every connection is logged with its
source, so a test can tell whether a packet arrived.
"""
import socket
import sys
import threading


def tcp(port: int) -> None:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port))
    s.listen(512)
    while True:
        conn, addr = s.accept()
        print(f"tcp {port} from {addr[0]}", flush=True)
        try:
            conn.sendall(f"lab-target port {port}\r\n".encode())
        finally:
            conn.close()


def udp(port: int) -> None:
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    while True:
        data, addr = s.recvfrom(2048)
        print(f"udp {port} from {addr[0]}", flush=True)
        s.sendto(data, addr)


def main() -> None:
    for spec in sys.argv[1:]:
        proto, _, ports = spec.partition(":")
        for p in ports.split(","):
            threading.Thread(target=tcp if proto == "tcp" else udp, args=(int(p),), daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
