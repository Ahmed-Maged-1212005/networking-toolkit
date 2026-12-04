"""TCP connect scanning, small enough to read in one sitting.

A TCP connect scan is the honest beginner tool: it needs no root, it works
against any host that answers on the port, and it is easy to log and block.
It is not a stealth scanner, and it should only be pointed at networks you
own or have written permission to test.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    8080: "http-alt",
}


def parse_ports(spec: str):
    """Turn "22,80,8000-8100" into a sorted list of port numbers."""
    ports = set()
    for chunk in str(spec).split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            first, last = int(start), int(end)
            if first > last:
                first, last = last, first
            ports.update(range(first, last + 1))
        else:
            ports.add(int(chunk))
    bad = [port for port in ports if not 1 <= port <= 65535]
    if bad:
        raise ValueError(f"port out of range: {sorted(bad)[0]}")
    return sorted(ports)


def probe(host: str, port: int, timeout: float = 1.0) -> bool:
    """True when a TCP handshake completes."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def scan_host(host: str, ports, timeout: float = 1.0, workers: int = 100) -> list:
    """Scan one host, return the open ports with their service names."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = pool.map(lambda port: (port, probe(host, port, timeout)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append({"port": port, "service": COMMON_PORTS.get(port, "unknown")})
    return open_ports


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Best-effort banner: many services say hello first, HTTP ones do not."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in (80, 8080, 8000):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            data = sock.recv(256)
            return data.decode("utf-8", "replace").splitlines()[0][:120] if data else ""
    except OSError:
        return ""
