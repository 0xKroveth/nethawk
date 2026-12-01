"""Parsing of scan targets (hosts) and port specifications.

Hosts accept a comma list of: single IPs, hostnames, or CIDR ranges
(e.g. 192.168.1.0/24). CIDR expansion is capped to avoid accidentally
enumerating a huge range.

Ports accept: "top" (a curated common set), ranges ("1-1024"), lists
("22,80,443"), "all" (1-65535), or any comma combination.
"""

from __future__ import annotations

import ipaddress

# Cap how many hosts a single CIDR may expand to (safety against /8-style typos).
MAX_HOSTS = 4096

# ~100 most common TCP ports (nmap-ish top list, trimmed).
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465,
    587, 631, 636, 993, 995, 1025, 1080, 1194, 1433, 1521, 1723, 2049, 2082,
    2083, 2181, 2222, 2375, 2376, 3000, 3306, 3389, 4444, 4567, 5000, 5432,
    5601, 5900, 5984, 6379, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888,
    9000, 9042, 9090, 9200, 9300, 11211, 15672, 27017, 50000,
]


def parse_hosts(spec: str) -> list[str]:
    """Expand a host spec into a concrete, de-duplicated list of hosts."""
    hosts: list[str] = []
    seen: set[str] = set()

    def add(h: str) -> None:
        if h and h not in seen:
            seen.add(h)
            hosts.append(h)

    for raw in spec.split(","):
        raw = raw.strip()
        if not raw:
            continue
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            addrs = list(net.hosts()) or [net.network_address]
            if len(addrs) > MAX_HOSTS:
                raise ValueError(
                    f"{raw} expands to {len(addrs)} hosts (max {MAX_HOSTS}). "
                    "Narrow the range.")
            for a in addrs:
                add(str(a))
        else:
            add(raw)                      # IP or hostname
    if not hosts:
        raise ValueError("No hosts to scan.")
    return hosts


def parse_ports(spec: str) -> list[int]:
    """Expand a port spec into a sorted, de-duplicated list of ports."""
    spec = (spec or "").strip().lower()
    if spec in ("", "top", "default"):
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("No ports to scan.")
    return sorted(ports)
