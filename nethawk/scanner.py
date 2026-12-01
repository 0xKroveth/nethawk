"""Asynchronous TCP scan engine: host discovery, port scanning, banner grab.

Uses asyncio TCP connect probes (no raw sockets, so no root needed):
  - open     : the connection succeeded.
  - closed   : the host sent a reset (reachable, port shut) -> host is up.
  - filtered : timed out / unreachable.

A semaphore bounds concurrency so the scan stays polite and predictable.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .services import fingerprint, HTTP_PORTS

# Ports used to decide whether a host is alive before a full port sweep.
DISCOVERY_PORTS = [80, 443, 22, 3389, 445, 8080]


@dataclass
class PortResult:
    port: int
    state: str
    service: str = ""
    product: str = ""
    banner: str = ""


@dataclass
class HostResult:
    host: str
    up: bool = False
    open_ports: list[PortResult] = field(default_factory=list)


@dataclass
class ScanResult:
    hosts: list[HostResult] = field(default_factory=list)
    ports_scanned: int = 0
    duration: float = 0.0

    @property
    def hosts_up(self) -> int:
        return sum(1 for h in self.hosts if h.up)

    @property
    def total_open(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)


class Scanner:
    def __init__(self, ports: list[int], timeout: float = 1.5,
                 concurrency: int = 300, grab_banners: bool = True,
                 discovery: bool = True) -> None:
        self.ports = ports
        self.timeout = timeout
        self.concurrency = concurrency
        self.grab_banners = grab_banners
        self.discovery = discovery

    # -- single probe --------------------------------------------------
    async def _probe(self, sem: asyncio.Semaphore, host: str, port: int):
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=self.timeout)
            except asyncio.TimeoutError:
                return port, "filtered", ""
            except (ConnectionRefusedError, ConnectionResetError):
                return port, "closed", ""
            except OSError:
                return port, "filtered", ""
            banner = ""
            if self.grab_banners:
                banner = await self._grab(reader, writer, host, port)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, OSError):
                pass
            return port, "open", banner

    async def _grab(self, reader, writer, host: str, port: int) -> str:
        try:
            # Many services greet first (SSH/FTP/SMTP); try a quick read.
            data = await asyncio.wait_for(reader.read(512), timeout=0.6)
            if data:
                return data.decode("latin-1", errors="replace").strip()
        except (asyncio.TimeoutError, OSError):
            pass
        if port in HTTP_PORTS:
            try:
                writer.write(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=0.8)
                return data.decode("latin-1", errors="replace").strip()
            except (asyncio.TimeoutError, OSError):
                pass
        return ""

    # -- host-level ----------------------------------------------------
    async def _scan_host(self, sem: asyncio.Semaphore, host: str) -> HostResult:
        result = HostResult(host=host)
        probes = [self._probe(sem, host, p) for p in self.ports]
        for port, state, banner in await asyncio.gather(*probes):
            if state in ("open", "closed"):
                result.up = True
            if state == "open":
                service, product = fingerprint(port, banner)
                result.open_ports.append(
                    PortResult(port, state, service, product, banner[:200]))
        result.open_ports.sort(key=lambda p: p.port)
        return result

    async def _is_up(self, sem: asyncio.Semaphore, host: str) -> bool:
        probes = [self._probe(sem, host, p) for p in DISCOVERY_PORTS]
        for _, state, _ in await asyncio.gather(*probes):
            if state in ("open", "closed"):
                return True
        return False

    # -- orchestration -------------------------------------------------
    async def _run(self, hosts: list[str],
                   progress: Callable[[str], None] | None) -> ScanResult:
        sem = asyncio.Semaphore(self.concurrency)
        start = time.monotonic()
        result = ScanResult(ports_scanned=len(self.ports))

        targets = hosts
        if self.discovery and len(hosts) > 1:
            if progress:
                progress(f"Discovering live hosts among {len(hosts)} ...")
            flags = await asyncio.gather(*[self._is_up(sem, h) for h in hosts])
            targets = [h for h, up in zip(hosts, flags) if up]
            for h, up in zip(hosts, flags):
                if not up:
                    result.hosts.append(HostResult(host=h, up=False))
            if progress:
                progress(f"{len(targets)} host(s) up; scanning ports ...")

        for host in targets:
            if progress:
                progress(f"Scanning {host} ({len(self.ports)} ports) ...")
            result.hosts.append(await self._scan_host(sem, host))

        result.hosts.sort(key=lambda h: (not h.up, h.host))
        result.duration = time.monotonic() - start
        return result

    def scan(self, hosts: list[str],
             progress: Callable[[str], None] | None = None) -> ScanResult:
        return asyncio.run(self._run(hosts, progress))
