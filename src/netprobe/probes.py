"""DNS, TCP, and HTTP synthetic probes.

Each probe measures one attempt and returns a ProbeResult instead of
raising, so a monitoring loop can record failures as data. Network calls
are injectable, which keeps the logic testable without a network.
"""

from __future__ import annotations

import socket
import time
import urllib.request
from dataclasses import dataclass
from typing import Callable


@dataclass
class ProbeResult:
    target: str
    kind: str  # "dns" | "tcp" | "http"
    ok: bool
    latency_ms: float
    detail: str = ""


def _timed(kind: str, target: str, fn: Callable[[], str], clock=time.perf_counter) -> ProbeResult:
    start = clock()
    try:
        detail = fn()
        return ProbeResult(target, kind, True, (clock() - start) * 1000, detail)
    except Exception as exc:  # failure is a measurement, not a crash
        return ProbeResult(target, kind, False, (clock() - start) * 1000, f"{type(exc).__name__}: {exc}")


def dns_probe(hostname: str, resolver: Callable[[str], list] | None = None) -> ProbeResult:
    resolve = resolver or (lambda h: socket.getaddrinfo(h, None))
    return _timed("dns", hostname, lambda: f"{len(resolve(hostname))} records")


def tcp_probe(host: str, port: int, timeout: float = 3.0, connector=None) -> ProbeResult:
    def connect() -> str:
        if connector is not None:
            connector(host, port, timeout)
        else:
            with socket.create_connection((host, port), timeout=timeout):
                pass
        return "connected"

    return _timed("tcp", f"{host}:{port}", connect)


def http_probe(url: str, timeout: float = 5.0, opener=None) -> ProbeResult:
    def fetch() -> str:
        if opener is not None:
            status = opener(url, timeout)
        else:
            request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "netprobe/0.1"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status = response.status
        if status >= 400:
            raise RuntimeError(f"HTTP {status}")
        return f"HTTP {status}"

    return _timed("http", url, fetch)
