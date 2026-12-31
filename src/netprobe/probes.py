"""DNS, TCP, HTTP, and TLS synthetic probes.

Each probe measures one attempt and returns a ProbeResult instead of
raising, so a monitoring loop can record failures as data. Network calls
are injectable, which keeps the logic testable without a network.
"""

from __future__ import annotations

import socket
import ssl
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable


@dataclass
class ProbeResult:
    target: str
    kind: str  # "dns" | "tcp" | "http" | "tls"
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


def _fetch_cert_not_after(host: str, port: int, timeout: float) -> str:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            return tls_sock.getpeercert()["notAfter"]


def tls_probe(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    warn_days: float = 14.0,
    cert_fetcher=None,
    now: datetime | None = None,
) -> ProbeResult:
    """Check TLS certificate expiry; ok only if > warn_days remain.

    A certificate expiring inside the warning window is reported as a
    failure (not a slow success) so it counts in the failure rate and
    pages before it becomes an outage. ``cert_fetcher`` returns the
    certificate ``notAfter`` string (e.g. "Jan 15 12:00:00 2027 GMT"),
    keeping the date logic unit-testable with no network.
    """
    fetch = cert_fetcher or _fetch_cert_not_after

    def check() -> str:
        not_after = datetime.strptime(fetch(host, port, timeout), "%b %d %H:%M:%S %Y %Z")
        not_after = not_after.replace(tzinfo=timezone.utc)
        current = now or datetime.now(timezone.utc)
        days_left = (not_after - current).total_seconds() / 86400
        if days_left <= 0:
            raise RuntimeError(f"certificate expired {-days_left:.1f} days ago")
        if days_left <= warn_days:
            raise RuntimeError(f"certificate expires in {days_left:.1f} days (warn at {warn_days:g})")
        return f"certificate valid for {days_left:.1f} more days"

    return _timed("tls", f"{host}:{port}", check)
