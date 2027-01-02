"""Concurrent probe execution with a bounded worker pool.

Sequential probing makes total runtime the sum of every timeout: ten
targets timing out at 3s each is a 30s health check. Running probes
concurrently bounds that to roughly the slowest single probe, but an
unbounded pool would open a socket per target and turn the monitor into
a small load generator against the endpoints it watches. So the pool is
bounded (default 8 workers) and results come back in input order, not
completion order, so per-target summaries stay stable run to run.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Sequence

from .probes import ProbeResult


def run_probes(
    probe_fns: Sequence[Callable[[], ProbeResult]],
    max_workers: int = 8,
) -> list[ProbeResult]:
    """Run zero-arg probe callables concurrently, preserving input order.

    Probes already return failures as data; a callable that still raises
    (a bug, not an outage) is converted to a failed result rather than
    taking down the whole monitoring round.
    """
    if max_workers < 1:
        raise ValueError("max_workers must be at least 1")
    if not probe_fns:
        return []

    def guarded(fn: Callable[[], ProbeResult]) -> ProbeResult:
        try:
            return fn()
        except Exception as exc:  # one bad probe must not kill the round
            return ProbeResult("unknown", "probe", False, 0.0, f"{type(exc).__name__}: {exc}")

    workers = min(max_workers, len(probe_fns))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        # map() yields in submission order regardless of completion order.
        return list(pool.map(guarded, probe_fns))
