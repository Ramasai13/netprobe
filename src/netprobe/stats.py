"""Latency percentiles, failure accounting, and SLO error-budget burn."""

from __future__ import annotations

import math
from dataclasses import dataclass

from .probes import ProbeResult


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile. Empty input is a caller bug, not 0."""
    if not values:
        raise ValueError("percentile of empty list")
    if not 0 < pct <= 100:
        raise ValueError("pct must be in (0, 100]")
    ordered = sorted(values)
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[max(0, rank - 1)]


@dataclass
class Summary:
    total: int
    failures: int
    failure_rate: float
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None


def summarize(results: list[ProbeResult]) -> Summary:
    latencies = [r.latency_ms for r in results if r.ok]
    failures = sum(1 for r in results if not r.ok)
    return Summary(
        total=len(results),
        failures=failures,
        failure_rate=failures / len(results) if results else 0.0,
        p50_ms=percentile(latencies, 50) if latencies else None,
        p95_ms=percentile(latencies, 95) if latencies else None,
        p99_ms=percentile(latencies, 99) if latencies else None,
    )


def error_budget_burn(failure_rate: float, slo_target: float = 0.999) -> float:
    """How fast the error budget is burning. 1.0 = exactly on budget.

    At a 99.9% SLO, a 1% failure rate burns budget 10x too fast: a
    30-day budget is gone in 3 days.
    """
    if not 0 < slo_target < 1:
        raise ValueError("slo_target must be in (0, 1)")
    return failure_rate / (1 - slo_target)


def prometheus_lines(target: str, summary: Summary, slo_target: float = 0.999) -> list[str]:
    """Render a summary in Prometheus text exposition format."""
    label = target.replace('"', "")
    lines = [
        f'netprobe_failure_rate{{target="{label}"}} {summary.failure_rate:.6f}',
        f'netprobe_error_budget_burn{{target="{label}",slo="{slo_target}"}} '
        f"{error_budget_burn(summary.failure_rate, slo_target):.3f}",
    ]
    for name, value in (("p50", summary.p50_ms), ("p95", summary.p95_ms), ("p99", summary.p99_ms)):
        if value is not None:
            lines.append(f'netprobe_latency_ms{{target="{label}",quantile="{name}"}} {value:.2f}')
    return lines
