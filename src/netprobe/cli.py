"""CLI: netprobe example.com example.com:443 https://example.com"""

from __future__ import annotations

import argparse
import sys

from .probes import dns_probe, http_probe, tcp_probe
from .runner import run_probes
from .stats import prometheus_lines, summarize


def probe_target(target: str):
    if target.startswith(("http://", "https://")):
        return http_probe(target)
    if ":" in target:
        host, _, port = target.rpartition(":")
        return tcp_probe(host, int(port))
    return dns_probe(target)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netprobe", description=__doc__)
    parser.add_argument("targets", nargs="+", help="hostname, host:port, or http(s) URL")
    parser.add_argument("--rounds", type=int, default=5, help="probe rounds per target")
    parser.add_argument("--slo", type=float, default=0.999, help="SLO target for burn rate")
    parser.add_argument("--prometheus", action="store_true", help="emit Prometheus metrics")
    parser.add_argument("--workers", type=int, default=8,
                        help="max concurrent probes (bounded pool, default 8)")
    args = parser.parse_args(argv)

    # One bounded pool for every target x round, so total runtime tracks
    # the slowest probe instead of the sum of all timeouts. Results come
    # back in submission order, so slicing per target stays correct.
    jobs = [lambda t=target: probe_target(t)
            for target in args.targets for _ in range(args.rounds)]
    all_results = run_probes(jobs, max_workers=args.workers)

    exit_code = 0
    for i, target in enumerate(args.targets):
        results = all_results[i * args.rounds:(i + 1) * args.rounds]
        summary = summarize(results)
        if summary.failures:
            exit_code = 1
        if args.prometheus:
            print("\n".join(prometheus_lines(target, summary, args.slo)))
        else:
            p95 = f"{summary.p95_ms:.1f}ms" if summary.p95_ms is not None else "n/a"
            print(
                f"{target}: {summary.total - summary.failures}/{summary.total} ok, "
                f"p95 {p95}, failure rate {summary.failure_rate:.1%}"
            )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
