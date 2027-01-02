# netprobe

Synthetic network health checks in plain Python: DNS, TCP, HTTP, and TLS-expiry probes with latency percentiles, failure accounting, and SLO error-budget burn.

I work on network monitoring for a living — synthetic probes measuring packet loss and latency to catch path degradation before customers do. This is the clean-room, public version of those ideas, built for probing endpoints you own or are allowed to monitor.

## Usage

```bash
PYTHONPATH=src python3 -m netprobe.cli example.com example.com:443 https://example.com --rounds 10
# example.com: 10/10 ok, p95 4.2ms, failure rate 0.0%
# example.com:443: 10/10 ok, p95 38.1ms, failure rate 0.0%
# https://example.com: 10/10 ok, p95 120.5ms, failure rate 0.0%

PYTHONPATH=src python3 -m netprobe.cli https://example.com --prometheus

# Probes run concurrently in a bounded pool (default 8 workers):
PYTHONPATH=src python3 -m netprobe.cli a.example b.example:443 --rounds 10 --workers 4
```

Exit code is non-zero if any probe failed, so it drops into cron, CI, or a health-check script as-is.

## Design notes

- **Failures are data, not exceptions.** Every probe returns a result object; a monitoring loop records outages instead of crashing on them.
- **Failure latency does not pollute percentiles.** A 3-second timeout is counted in the failure rate, not averaged into p95 as if it were a slow success. Mixing the two hides both signals.
- **Burn rate over raw failure rate.** At a 99.9% SLO, 1% failures means burning error budget 10x too fast. That number pages people; "1%" does not.
- **Bounded concurrency.** All target x round probes share one worker pool (`run_probes`, default 8), so a round of timeouts costs roughly the slowest probe, not the sum of all of them — without opening a socket per target. Results return in input order, not completion order, so per-target summaries are stable.
- **Injectable network calls.** Resolvers, connectors, and openers are parameters, so the logic is fully unit-tested with no network.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- [x] Concurrent probing with a bounded worker pool (`run_probes`, `--workers`, input-order results)
- [ ] Rolling-window summaries (1h / 6h burn alerts, Google SRE workbook style)
- [x] TLS certificate expiry probe (fails inside a configurable warning window, default 14 days)

## License

MIT
