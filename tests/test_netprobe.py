import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from datetime import datetime, timezone

from netprobe import ProbeResult, dns_probe, error_budget_burn, http_probe, percentile, run_probes, summarize, tcp_probe, tls_probe
from netprobe.stats import prometheus_lines


class ProbeTests(unittest.TestCase):
    def test_dns_ok_and_failure_are_both_data(self):
        ok = dns_probe("example.com", resolver=lambda h: [1, 2])
        self.assertTrue(ok.ok)
        bad = dns_probe("nope.invalid", resolver=lambda h: (_ for _ in ()).throw(OSError("NXDOMAIN")))
        self.assertFalse(bad.ok)
        self.assertIn("NXDOMAIN", bad.detail)

    def test_tls_expiry_window(self):
        now = datetime(2027, 1, 1, tzinfo=timezone.utc)
        healthy = tls_probe("example.com", cert_fetcher=lambda *a: "Mar  1 00:00:00 2027 GMT", now=now)
        self.assertTrue(healthy.ok)
        self.assertIn("59.0 more days", healthy.detail)
        soon = tls_probe("example.com", cert_fetcher=lambda *a: "Jan 10 00:00:00 2027 GMT", now=now)
        self.assertFalse(soon.ok)  # inside 14-day warning window counts as failure
        self.assertIn("expires in 9.0 days", soon.detail)
        expired = tls_probe("example.com", cert_fetcher=lambda *a: "Dec 31 00:00:00 2026 GMT", now=now)
        self.assertFalse(expired.ok)
        self.assertIn("expired", expired.detail)
        custom = tls_probe("example.com", warn_days=30,
                           cert_fetcher=lambda *a: "Jan 20 00:00:00 2027 GMT", now=now)
        self.assertFalse(custom.ok)

    def test_tcp_and_http(self):
        self.assertTrue(tcp_probe("h", 443, connector=lambda *a: None).ok)
        self.assertTrue(http_probe("https://x", opener=lambda *a: 200).ok)
        self.assertFalse(http_probe("https://x", opener=lambda *a: 503).ok)


class StatsTests(unittest.TestCase):
    def test_percentiles(self):
        values = list(range(1, 101))
        self.assertEqual(percentile(values, 50), 50)
        self.assertEqual(percentile(values, 95), 95)
        self.assertEqual(percentile(values, 99), 99)
        with self.assertRaises(ValueError):
            percentile([], 50)

    def test_summary_counts_failures_separately_from_latency(self):
        results = [
            ProbeResult("t", "tcp", True, 10),
            ProbeResult("t", "tcp", True, 20),
            ProbeResult("t", "tcp", False, 3000, "timeout"),
        ]
        s = summarize(results)
        self.assertEqual((s.total, s.failures), (3, 1))
        self.assertAlmostEqual(s.failure_rate, 1 / 3)
        self.assertEqual(s.p95_ms, 20)  # timeout latency does not pollute p95

    def test_error_budget_burn(self):
        self.assertAlmostEqual(error_budget_burn(0.001, 0.999), 1.0)
        self.assertAlmostEqual(error_budget_burn(0.01, 0.999), 10.0)

    def test_prometheus_output(self):
        s = summarize([ProbeResult("t", "tcp", True, 12)])
        lines = prometheus_lines("example.com:443", s)
        self.assertTrue(any("netprobe_latency_ms" in line for line in lines))
        self.assertTrue(any("error_budget_burn" in line for line in lines))


class RunnerTests(unittest.TestCase):
    def test_results_keep_input_order_not_completion_order(self):
        import time
        def make(name, delay):
            def probe():
                time.sleep(delay)
                return ProbeResult(name, "tcp", True, delay * 1000)
            return probe
        # Slowest first: completion order is the reverse of input order.
        results = run_probes([make("slow", 0.05), make("mid", 0.02), make("fast", 0.0)],
                             max_workers=3)
        self.assertEqual([r.target for r in results], ["slow", "mid", "fast"])

    def test_pool_is_bounded_but_actually_concurrent(self):
        import threading, time
        lock = threading.Lock()
        state = {"in_flight": 0, "peak": 0}
        def probe():
            with lock:
                state["in_flight"] += 1
                state["peak"] = max(state["peak"], state["in_flight"])
            time.sleep(0.02)
            with lock:
                state["in_flight"] -= 1
            return ProbeResult("t", "tcp", True, 20)
        results = run_probes([probe] * 6, max_workers=2)
        self.assertEqual(len(results), 6)
        self.assertLessEqual(state["peak"], 2)  # never exceeds the bound
        self.assertEqual(state["peak"], 2)      # and does run in parallel

    def test_raising_probe_becomes_failure_not_crash(self):
        def boom():
            raise RuntimeError("bug")
        results = run_probes([boom, lambda: ProbeResult("ok", "tcp", True, 1)])
        self.assertFalse(results[0].ok)
        self.assertIn("bug", results[0].detail)
        self.assertTrue(results[1].ok)

    def test_empty_and_invalid_workers(self):
        self.assertEqual(run_probes([]), [])
        with self.assertRaises(ValueError):
            run_probes([lambda: ProbeResult("t", "tcp", True, 1)], max_workers=0)


if __name__ == "__main__":
    unittest.main()
