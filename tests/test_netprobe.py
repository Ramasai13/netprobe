import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from datetime import datetime, timezone

from netprobe import ProbeResult, dns_probe, error_budget_burn, http_probe, percentile, summarize, tcp_probe, tls_probe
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


if __name__ == "__main__":
    unittest.main()
