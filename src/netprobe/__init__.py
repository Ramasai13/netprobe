"""Synthetic network probes with latency percentiles and SLO burn."""

from .probes import ProbeResult, dns_probe, http_probe, tcp_probe, tls_probe
from .stats import error_budget_burn, percentile, summarize

__all__ = [
    "ProbeResult",
    "dns_probe",
    "error_budget_burn",
    "http_probe",
    "percentile",
    "summarize",
    "tcp_probe",
    "tls_probe",
]
__version__ = "0.1.0"
