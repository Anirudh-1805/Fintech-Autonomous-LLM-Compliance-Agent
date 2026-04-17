# fintech/observability/metrics_collector.py
"""
Module 11 — MetricsCollector
TPS, P50/P95/P99 latency percentiles, success rates, and error rates.
"""
import statistics
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fintech.infra.logging_service import get_logger

log = get_logger("MetricsCollector")


@dataclass
class LatencySnapshot:
    p50: float
    p95: float
    p99: float
    mean: float
    min: float
    max: float
    sample_count: int


@dataclass
class MetricsSummary:
    window_seconds: float
    tps: float
    success_rate: float
    total_transactions: int
    total_failures: int
    latency: LatencySnapshot
    recorded_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc))


class MetricsCollector:
    """
    Phase 4 — Observability: Metrics Collector

    Rolling-window metrics:
    - TPS (transactions per second) over a configurable window
    - P50 / P95 / P99 latency percentiles
    - Success rate and error rate
    - Snapshot-based reporting for agent consumption
    """

    def __init__(self, window_seconds: float = 60.0):
        self._window_s  = window_seconds
        self._lock      = threading.Lock()

        # (timestamp, latency_ms) rolling queue
        self._tx_log: deque = deque()
        # (timestamp,) for failures
        self._fail_log: deque = deque()

        self._total_tx      = 0
        self._total_fail    = 0
        self._start_time    = time.monotonic()

        log.info(f"MetricsCollector init  window={window_seconds}s")

    # ── Recording ──────────────────────────────────────────────────────────

    def record_transaction(self, latency_ms: float):
        """Record a successful transaction."""
        with self._lock:
            self._tx_log.append((time.monotonic(), latency_ms))
            self._total_tx += 1

    def record_failure(self):
        """Record a failed transaction."""
        with self._lock:
            self._fail_log.append(time.monotonic())
            self._total_fail += 1

    # ── Querying ───────────────────────────────────────────────────────────

    def _purge_old(self):
        """Remove entries outside the rolling window (call with lock held)."""
        cutoff = time.monotonic() - self._window_s
        while self._tx_log   and self._tx_log[0][0]   < cutoff:
            self._tx_log.popleft()
        while self._fail_log and self._fail_log[0] < cutoff:
            self._fail_log.popleft()

    def get_tps(self) -> float:
        with self._lock:
            self._purge_old()
            return len(self._tx_log) / self._window_s

    def get_latency(self) -> LatencySnapshot:
        with self._lock:
            self._purge_old()
            latencies = [lat for _, lat in self._tx_log]
            if not latencies:
                return LatencySnapshot(0, 0, 0, 0, 0, 0, 0)
            latencies.sort()
            n = len(latencies)
            return LatencySnapshot(
                p50=latencies[int(n * 0.50)],
                p95=latencies[int(n * 0.95)],
                p99=latencies[int(n * 0.99)],
                mean=statistics.mean(latencies),
                min=latencies[0],
                max=latencies[-1],
                sample_count=n,
            )

    def get_success_rate(self) -> float:
        with self._lock:
            self._purge_old()
            total = len(self._tx_log) + len(self._fail_log)
            if total == 0:
                return 1.0
            return len(self._tx_log) / total

    def snapshot(self) -> MetricsSummary:
        with self._lock:
            self._purge_old()
            latencies = [lat for _, lat in self._tx_log]
            latencies.sort()
            n = len(latencies)

            if latencies:
                lat_snap = LatencySnapshot(
                    p50=latencies[max(0, int(n * 0.50) - 1)],
                    p95=latencies[max(0, int(n * 0.95) - 1)],
                    p99=latencies[max(0, int(n * 0.99) - 1)],
                    mean=statistics.mean(latencies),
                    min=latencies[0],
                    max=latencies[-1],
                    sample_count=n,
                )
            else:
                lat_snap = LatencySnapshot(0, 0, 0, 0, 0, 0, 0)

            total_window = n + len(self._fail_log)
            return MetricsSummary(
                window_seconds=self._window_s,
                tps=n / self._window_s,
                success_rate=(n / total_window if total_window > 0 else 1.0),
                total_transactions=self._total_tx,
                total_failures=self._total_fail,
                latency=lat_snap,
            )

    def format_dashboard(self) -> str:
        """Return a human-readable metrics dashboard string for agent consumption."""
        snap = self.snapshot()
        lat  = snap.latency
        return (
            f"=== Metrics Dashboard (last {snap.window_seconds:.0f}s) ===\n"
            f"TPS:          {snap.tps:.2f}\n"
            f"Success Rate: {snap.success_rate:.1%}\n"
            f"Total TX:     {snap.total_transactions}\n"
            f"Failures:     {snap.total_failures}\n"
            f"Latency P50:  {lat.p50:.1f}ms\n"
            f"Latency P95:  {lat.p95:.1f}ms\n"
            f"Latency P99:  {lat.p99:.1f}ms\n"
            f"Samples:      {lat.sample_count}\n"
        )
