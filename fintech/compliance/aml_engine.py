# fintech/compliance/aml_engine.py
"""
Module 5 — AMLEngine
Real-time Anti-Money Laundering analysis with 4 heuristic detection patterns.
Each pattern generates an AMLAlert with severity-weighted risk score.

Detection patterns:
  1. Structuring detection     — transactions just below reporting thresholds
  2. Velocity spike            — sudden activity increase vs historical baseline
  3. Large-transaction outlier — single transaction exceeding risk threshold
  4. Round-amount clustering   — unusual frequency of round-amount transactions
"""
import threading
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("AMLEngine")


class AlertSeverity(str, Enum):
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


SEVERITY_WEIGHTS = {
    AlertSeverity.LOW:      0.25,
    AlertSeverity.MEDIUM:   0.50,
    AlertSeverity.HIGH:     0.80,
    AlertSeverity.CRITICAL: 1.00,
}


@dataclass
class AMLAlert:
    alert_id: str
    account_id: str
    pattern: str
    severity: AlertSeverity
    risk_score: float           # 0.0 → 1.0, weighted sum across contributing factors
    description: str
    evidence: dict              # supporting data for the alert
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    acknowledged: bool = False
    resolved: bool = False


class AMLEngine:
    """
    Phase 2 — Regulatory Compliance: AML Engine

    Analyses each settled transaction against 4 heuristic patterns.
    Maintains a rolling transaction history per account for velocity analysis.
    All alerts are stored and retrievable for agent consumption.
    """

    def __init__(self,
                 structuring_threshold: Decimal = Decimal("9000"),
                 structuring_upper: Decimal = Decimal("10000"),
                 structuring_count: int = 3,
                 velocity_window_hours: int = 24,
                 velocity_multiplier: float = 5.0,
                 large_tx_threshold: Decimal = Decimal("50000"),
                 round_amount_multiple: Decimal = Decimal("1000"),
                 round_amount_count: int = 4,
                 audit_trail=None,
                 event_bus=None):

        self._structuring_threshold = structuring_threshold
        self._structuring_upper     = structuring_upper
        self._structuring_count     = structuring_count
        self._velocity_window_h     = velocity_window_hours
        self._velocity_multiplier   = velocity_multiplier
        self._large_tx_threshold    = large_tx_threshold
        self._round_multiple        = round_amount_multiple
        self._round_count           = round_amount_count
        self._audit  = audit_trail
        self._events = event_bus
        self._lock   = threading.Lock()

        # Per-account rolling transaction history (amount, timestamp)
        self._tx_history: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=500))
        self._alerts: dict[str, AMLAlert] = {}

        log.info("AMLEngine initialised  4 detection patterns active")

    # ── Main analysis entry point ──────────────────────────────────────────

    def analyse(self, tx) -> list[AMLAlert]:
        """
        Analyse a settled transaction. Returns list of new alerts raised.
        Called by TransactionEngine after each successful settlement.
        """
        with self._lock:
            amount = Decimal(str(tx.amount))
            now    = datetime.now(timezone.utc)

            # Update history
            self._tx_history[tx.from_account_id].append((amount, now))

            new_alerts: list[AMLAlert] = []

            # Pattern 1: Structuring
            alert = self._check_structuring(tx.from_account_id, amount, now)
            if alert:
                new_alerts.append(alert)

            # Pattern 2: Velocity spike
            alert = self._check_velocity(tx.from_account_id, now)
            if alert:
                new_alerts.append(alert)

            # Pattern 3: Large transaction
            alert = self._check_large_tx(tx.from_account_id, amount, now)
            if alert:
                new_alerts.append(alert)

            # Pattern 4: Round-amount clustering
            alert = self._check_round_amount(tx.from_account_id, now)
            if alert:
                new_alerts.append(alert)

            for a in new_alerts:
                self._alerts[a.alert_id] = a
                if self._audit:
                    self._audit.log_event("AML_ALERT", {
                        "alert_id":   a.alert_id,
                        "account_id": a.account_id,
                        "pattern":    a.pattern,
                        "severity":   a.severity,
                        "risk_score": a.risk_score,
                    })
                log.info(f"AML ALERT [{a.severity}] {a.account_id}: {a.pattern}")

            return new_alerts

    # ── Pattern 1: Structuring detection ──────────────────────────────────

    def _check_structuring(self, account_id: str, amount: Decimal,
                           now: datetime) -> Optional[AMLAlert]:
        """
        Flag ≥N transactions in the $9,000–$9,999 range within 24 hours.
        Classic structuring (smurfing) pattern to evade CTR reporting.
        """
        window = now - timedelta(hours=self._velocity_window_h)
        recent = [
            amt for amt, ts in self._tx_history[account_id]
            if ts >= window
            and self._structuring_threshold <= amt < self._structuring_upper
        ]
        if len(recent) >= self._structuring_count:
            risk = min(1.0, 0.6 + 0.1 * (len(recent) - self._structuring_count))
            return AMLAlert(
                alert_id=str(uuid.uuid4()),
                account_id=account_id,
                pattern="structuring",
                severity=AlertSeverity.HIGH,
                risk_score=risk,
                description=(
                    f"Structuring: {len(recent)} transactions between "
                    f"${self._structuring_threshold}–${self._structuring_upper} "
                    f"within {self._velocity_window_h}h"),
                evidence={
                    "tx_count": len(recent),
                    "amounts":  [str(a) for a in recent[-5:]],
                    "window_h": self._velocity_window_h,
                },
            )
        return None

    # ── Pattern 2: Velocity spike ──────────────────────────────────────────

    def _check_velocity(self, account_id: str,
                        now: datetime) -> Optional[AMLAlert]:
        """
        Flag if 24-hour transaction count exceeds 5× the 30-day daily average.
        """
        history = self._tx_history[account_id]
        window_24h = now - timedelta(hours=24)
        window_30d = now - timedelta(days=30)

        count_24h = sum(1 for _, ts in history if ts >= window_24h)
        count_30d = sum(1 for _, ts in history if ts >= window_30d)

        daily_avg_30d = count_30d / 30.0
        if daily_avg_30d < 1.0:
            return None  # insufficient baseline

        if count_24h >= self._velocity_multiplier * daily_avg_30d:
            spike_ratio = count_24h / daily_avg_30d
            severity = (AlertSeverity.CRITICAL if spike_ratio > 20
                        else AlertSeverity.HIGH if spike_ratio > 10
                        else AlertSeverity.MEDIUM)
            return AMLAlert(
                alert_id=str(uuid.uuid4()),
                account_id=account_id,
                pattern="velocity_spike",
                severity=severity,
                risk_score=SEVERITY_WEIGHTS[severity],
                description=(
                    f"Velocity spike: {count_24h} transactions in 24h vs "
                    f"{daily_avg_30d:.1f} daily avg ({spike_ratio:.1f}× baseline)"),
                evidence={
                    "count_24h":   count_24h,
                    "daily_avg":   round(daily_avg_30d, 2),
                    "spike_ratio": round(spike_ratio, 2),
                },
            )
        return None

    # ── Pattern 3: Large-transaction outlier ──────────────────────────────

    def _check_large_tx(self, account_id: str, amount: Decimal,
                        now: datetime) -> Optional[AMLAlert]:
        """Flag single transaction exceeding the large-transaction threshold."""
        if amount > self._large_tx_threshold:
            risk = min(1.0, float(amount / self._large_tx_threshold) * 0.5)
            severity = (AlertSeverity.CRITICAL if amount > self._large_tx_threshold * 2
                        else AlertSeverity.HIGH)
            return AMLAlert(
                alert_id=str(uuid.uuid4()),
                account_id=account_id,
                pattern="large_transaction",
                severity=severity,
                risk_score=risk,
                description=(
                    f"Large transaction: ${amount} exceeds "
                    f"${self._large_tx_threshold} threshold"),
                evidence={
                    "amount":    str(amount),
                    "threshold": str(self._large_tx_threshold),
                },
            )
        return None

    # ── Pattern 4: Round-amount clustering ────────────────────────────────

    def _check_round_amount(self, account_id: str,
                            now: datetime) -> Optional[AMLAlert]:
        """
        Flag ≥N exact-multiple-of-$1,000 transactions within 24 hours.
        Round amounts are statistically over-represented in structured transfers.
        """
        window = now - timedelta(hours=24)
        recent = [
            amt for amt, ts in self._tx_history[account_id]
            if ts >= window and amt % self._round_multiple == Decimal("0")
        ]
        if len(recent) >= self._round_count:
            return AMLAlert(
                alert_id=str(uuid.uuid4()),
                account_id=account_id,
                pattern="round_amount_clustering",
                severity=AlertSeverity.MEDIUM,
                risk_score=0.45,
                description=(
                    f"Round-amount clustering: {len(recent)} transactions that are "
                    f"exact multiples of ${self._round_multiple} within 24h"),
                evidence={
                    "count":   len(recent),
                    "amounts": [str(a) for a in recent[-5:]],
                },
            )
        return None

    # ── Alert management ──────────────────────────────────────────────────

    def get_alerts(self, account_id: str | None = None,
                   include_resolved: bool = False) -> list[AMLAlert]:
        """Return alerts, optionally filtered by account and resolved status."""
        alerts = list(self._alerts.values())
        if account_id:
            alerts = [a for a in alerts if a.account_id == account_id]
        if not include_resolved:
            alerts = [a for a in alerts if not a.resolved]
        return sorted(alerts, key=lambda a: a.created_at, reverse=True)

    def acknowledge_alert(self, alert_id: str) -> AMLAlert:
        if alert_id not in self._alerts:
            raise KeyError(f"Alert not found: {alert_id}")
        self._alerts[alert_id].acknowledged = True
        return self._alerts[alert_id]

    def resolve_alert(self, alert_id: str) -> AMLAlert:
        if alert_id not in self._alerts:
            raise KeyError(f"Alert not found: {alert_id}")
        self._alerts[alert_id].resolved = True
        return self._alerts[alert_id]

    def composite_risk_score(self, account_id: str) -> float:
        """Aggregate risk score for an account from all open alerts."""
        open_alerts = self.get_alerts(account_id, include_resolved=False)
        if not open_alerts:
            return 0.0
        return min(1.0, sum(a.risk_score for a in open_alerts))

    def summary(self) -> dict:
        alerts = list(self._alerts.values())
        return {
            "total_alerts":    len(alerts),
            "open":            sum(1 for a in alerts if not a.resolved),
            "by_pattern": {
                p: sum(1 for a in alerts if a.pattern == p)
                for p in ["structuring", "velocity_spike",
                          "large_transaction", "round_amount_clustering"]
            },
            "by_severity": {
                s.value: sum(1 for a in alerts if a.severity == s)
                for s in AlertSeverity
            },
        }
