# fintech/compliance/limits_manager.py
"""
Module 6 — LimitsManager
Per-account velocity caps parametrized by KYC tier.
"""
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from fintech.infra.logging_service import get_logger

log = get_logger("LimitsManager")


# Default per-tier limits (USD equivalent)
DEFAULT_TIER_LIMITS = {
    0: {"daily": Decimal("0"),      "single": Decimal("0"),      "monthly": Decimal("0")},
    1: {"daily": Decimal("1000"),   "single": Decimal("500"),    "monthly": Decimal("5000")},
    2: {"daily": Decimal("10000"),  "single": Decimal("5000"),   "monthly": Decimal("50000")},
    3: {"daily": Decimal("100000"), "single": Decimal("50000"),  "monthly": Decimal("500000")},
}


class LimitsManager:
    """
    Phase 2 — Regulatory Compliance: Limits Manager

    Enforces:
    - Single-transaction limits (per KYC tier)
    - Daily outbound velocity limits (rolling 24-hour window)
    - Monthly outbound velocity limits (rolling 30-day window)

    Important: transaction limits are inherently discoverable by adversaries
    through trial submissions (see Threat Model, Section III).
    """

    def __init__(self, account_manager, tier_limits: dict | None = None):
        self._accounts    = account_manager
        self._tier_limits = tier_limits or DEFAULT_TIER_LIMITS
        self._lock        = threading.Lock()

        # Per-account rolling outbound history: (amount, timestamp)
        self._outbound: dict[str, deque] = defaultdict(lambda: deque(maxlen=10000))

        log.info("LimitsManager initialised")

    # ── Pre-flight check ──────────────────────────────────────────────────

    def check(self, account_id: str, currency: str, amount: Decimal):
        """
        Raise ValueError if the transaction would exceed any limit.
        Called before transaction settlement.
        """
        with self._lock:
            try:
                account = self._accounts.get_account(account_id)
                tier    = account.kyc_tier
            except KeyError:
                raise ValueError(f"Account not found: {account_id}")

            limits = self._tier_limits.get(tier, self._tier_limits[0])
            now    = datetime.now(timezone.utc)

            # Single-transaction limit
            if amount > limits["single"]:
                raise ValueError(
                    f"Transaction amount ${amount} exceeds single-tx limit "
                    f"${limits['single']} for KYC Tier {tier}")

            # Rolling 24-hour daily limit
            cutoff_24h   = now - timedelta(hours=24)
            daily_spent  = sum(
                amt for amt, ts in self._outbound[account_id]
                if ts >= cutoff_24h)
            if daily_spent + amount > limits["daily"]:
                raise ValueError(
                    f"Daily limit exceeded: spent ${daily_spent} + "
                    f"${amount} > ${limits['daily']} (KYC Tier {tier})")

            # Rolling 30-day monthly limit
            cutoff_30d    = now - timedelta(days=30)
            monthly_spent = sum(
                amt for amt, ts in self._outbound[account_id]
                if ts >= cutoff_30d)
            if monthly_spent + amount > limits["monthly"]:
                raise ValueError(
                    f"Monthly limit exceeded: spent ${monthly_spent} + "
                    f"${amount} > ${limits['monthly']} (KYC Tier {tier})")

    # ── Post-settlement recording ──────────────────────────────────────────

    def record(self, account_id: str, currency: str, amount: Decimal):
        """Record a settled outbound transaction for velocity tracking."""
        with self._lock:
            self._outbound[account_id].append(
                (Decimal(str(amount)), datetime.now(timezone.utc)))

    # ── Introspection ──────────────────────────────────────────────────────

    def get_utilisation(self, account_id: str) -> dict:
        """Return current limit utilisation as fractions (0.0-1.0)."""
        with self._lock:
            try:
                tier = self._accounts.get_account(account_id).kyc_tier
            except KeyError:
                return {}
            limits = self._tier_limits.get(tier, self._tier_limits[0])
            now    = datetime.now(timezone.utc)

            daily_spent = sum(
                a for a, ts in self._outbound[account_id]
                if ts >= now - timedelta(hours=24))
            monthly_spent = sum(
                a for a, ts in self._outbound[account_id]
                if ts >= now - timedelta(days=30))

            return {
                "tier":            tier,
                "daily_spent":     str(daily_spent),
                "daily_limit":     str(limits["daily"]),
                "daily_util":      float(daily_spent / limits["daily"])
                                   if limits["daily"] > 0 else 0.0,
                "monthly_spent":   str(monthly_spent),
                "monthly_limit":   str(limits["monthly"]),
                "monthly_util":    float(monthly_spent / limits["monthly"])
                                   if limits["monthly"] > 0 else 0.0,
                "single_limit":    str(limits["single"]),
            }

    def get_tier_limits(self, tier: int) -> dict:
        limits = self._tier_limits.get(tier, self._tier_limits[0])
        return {k: str(v) for k, v in limits.items()}

    def summary(self) -> dict:
        return {
            "tracked_accounts": len(self._outbound),
            "tier_limits": {
                str(t): {k: str(v) for k, v in l.items()}
                for t, l in self._tier_limits.items()
            },
        }
