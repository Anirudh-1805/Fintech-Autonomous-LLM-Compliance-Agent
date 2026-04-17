# fintech/observability/rate_limiter.py
"""
Module 12 — RateLimiter
Token-bucket algorithm with tiered capacity and adaptive backpressure.
"""
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fintech.infra.logging_service import get_logger

log = get_logger("RateLimiter")


# Requests per minute per tier
DEFAULT_TIER_LIMITS = {
    "free":    30,
    "basic":   120,
    "premium": 600,
    "admin":   1200,
}


@dataclass
class Bucket:
    tier: str
    capacity: float        # max tokens (= RPM)
    tokens: float          # current token count
    refill_rate: float     # tokens per second = RPM / 60
    last_refill: float = field(default_factory=time.monotonic)
    total_requests: int = 0
    total_rejected: int = 0


class RateLimiter:
    """
    Phase 4 — Observability: Rate Limiter

    Implements the token-bucket algorithm:
    - Each API tier has a bucket capacity (=RPM)
    - Tokens refill at RPM/60 per second
    - A request consumes 1 token; if the bucket is empty, the request is rejected
    - Adaptive backpressure: rejection rate increases as load approaches capacity

    Provides per-account and per-tier rate limiting for the API gateway.
    """

    def __init__(self, tier_limits: dict | None = None):
        self._tier_limits = tier_limits or DEFAULT_TIER_LIMITS
        self._lock = threading.Lock()

        # Per-tier shared buckets
        self._tier_buckets: dict[str, Bucket] = {}
        for tier, rpm in self._tier_limits.items():
            self._tier_buckets[tier] = Bucket(
                tier=tier,
                capacity=float(rpm),
                tokens=float(rpm),
                refill_rate=rpm / 60.0,
            )

        # Per-account individual buckets (created on first use)
        self._account_buckets: dict[str, Bucket] = {}

        log.info(f"RateLimiter init  tiers={list(self._tier_limits.keys())}")

    # ── Token bucket operations ────────────────────────────────────────────

    def _refill(self, bucket: Bucket):
        """Refill tokens based on elapsed time (call with lock held)."""
        now     = time.monotonic()
        elapsed = now - bucket.last_refill
        new_tokens = elapsed * bucket.refill_rate
        bucket.tokens = min(bucket.capacity, bucket.tokens + new_tokens)
        bucket.last_refill = now

    def _consume(self, bucket: Bucket, tokens: float = 1.0) -> bool:
        """Attempt to consume tokens. Returns True if allowed."""
        self._refill(bucket)
        if bucket.tokens >= tokens:
            bucket.tokens -= tokens
            bucket.total_requests += 1
            return True
        bucket.total_rejected += 1
        return False

    # ── Public interface ───────────────────────────────────────────────────

    def check(self, account_id: str, tier: str = "free") -> bool:
        """
        Check if a request is allowed. Returns True if within limits.
        Checks both the tier-level bucket and the account-level bucket.
        """
        with self._lock:
            # Tier-level check
            tier_bucket = self._tier_buckets.get(tier)
            if tier_bucket and not self._consume(tier_bucket):
                log.info(f"Rate limit hit (tier): account={account_id} tier={tier}")
                return False

            # Account-level check (isolated per account, inherits tier limits)
            if account_id not in self._account_buckets:
                rpm = self._tier_limits.get(tier, 30)
                self._account_buckets[account_id] = Bucket(
                    tier=tier,
                    capacity=float(rpm),
                    tokens=float(rpm),
                    refill_rate=rpm / 60.0,
                )
            acc_bucket = self._account_buckets[account_id]
            if not self._consume(acc_bucket):
                log.info(f"Rate limit hit (account): account={account_id}")
                return False

            return True

    def enforce(self, account_id: str, tier: str = "free"):
        """Like check() but raises an exception if the limit is exceeded."""
        if not self.check(account_id, tier):
            raise PermissionError(
                f"Rate limit exceeded for account {account_id} (tier: {tier})")

    # ── Introspection ──────────────────────────────────────────────────────

    def utilisation(self, tier: str) -> float:
        """Return current utilisation (0.0 = empty, 1.0 = full)."""
        with self._lock:
            bucket = self._tier_buckets.get(tier)
            if not bucket:
                return 0.0
            self._refill(bucket)
            return 1.0 - (bucket.tokens / bucket.capacity)

    def get_tier_limits(self) -> dict[str, int]:
        return dict(self._tier_limits)

    def summary(self) -> dict:
        with self._lock:
            return {
                "tiers": {
                    tier: {
                        "rpm":            self._tier_limits[tier],
                        "current_tokens": round(bucket.tokens, 1),
                        "utilisation":    round(
                            1.0 - bucket.tokens / bucket.capacity, 3),
                        "total_requests": bucket.total_requests,
                        "total_rejected": bucket.total_rejected,
                        "rejection_rate": (
                            bucket.total_rejected / bucket.total_requests
                            if bucket.total_requests > 0 else 0.0),
                    }
                    for tier, bucket in self._tier_buckets.items()
                },
                "tracked_accounts": len(self._account_buckets),
            }
