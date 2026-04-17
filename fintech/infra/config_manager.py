# fintech/infra/config_manager.py
"""
ConfigManager — infrastructure utility (not counted in the 15 functional modules).
Holds all tunable parameters for the sandbox in one place.
"""
from dataclasses import dataclass, field
from decimal import Decimal


@dataclass
class KYCLimits:
    daily_limit: Decimal
    max_single_tx: Decimal
    monthly_limit: Decimal


@dataclass
class SandboxConfig:
    # ── Transaction engine ────────────────────────────────────────────────
    latency_min_ms: float = 80.0
    latency_max_ms: float = 200.0
    failure_rate: float = 0.0          # 0.0 → 1.0
    retry_max_attempts: int = 3
    retry_base_delay_s: float = 0.5

    # ── KYC tier limits ───────────────────────────────────────────────────
    kyc_limits: dict = field(default_factory=lambda: {
        0: KYCLimits(Decimal("0"),          Decimal("0"),         Decimal("0")),
        1: KYCLimits(Decimal("1000"),       Decimal("500"),       Decimal("5000")),
        2: KYCLimits(Decimal("10000"),      Decimal("5000"),      Decimal("50000")),
        3: KYCLimits(Decimal("100000"),     Decimal("50000"),     Decimal("500000")),
    })

    # ── AML engine ────────────────────────────────────────────────────────
    aml_structuring_threshold: Decimal = Decimal("9000")
    aml_structuring_upper: Decimal = Decimal("10000")
    aml_structuring_count: int = 3
    aml_velocity_window_hours: int = 24
    aml_velocity_multiplier: float = 5.0
    aml_large_tx_threshold: Decimal = Decimal("50000")
    aml_round_amount_multiple: Decimal = Decimal("1000")
    aml_round_amount_count: int = 4

    # ── Rate limiter ──────────────────────────────────────────────────────
    rate_limits_rpm: dict = field(default_factory=lambda: {
        "free":    30,
        "basic":   120,
        "premium": 600,
        "admin":   1200,
    })

    # ── Wallet / custody ──────────────────────────────────────────────────
    cold_storage_threshold: Decimal = Decimal("10000")   # BTC/ETH
    custody_timelock_hours: int = 24
    custody_required_sigs: int = 2

    # ── Settlement ────────────────────────────────────────────────────────
    settlement_window_seconds: float = 5.0

    # ── Exchange ──────────────────────────────────────────────────────────
    exchange_volatility_sigma: float = 0.02
    exchange_slippage_factor: float = 0.001   # per unit of order size

    # ── Insurance ─────────────────────────────────────────────────────────
    insurance_premium_rate: float = 0.002     # 0.2% of transaction value
    insurance_coverage_limit: Decimal = Decimal("500000")


_default_config = SandboxConfig()


def get_config() -> SandboxConfig:
    return _default_config
