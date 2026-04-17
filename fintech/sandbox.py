# fintech/sandbox.py
"""
FinTechSandbox — Main orchestrator class.
Instantiates all 15 functional modules + 3 infrastructure utilities = 18 objects.

Module map (paper §IV):
  Phase 1 (Core Banking):        AccountManager, TransactionEngine, SettlementSystem
  Phase 2 (Compliance):          KYCService, AMLEngine, LimitsManager
  Phase 3 (Digital Assets):      WalletManager, ExchangeEngine, CustodyService
  Phase 4 (Observability):       AuditTrail, MetricsCollector, RateLimiter
  Phase 5 (API Gateway):         BankingAPI, CryptoAPI, AdminAPI
  Terminal sinks (in 15):        InsuranceModule, ReportingModule
  Infrastructure (NOT in 15):    ConfigManager, EventBus, LoggingService
"""
from decimal import Decimal

# Infrastructure (3 — not counted in functional modules)
from fintech.infra.config_manager import get_config
from fintech.infra.event_bus      import EventBus
from fintech.infra.logging_service import get_logger

# Phase 1 — Core Banking (3)
from fintech.core.account_manager    import AccountManager
from fintech.core.transaction_engine import TransactionEngine
from fintech.core.settlement_system  import SettlementSystem

# Phase 2 — Regulatory Compliance (3)
from fintech.compliance.kyc_service    import KYCService
from fintech.compliance.aml_engine     import AMLEngine
from fintech.compliance.limits_manager import LimitsManager

# Phase 3 — Digital Asset Infrastructure (3)
from fintech.crypto.wallet_manager  import WalletManager
from fintech.crypto.exchange_engine import ExchangeEngine
from fintech.crypto.custody_service import CustodyService

# Phase 4 — Observability (3)
from fintech.observability.audit_trail       import AuditTrail
from fintech.observability.metrics_collector import MetricsCollector
from fintech.observability.rate_limiter      import RateLimiter

# Phase 5 — API Gateway (3)
from fintech.gateway.api_gateway import BankingAPI, CryptoAPI, AdminAPI

# Terminal sinks (2 — counted in 15)
from fintech.services.insurance  import InsuranceModule
from fintech.services.reporting  import ReportingModule

log = get_logger("FinTechSandbox")


class FinTechSandbox:
    """
    Central orchestrator for the FinTech research sandbox.

    Instantiates 18 Python objects:
      - 15 functional modules (the "15-module architecture")
      - 3 infrastructure utilities (config, event bus, logger)

    All modules are wired together at construction time.
    The API gateway (banking_api, crypto_api, admin_api) is the sole
    external interface — no module exposes public state directly.
    """

    def __init__(self, config=None, failure_rate: float = 0.0,
                 latency_min_ms: float = 80.0, latency_max_ms: float = 200.0):

        # ── Infrastructure (not counted in 15) ──────────────────────────
        self.config     = config or get_config()
        self.event_bus  = EventBus()             # Infra 1
        # (LoggingService is module-level singletons via get_logger)  # Infra 2/3

        log.info("=" * 60)
        log.info("Initialising FinTechSandbox — 15-module architecture")
        log.info("=" * 60)

        # ── Phase 4: Observability (init first — other modules depend on it) ──
        self.audit_trail        = AuditTrail()          # Module 10
        self.metrics_collector  = MetricsCollector()    # Module 11
        self.rate_limiter       = RateLimiter(          # Module 12
            tier_limits=self.config.rate_limits_rpm)

        # ── Phase 1: Core Banking ────────────────────────────────────────
        self.account_manager = AccountManager()          # Module 1

        # Phase 2 first pass (LimitsManager needed by TransactionEngine)
        self.limits_manager = LimitsManager(             # Module 6
            account_manager=self.account_manager)

        self.aml_engine = AMLEngine(                     # Module 5
            structuring_threshold=self.config.aml_structuring_threshold,
            structuring_upper    =self.config.aml_structuring_upper,
            structuring_count    =self.config.aml_structuring_count,
            velocity_window_hours=self.config.aml_velocity_window_hours,
            velocity_multiplier  =self.config.aml_velocity_multiplier,
            large_tx_threshold   =self.config.aml_large_tx_threshold,
            round_amount_multiple=self.config.aml_round_amount_multiple,
            round_amount_count   =self.config.aml_round_amount_count,
            audit_trail          =self.audit_trail,
            event_bus            =self.event_bus,
        )

        self.transaction_engine = TransactionEngine(     # Module 2
            account_manager   =self.account_manager,
            latency_min_ms    =latency_min_ms,
            latency_max_ms    =latency_max_ms,
            failure_rate      =failure_rate,
            retry_max_attempts=self.config.retry_max_attempts,
            retry_base_delay_s=self.config.retry_base_delay_s,
            audit_trail       =self.audit_trail,
            metrics_collector =self.metrics_collector,
            aml_engine        =self.aml_engine,
            limits_manager    =self.limits_manager,
            event_bus         =self.event_bus,
        )

        self.settlement_system = SettlementSystem(       # Module 3
            account_manager   =self.account_manager,
            settlement_window_seconds=self.config.settlement_window_seconds,
            audit_trail       =self.audit_trail,
            metrics_collector =self.metrics_collector,
        )

        # ── Phase 2: Compliance ──────────────────────────────────────────
        self.kyc_service = KYCService(                   # Module 4
            account_manager=self.account_manager,
            audit_trail    =self.audit_trail,
            event_bus      =self.event_bus,
        )

        # ── Phase 3: Digital Assets ──────────────────────────────────────
        self.wallet_manager = WalletManager(             # Module 7
            cold_storage_threshold=self.config.cold_storage_threshold,
            audit_trail           =self.audit_trail,
        )

        self.exchange_engine = ExchangeEngine(           # Module 8
            volatility_sigma =self.config.exchange_volatility_sigma,
            slippage_factor  =self.config.exchange_slippage_factor,
            audit_trail      =self.audit_trail,
            event_bus        =self.event_bus,
        )

        self.custody_service = CustodyService(           # Module 9
            required_sigs =self.config.custody_required_sigs,
            timelock_hours=self.config.custody_timelock_hours,
            wallet_manager=self.wallet_manager,
            audit_trail   =self.audit_trail,
            event_bus     =self.event_bus,
        )

        # ── Phase 5: API Gateway ─────────────────────────────────────────
        self.banking_api = BankingAPI(self)              # Module 13
        self.crypto_api  = CryptoAPI(self)               # Module 14
        self.admin_api   = AdminAPI(self)                # Module 15

        # ── Terminal Sinks ───────────────────────────────────────────────
        self.insurance_module = InsuranceModule(         # Sink 1
            premium_rate   =self.config.insurance_premium_rate,
            coverage_limit =self.config.insurance_coverage_limit,
        )
        self.reporting_module = ReportingModule()        # Sink 2

        self.audit_trail.log_event("SANDBOX_INITIALISED", {
            "modules":          15,
            "failure_rate":     failure_rate,
            "latency_range_ms": f"{latency_min_ms}-{latency_max_ms}",
        })

        log.info("FinTechSandbox ready  (15 modules + 2 sinks + 3 infra = 20 objects)")

    # ── Convenience helpers ────────────────────────────────────────────────

    async def run_batch(self, transfers: list[dict]) -> list:
        """Execute a batch of transfers concurrently via asyncio."""
        import asyncio
        tasks = [
            self.banking_api.transfer(
                from_account_id=t["from"],
                to_account_id  =t["to"],
                amount         =t["amount"],
                currency       =t.get("currency", "USD"),
                memo           =t.get("memo", ""),
                caller_id      =t.get("caller_id", "batch"),
            )
            for t in transfers
        ]
        return await asyncio.gather(*tasks, return_exceptions=True)

    def setup_test_accounts(self, n_accounts: int = 12,
                            initial_usd: float = 100_000.0,
                            kyc_tier: int = 3) -> list[str]:
        """Quick-setup helper: create N accounts at a given KYC tier."""
        account_ids = []
        for i in range(n_accounts):
            result = self.banking_api.create_account(
                owner_name=f"TestAccount_{i:03d}",
                kyc_tier=kyc_tier,
                initial_usd=initial_usd,
                caller_id="setup",
            )
            account_ids.append(result["account_id"])
        return account_ids

    def dashboard(self) -> str:
        """Return a human-readable system dashboard for agent consumption."""
        lines = [
            "=== FinTech Sandbox Dashboard ===",
            "",
            self.metrics_collector.format_dashboard(),
            "",
            "=== Account Summary ===",
        ]
        acct_sum = self.account_manager.summary()
        lines.append(f"  Total: {acct_sum['total_accounts']}  "
                     f"Active: {acct_sum['active']}  "
                     f"Frozen: {acct_sum['frozen']}  "
                     f"Closed: {acct_sum['closed']}")
        lines.append("")
        lines.append("=== AML Summary ===")
        aml_sum = self.aml_engine.summary()
        lines.append(f"  Open Alerts: {aml_sum['open']}")
        lines.append(f"  By Pattern: {aml_sum['by_pattern']}")
        lines.append(f"  By Severity: {aml_sum['by_severity']}")
        lines.append("")
        lines.append(f"=== Audit Chain ===")
        audit_sum = self.audit_trail.summary()
        lines.append(f"  Entries: {audit_sum['total_entries']}  "
                     f"Valid: {audit_sum['chain_valid']}")
        return "\n".join(lines)
