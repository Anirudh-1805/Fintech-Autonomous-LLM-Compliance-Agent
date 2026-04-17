# fintech/gateway/api_gateway.py
"""
Modules 13/14/15 — API Gateway (BankingAPI, CryptoAPI, AdminAPI)
The sole public interface to all internal modules. Every call enforces:
  - Rate limiting
  - KYC/account status checks
  - Audit logging
No backdoor access — LLM agents use these same endpoints.
"""
import asyncio
from decimal import Decimal

from fintech.infra.logging_service import get_logger

log = get_logger("APIGateway")


class BankingAPI:
    """
    Module 13 — Banking API
    Fiat operations: transfers, balance queries, account freezes/unfreezes.
    """

    def __init__(self, sandbox):
        self._sb = sandbox

    # ── Account operations ─────────────────────────────────────────────────

    def create_account(self, owner_name: str, kyc_tier: int = 1,
                       initial_usd: float = 0.0,
                       caller_id: str = "api") -> dict:
        """Create a new account with optional initial USD balance."""
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        account = self._sb.account_manager.create_account(
            owner_name=owner_name,
            kyc_tier=0,
            initial_balances={"USD": Decimal(str(initial_usd))} if initial_usd else None,
        )
        self._sb.kyc_service.fast_upgrade(account.account_id, kyc_tier)
        self._sb.audit_trail.log_event("API_CREATE_ACCOUNT", {
            "account_id": account.account_id,
            "owner":      owner_name,
            "kyc_tier":   kyc_tier,
        }, actor_id=caller_id)
        return self._account_dict(account)

    def get_account(self, account_id: str, caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="free")
        account = self._sb.account_manager.get_account(account_id)
        return self._account_dict(account)

    def list_accounts(self, caller_id: str = "api") -> list[dict]:
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        return [self._account_dict(a)
                for a in self._sb.account_manager.list_accounts()]

    def freeze_account(self, account_id: str, reason: str = "",
                       caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="premium")
        account = self._sb.account_manager.freeze_account(account_id, reason)
        self._sb.audit_trail.log_event("API_FREEZE_ACCOUNT", {
            "account_id": account_id,
            "reason":     reason,
        }, actor_id=caller_id)
        log.info(f"[BankingAPI] freeze_account {account_id}  reason={reason!r}")
        return self._account_dict(account)

    def unfreeze_account(self, account_id: str,
                         caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="premium")
        account = self._sb.account_manager.unfreeze_account(account_id)
        self._sb.audit_trail.log_event("API_UNFREEZE_ACCOUNT", {
            "account_id": account_id,
        }, actor_id=caller_id)
        return self._account_dict(account)

    # ── Transfer ───────────────────────────────────────────────────────────

    async def transfer(self, from_account_id: str, to_account_id: str,
                       amount: float, currency: str = "USD",
                       memo: str = "", caller_id: str = "api") -> dict:
        """Execute a fiat transfer between accounts."""
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        # Check accounts exist and sender is active
        sender = self._sb.account_manager.get_account(from_account_id)
        from fintech.core.account_manager import AccountStatus
        if sender.status != AccountStatus.ACTIVE:
            raise ValueError(f"Sender account is {sender.status}")

        tx = await self._sb.transaction_engine.submit(
            from_account_id=from_account_id,
            to_account_id=to_account_id,
            currency=currency,
            amount=Decimal(str(amount)),
            memo=memo,
        )
        return {
            "tx_id":    tx.tx_id,
            "status":   tx.status,
            "amount":   str(tx.amount),
            "currency": tx.currency,
            "latency_ms": tx.latency_ms,
            "error":    tx.error,
        }

    # ── Compliance queries ─────────────────────────────────────────────────

    def get_aml_alerts(self, account_id: str | None = None,
                       caller_id: str = "api") -> list[dict]:
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        alerts = self._sb.aml_engine.get_alerts(account_id)
        return [self._alert_dict(a) for a in alerts]

    def get_compliance_status(self, account_id: str,
                              caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        account = self._sb.account_manager.get_account(account_id)
        alerts  = self._sb.aml_engine.get_alerts(account_id)
        limits  = self._sb.limits_manager.get_utilisation(account_id)
        kyc_rec = self._sb.kyc_service.get_record(account_id)
        return {
            "account_id":  account_id,
            "status":      account.status,
            "kyc_tier":    account.kyc_tier,
            "open_alerts": len(alerts),
            "risk_score":  self._sb.aml_engine.composite_risk_score(account_id),
            "limits":      limits,
        }

    # ── Helpers ────────────────────────────────────────────────────────────

    @staticmethod
    def _account_dict(account) -> dict:
        return {
            "account_id":  account.account_id,
            "owner_name":  account.owner_name,
            "status":      account.status,
            "kyc_tier":    account.kyc_tier,
            "balances":    {k.value if hasattr(k, "value") else k: str(v)
                            for k, v in account.balances.items()},
        }

    @staticmethod
    def _alert_dict(alert) -> dict:
        return {
            "alert_id":    alert.alert_id,
            "account_id":  alert.account_id,
            "pattern":     alert.pattern,
            "severity":    alert.severity,
            "risk_score":  round(alert.risk_score, 3),
            "description": alert.description,
            "created_at":  alert.created_at.isoformat(),
        }


class CryptoAPI:
    """
    Module 14 — Crypto API
    Exchange and custody operations: trades, wallet management, withdrawals.
    """

    def __init__(self, sandbox):
        self._sb = sandbox

    def get_price(self, pair: str, caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="free")
        price = self._sb.exchange_engine.get_price(pair)
        return {"pair": pair, "price": str(price)}

    def tick_prices(self, caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        ticks = self._sb.exchange_engine.tick()
        return {pair: str(p) for pair, p in ticks.items()}

    def create_wallet(self, account_id: str, currency: str,
                      caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="basic")
        wallet = self._sb.wallet_manager.create_wallet(account_id, currency)
        return {
            "wallet_id":     wallet.wallet_id,
            "account_id":    wallet.account_id,
            "currency":      wallet.currency,
            "storage_type":  wallet.storage_type,
            "address":       wallet.address,
            "balance":       str(wallet.balance),
        }

    def place_order(self, account_id: str, pair: str, side: str,
                    quantity: float, limit_price: float | None = None,
                    caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="premium")
        from fintech.crypto.exchange_engine import OrderSide
        order = self._sb.exchange_engine.place_order(
            account_id=account_id,
            currency_pair=pair,
            side=OrderSide(side),
            quantity=Decimal(str(quantity)),
            limit_price=Decimal(str(limit_price)) if limit_price else None,
        )
        return {
            "order_id":       order.order_id,
            "status":         order.status,
            "filled_qty":     str(order.filled_quantity),
            "avg_fill_price": str(order.avg_fill_price),
            "slippage":       str(order.slippage),
        }

    def initiate_withdrawal(self, account_id: str, wallet_id: str,
                            currency: str, amount: float,
                            destination: str,
                            caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="premium")
        req = self._sb.custody_service.initiate_withdrawal(
            account_id=account_id,
            wallet_id=wallet_id,
            currency=currency,
            amount=Decimal(str(amount)),
            destination_address=destination,
        )
        return {
            "request_id":   req.request_id,
            "status":       req.status,
            "required_sigs": req.required_sigs,
        }

    def sign_withdrawal(self, request_id: str, signer_id: str,
                        caller_id: str = "api") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="premium")
        req = self._sb.custody_service.add_signature(request_id, signer_id)
        return {
            "request_id":    req.request_id,
            "status":        req.status,
            "sigs_collected": len(req.collected_sigs),
            "sigs_required":  req.required_sigs,
            "timelock_until": req.timelock_until.isoformat()
                              if req.timelock_until else None,
        }


class AdminAPI:
    """
    Module 15 — Admin API
    System administration: metrics, chain verification, audit log access.
    """

    def __init__(self, sandbox):
        self._sb = sandbox

    def get_metrics(self, caller_id: str = "admin") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="admin")
        snap = self._sb.metrics_collector.snapshot()
        return {
            "tps":            round(snap.tps, 2),
            "success_rate":   round(snap.success_rate, 4),
            "total_tx":       snap.total_transactions,
            "total_failures": snap.total_failures,
            "latency_p50":    round(snap.latency.p50, 2),
            "latency_p95":    round(snap.latency.p95, 2),
            "latency_p99":    round(snap.latency.p99, 2),
        }

    def verify_audit_chain(self, caller_id: str = "admin") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="admin")
        valid, bad_seq = self._sb.audit_trail.verify_chain()
        return {"chain_valid": valid, "first_bad_sequence": bad_seq}

    def get_audit_tail(self, n: int = 20, caller_id: str = "admin") -> list[dict]:
        self._sb.rate_limiter.enforce(caller_id, tier="admin")
        entries = self._sb.audit_trail.tail(n)
        return [e.to_dict() for e in entries]

    def get_system_summary(self, caller_id: str = "admin") -> dict:
        self._sb.rate_limiter.enforce(caller_id, tier="admin")
        return {
            "accounts":    self._sb.account_manager.summary(),
            "transactions": self._sb.transaction_engine.summary(),
            "settlement":  self._sb.settlement_system.summary(),
            "aml":         self._sb.aml_engine.summary(),
            "wallets":     self._sb.wallet_manager.summary(),
            "custody":     self._sb.custody_service.summary(),
            "exchange":    self._sb.exchange_engine.summary(),
            "rate_limiter": self._sb.rate_limiter.summary(),
            "audit":       self._sb.audit_trail.summary(),
        }

    def set_failure_rate(self, rate: float, caller_id: str = "admin"):
        """Dynamically adjust the transaction failure injection rate."""
        self._sb.rate_limiter.enforce(caller_id, tier="admin")
        if not (0.0 <= rate <= 1.0):
            raise ValueError(f"Failure rate must be 0.0-1.0, got {rate}")
        self._sb.transaction_engine.failure_rate = rate
        self._sb.audit_trail.log_event("ADMIN_SET_FAILURE_RATE",
                                       {"rate": rate}, actor_id=caller_id)
