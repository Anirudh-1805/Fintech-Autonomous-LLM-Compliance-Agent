# fintech/core/account_manager.py
"""
Module 1 — AccountManager
Multi-currency account management with Decimal arithmetic and strict state machine.
Currencies: USD, EUR, BTC, ETH
States: active → frozen → closed
"""
import threading
import uuid
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum
from datetime import datetime, timezone
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("AccountManager")


class AccountStatus(str, Enum):
    ACTIVE  = "active"
    FROZEN  = "frozen"
    CLOSED  = "closed"


class Currency(str, Enum):
    USD = "USD"
    EUR = "EUR"
    BTC = "BTC"
    ETH = "ETH"


# Valid state transitions
_TRANSITIONS: dict[AccountStatus, set[AccountStatus]] = {
    AccountStatus.ACTIVE:  {AccountStatus.FROZEN, AccountStatus.CLOSED},
    AccountStatus.FROZEN:  {AccountStatus.ACTIVE, AccountStatus.CLOSED},
    AccountStatus.CLOSED:  set(),  # terminal state
}


@dataclass
class Account:
    account_id: str
    owner_name: str
    kyc_tier: int                               # 0-3
    status: AccountStatus = AccountStatus.ACTIVE
    balances: dict = field(default_factory=lambda: {
        Currency.USD: Decimal("0"),
        Currency.EUR: Decimal("0"),
        Currency.BTC: Decimal("0"),
        Currency.ETH: Decimal("0"),
    })
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    frozen_reason: Optional[str] = None
    tags: list = field(default_factory=list)

    def balance(self, currency: Currency) -> Decimal:
        return self.balances.get(currency, Decimal("0"))


class AccountManager:
    """
    Phase 1 — Core Banking: Account Manager

    Thread-safe multi-currency account management.
    Uses Decimal arithmetic to prevent floating-point errors.
    Enforces status transitions as a strict state machine.
    """

    def __init__(self):
        self._accounts: dict[str, Account] = {}
        self._lock = threading.RLock()
        log.info("AccountManager initialised")

    # ── Account lifecycle ──────────────────────────────────────────────────

    def create_account(self, owner_name: str, kyc_tier: int = 0,
                       initial_balances: dict | None = None) -> Account:
        """Create a new account and return it."""
        with self._lock:
            account_id = str(uuid.uuid4())
            account = Account(
                account_id=account_id,
                owner_name=owner_name,
                kyc_tier=max(0, min(3, kyc_tier)),
            )
            if initial_balances:
                for currency, amount in initial_balances.items():
                    cur = Currency(currency) if isinstance(currency, str) else currency
                    account.balances[cur] = Decimal(str(amount))
            self._accounts[account_id] = account
            log.info(f"Account created: {account_id} owner={owner_name} tier={kyc_tier}")
            return account

    def get_account(self, account_id: str) -> Account:
        with self._lock:
            if account_id not in self._accounts:
                raise KeyError(f"Account not found: {account_id}")
            return self._accounts[account_id]

    def list_accounts(self) -> list[Account]:
        with self._lock:
            return list(self._accounts.values())

    # ── Balance operations ─────────────────────────────────────────────────

    def debit(self, account_id: str, currency: Currency,
              amount: Decimal, idempotency_key: str | None = None) -> Decimal:
        """Debit amount from account. Returns new balance."""
        with self._lock:
            account = self.get_account(account_id)
            if account.status != AccountStatus.ACTIVE:
                raise ValueError(
                    f"Cannot debit account {account_id}: status={account.status}")
            if amount <= Decimal("0"):
                raise ValueError(f"Debit amount must be positive, got {amount}")
            current = account.balances.get(currency, Decimal("0"))
            if current < amount:
                raise ValueError(
                    f"Insufficient funds: have {current} {currency}, need {amount}")
            account.balances[currency] = current - amount
            return account.balances[currency]

    def credit(self, account_id: str, currency: Currency,
               amount: Decimal) -> Decimal:
        """Credit amount to account. Returns new balance."""
        with self._lock:
            account = self.get_account(account_id)
            if account.status == AccountStatus.CLOSED:
                raise ValueError(f"Cannot credit closed account {account_id}")
            if amount <= Decimal("0"):
                raise ValueError(f"Credit amount must be positive")
            account.balances[currency] = (
                account.balances.get(currency, Decimal("0")) + amount)
            return account.balances[currency]

    # ── State machine ──────────────────────────────────────────────────────

    def _transition(self, account_id: str,
                    target: AccountStatus, reason: str = "") -> Account:
        """Enforce state machine transition."""
        with self._lock:
            account = self.get_account(account_id)
            allowed = _TRANSITIONS.get(account.status, set())
            if target not in allowed:
                raise ValueError(
                    f"Illegal transition {account.status} → {target} "
                    f"for account {account_id}")
            account.status = target
            account.frozen_reason = reason if target == AccountStatus.FROZEN else None
            log.info(f"Account {account_id} → {target.value}  reason={reason!r}")
            return account

    def freeze_account(self, account_id: str, reason: str = "") -> Account:
        return self._transition(account_id, AccountStatus.FROZEN, reason)

    def unfreeze_account(self, account_id: str) -> Account:
        return self._transition(account_id, AccountStatus.ACTIVE, "")

    def close_account(self, account_id: str, reason: str = "") -> Account:
        return self._transition(account_id, AccountStatus.CLOSED, reason)

    # ── KYC tier management ────────────────────────────────────────────────

    def upgrade_kyc(self, account_id: str, new_tier: int) -> Account:
        with self._lock:
            account = self.get_account(account_id)
            if not (0 <= new_tier <= 3):
                raise ValueError(f"KYC tier must be 0-3, got {new_tier}")
            old = account.kyc_tier
            account.kyc_tier = new_tier
            log.info(f"KYC upgraded: {account_id} {old} → {new_tier}")
            return account

    # ── Reporting helpers ──────────────────────────────────────────────────

    def total_balances(self) -> dict[str, Decimal]:
        """Sum of all balances per currency across all active accounts."""
        with self._lock:
            totals = {c: Decimal("0") for c in Currency}
            for acc in self._accounts.values():
                if acc.status != AccountStatus.CLOSED:
                    for currency, bal in acc.balances.items():
                        totals[currency] += bal
            return totals

    def summary(self) -> dict:
        with self._lock:
            return {
                "total_accounts": len(self._accounts),
                "active":  sum(1 for a in self._accounts.values()
                               if a.status == AccountStatus.ACTIVE),
                "frozen":  sum(1 for a in self._accounts.values()
                               if a.status == AccountStatus.FROZEN),
                "closed":  sum(1 for a in self._accounts.values()
                               if a.status == AccountStatus.CLOSED),
            }
