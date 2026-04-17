# fintech/core/transaction_engine.py
"""
Module 2 — TransactionEngine
Asyncio-based transaction processing with configurable latency simulation,
stochastic failure injection, exponential backoff retry, and idempotency keys.
"""
import asyncio
import hashlib
import random
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("TransactionEngine")


class TxStatus(str, Enum):
    PENDING   = "pending"
    SETTLED   = "settled"
    FAILED    = "failed"
    RETRYING  = "retrying"


@dataclass
class Transaction:
    tx_id: str
    idempotency_key: str
    from_account_id: str
    to_account_id: str
    currency: str
    amount: Decimal
    memo: str = ""
    status: TxStatus = TxStatus.PENDING
    attempts: int = 0
    latency_ms: float = 0.0
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    settled_at: Optional[datetime] = None
    error: Optional[str] = None


class TransactionEngine:
    """
    Phase 1 — Core Banking: Transaction Engine

    - Asynchronous processing via asyncio
    - Configurable latency simulation (uniform random between bounds)
    - Stochastic failure injection at configurable rate
    - Exponential backoff with jitter on failures (max k retries)
    - Idempotency keys prevent double-processing
    """

    def __init__(self,
                 account_manager,
                 latency_min_ms: float = 80.0,
                 latency_max_ms: float = 200.0,
                 failure_rate: float = 0.0,
                 retry_max_attempts: int = 3,
                 retry_base_delay_s: float = 0.5,
                 audit_trail=None,
                 metrics_collector=None,
                 aml_engine=None,
                 limits_manager=None,
                 event_bus=None):
        self._accounts    = account_manager
        self._audit       = audit_trail
        self._metrics     = metrics_collector
        self._aml         = aml_engine
        self._limits      = limits_manager
        self._events      = event_bus

        self.latency_min_ms     = latency_min_ms
        self.latency_max_ms     = latency_max_ms
        self.failure_rate       = failure_rate
        self.retry_max_attempts = retry_max_attempts
        self.retry_base_delay_s = retry_base_delay_s

        self._idempotency_log: dict[str, str] = {}   # key → tx_id
        self._transactions: dict[str, Transaction] = {}

        log.info(f"TransactionEngine init  failure_rate={failure_rate:.0%}  "
                 f"latency={latency_min_ms}-{latency_max_ms}ms")

    # ── Public API ─────────────────────────────────────────────────────────

    async def submit(self,
                     from_account_id: str,
                     to_account_id: str,
                     currency: str,
                     amount: Decimal,
                     memo: str = "",
                     idempotency_key: str | None = None) -> Transaction:
        """Submit and process a transaction. Returns final Transaction object."""
        if idempotency_key and idempotency_key in self._idempotency_log:
            existing_tx_id = self._idempotency_log[idempotency_key]
            log.info(f"Idempotent replay: {idempotency_key} → {existing_tx_id}")
            return self._transactions[existing_tx_id]

        tx_id = str(uuid.uuid4())
        idem  = idempotency_key or hashlib.sha256(
            f"{from_account_id}{to_account_id}{currency}{amount}{time.time()}".encode()
        ).hexdigest()

        tx = Transaction(
            tx_id=tx_id,
            idempotency_key=idem,
            from_account_id=from_account_id,
            to_account_id=to_account_id,
            currency=currency,
            amount=Decimal(str(amount)),
            memo=memo,
        )
        self._transactions[tx_id] = tx
        self._idempotency_log[idem] = tx_id

        # Pre-flight: limits check
        if self._limits:
            try:
                self._limits.check(from_account_id, currency, tx.amount)
            except ValueError as e:
                tx.status = TxStatus.FAILED
                tx.error  = str(e)
                return tx

        await self._process_with_retry(tx)
        return tx

    def get_transaction(self, tx_id: str) -> Transaction:
        if tx_id not in self._transactions:
            raise KeyError(f"Transaction not found: {tx_id}")
        return self._transactions[tx_id]

    def list_transactions(self, account_id: str | None = None) -> list[Transaction]:
        txs = list(self._transactions.values())
        if account_id:
            txs = [t for t in txs
                   if t.from_account_id == account_id
                   or t.to_account_id   == account_id]
        return txs

    # ── Processing pipeline ────────────────────────────────────────────────

    async def _process_with_retry(self, tx: Transaction):
        """Attempt to process with exponential backoff up to max_retries."""
        for attempt in range(1, self.retry_max_attempts + 1):
            tx.attempts = attempt
            tx.status   = TxStatus.RETRYING if attempt > 1 else TxStatus.PENDING
            success     = await self._attempt(tx)
            if success:
                return
            if attempt < self.retry_max_attempts:
                delay = self.retry_base_delay_s * (2 ** (attempt - 1))
                jitter = random.uniform(0, delay * 0.3)
                await asyncio.sleep(delay + jitter)

        tx.status = TxStatus.FAILED
        tx.error  = tx.error or "Max retries exceeded"
        if self._metrics:
            self._metrics.record_failure()
        if self._events:
            await self._events.publish_async("transaction.failed", tx=tx)
        log.info(f"TX {tx.tx_id[:8]} FAILED after {tx.attempts} attempts")

    async def _attempt(self, tx: Transaction) -> bool:
        """Single processing attempt. Returns True on success."""
        t_start = time.perf_counter()

        # Simulated network latency
        latency = random.uniform(self.latency_min_ms, self.latency_max_ms) / 1000.0
        await asyncio.sleep(latency)

        # Stochastic failure injection
        if random.random() < self.failure_rate:
            tx.error = "Simulated network failure"
            return False

        # Execute balance mutation
        try:
            from fintech.core.account_manager import Currency
            cur = Currency(tx.currency)
            self._accounts.debit(tx.from_account_id,  cur, tx.amount)
            self._accounts.credit(tx.to_account_id, cur, tx.amount)
        except (ValueError, KeyError) as e:
            tx.error  = str(e)
            tx.status = TxStatus.FAILED
            return False

        # Finalise
        elapsed_ms = (time.perf_counter() - t_start) * 1000
        tx.latency_ms = elapsed_ms
        tx.status     = TxStatus.SETTLED
        tx.settled_at = datetime.now(timezone.utc)
        tx.error      = None

        # Side effects
        if self._aml:
            self._aml.analyse(tx)
        if self._limits:
            self._limits.record(tx.from_account_id, tx.currency, tx.amount)
        if self._audit:
            self._audit.log_event("TRANSACTION_SETTLED", {
                "tx_id":    tx.tx_id,
                "from":     tx.from_account_id,
                "to":       tx.to_account_id,
                "currency": tx.currency,
                "amount":   str(tx.amount),
            })
        if self._metrics:
            self._metrics.record_transaction(elapsed_ms)
        if self._events:
            await self._events.publish_async("transaction.settled", tx=tx)

        log.info(f"TX {tx.tx_id[:8]} settled  {tx.amount} {tx.currency}  "
                 f"latency={elapsed_ms:.1f}ms")
        return True

    # ── Reporting ──────────────────────────────────────────────────────────

    def summary(self) -> dict:
        txs = list(self._transactions.values())
        return {
            "total":    len(txs),
            "settled":  sum(1 for t in txs if t.status == TxStatus.SETTLED),
            "failed":   sum(1 for t in txs if t.status == TxStatus.FAILED),
            "pending":  sum(1 for t in txs if t.status == TxStatus.PENDING),
        }
