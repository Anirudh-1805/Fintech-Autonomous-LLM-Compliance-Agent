# fintech/core/settlement_system.py
"""
Module 3 — SettlementSystem
Batch settlement with net-off clearing. Aggregates opposing flows between
counterparties within a settlement window to reduce operational overhead.
"""
import asyncio
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("SettlementSystem")


@dataclass
class SettlementRecord:
    settlement_id: str
    batch_id: str
    from_account_id: str
    to_account_id: str
    currency: str
    gross_amount: Decimal          # sum of individual transactions
    net_amount: Decimal            # after netting against opposing flows
    tx_count: int
    settled_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class SettlementBatch:
    batch_id: str
    window_start: datetime
    window_end: datetime
    records: list[SettlementRecord] = field(default_factory=list)
    total_settled: Decimal = Decimal("0")
    total_netted: Decimal = Decimal("0")   # operational savings from netting


class SettlementSystem:
    """
    Phase 1 — Core Banking: Settlement System

    - Collects transactions submitted within a time window
    - Nets opposing flows: if A→B = 500 and B→A = 300 in same window,
      only one net transfer of 200 (A→B) is executed
    - Reduces operational overhead by batching multiple transactions
    """

    def __init__(self, account_manager,
                 settlement_window_seconds: float = 5.0,
                 audit_trail=None,
                 metrics_collector=None):
        self._accounts  = account_manager
        self._audit     = audit_trail
        self._metrics   = metrics_collector
        self._window_s  = settlement_window_seconds
        self._lock      = threading.Lock()

        # pending: (from, to, currency) → list[amount]
        self._pending: dict[tuple, list] = defaultdict(list)
        self._batches: list[SettlementBatch] = []
        self._running = False
        self._task: Optional[asyncio.Task] = None

        log.info(f"SettlementSystem init  window={settlement_window_seconds}s")

    # ── Queue management ──────────────────────────────────────────────────

    def queue(self, from_account_id: str, to_account_id: str,
              currency: str, amount: Decimal):
        """Add a payment obligation to the pending queue."""
        with self._lock:
            key = (from_account_id, to_account_id, currency)
            self._pending[key].append(Decimal(str(amount)))

    # ── Batch settlement ──────────────────────────────────────────────────

    def settle_now(self) -> SettlementBatch:
        """Immediately settle all pending obligations (net-off clearing)."""
        with self._lock:
            pending = dict(self._pending)
            self._pending.clear()

        window_start = datetime.now(timezone.utc)
        batch = SettlementBatch(
            batch_id=str(uuid.uuid4()),
            window_start=window_start,
            window_end=datetime.now(timezone.utc),
        )

        # Build gross flows per (from, to, currency)
        gross: dict[tuple, Decimal] = {}
        for (frm, to, cur), amounts in pending.items():
            gross[(frm, to, cur)] = sum(amounts)

        # Net-off: find opposing pairs
        processed: set[tuple] = set()
        for (frm, to, cur), gross_amt in gross.items():
            if (frm, to, cur) in processed:
                continue
            reverse_key = (to, frm, cur)
            reverse_amt = gross.get(reverse_key, Decimal("0"))

            net = gross_amt - reverse_amt
            if net > Decimal("0"):
                self._execute_net(batch, frm, to, cur, gross_amt, net)
            elif net < Decimal("0"):
                self._execute_net(batch, to, frm, cur, reverse_amt, -net)
            # net == 0: fully offset, nothing to settle

            processed.add((frm, to, cur))
            processed.add(reverse_key)

            # Track netting savings
            batch.total_netted += min(gross_amt, reverse_amt) * 2

        batch.window_end = datetime.now(timezone.utc)
        self._batches.append(batch)

        if self._audit:
            self._audit.log_event("SETTLEMENT_BATCH", {
                "batch_id":      batch.batch_id,
                "record_count":  len(batch.records),
                "total_settled": str(batch.total_settled),
                "total_netted":  str(batch.total_netted),
            })

        log.info(f"Settlement batch {batch.batch_id[:8]}  "
                 f"records={len(batch.records)}  "
                 f"settled={batch.total_settled}  "
                 f"netted={batch.total_netted}")
        return batch

    def _execute_net(self, batch: SettlementBatch,
                     frm: str, to: str, cur: str,
                     gross: Decimal, net: Decimal):
        """Execute a single netted settlement entry."""
        from fintech.core.account_manager import Currency
        try:
            currency = Currency(cur)
            self._accounts.debit(frm, currency, net)
            self._accounts.credit(to, currency, net)

            record = SettlementRecord(
                settlement_id=str(uuid.uuid4()),
                batch_id=batch.batch_id,
                from_account_id=frm,
                to_account_id=to,
                currency=cur,
                gross_amount=gross,
                net_amount=net,
                tx_count=1,
            )
            batch.records.append(record)
            batch.total_settled += net
        except (ValueError, KeyError) as e:
            log.info(f"Settlement entry failed: {e}")

    # ── Periodic settlement loop ──────────────────────────────────────────

    async def start_periodic(self):
        """Start a background loop that settles every window seconds."""
        self._running = True
        while self._running:
            await asyncio.sleep(self._window_s)
            self.settle_now()

    def stop(self):
        self._running = False

    # ── Reporting ──────────────────────────────────────────────────────────

    def summary(self) -> dict:
        total_settled = sum(b.total_settled for b in self._batches)
        total_netted  = sum(b.total_netted  for b in self._batches)
        return {
            "batches":          len(self._batches),
            "total_settled":    str(total_settled),
            "total_netted":     str(total_netted),
            "netting_ratio":    (float(total_netted / (total_settled + total_netted))
                                 if (total_settled + total_netted) > 0 else 0.0),
        }
