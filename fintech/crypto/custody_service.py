# fintech/crypto/custody_service.py
"""
Module 9 — CustodyService
Multi-signature approvals for cold-storage extractions with configurable
time-lock delays (default: 24 hours).
"""
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("CustodyService")


class WithdrawalStatus(str, Enum):
    PENDING_SIGS  = "pending_signatures"
    PENDING_LOCK  = "pending_timelock"
    APPROVED      = "approved"
    EXECUTED      = "executed"
    REJECTED      = "rejected"
    EXPIRED       = "expired"


@dataclass
class WithdrawalRequest:
    request_id: str
    account_id: str
    wallet_id: str
    currency: str
    amount: Decimal
    destination_address: str
    required_sigs: int
    collected_sigs: list[str] = field(default_factory=list)
    status: WithdrawalStatus = WithdrawalStatus.PENDING_SIGS
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    timelock_until: Optional[datetime] = None
    executed_at: Optional[datetime] = None
    rejection_reason: str = ""

    @property
    def is_timelock_expired(self) -> bool:
        if self.timelock_until is None:
            return False
        return datetime.now(timezone.utc) > self.timelock_until

    @property
    def is_sig_complete(self) -> bool:
        return len(self.collected_sigs) >= self.required_sigs


class CustodyService:
    """
    Phase 3 — Digital Asset Infrastructure: Custody Service

    - Multi-signature requirement for cold-storage withdrawals
    - Configurable time-lock delay (default 24h) before execution
    - Prevents unauthorised extraction of cold-stored assets
    - All operations audit-logged
    """

    def __init__(self,
                 required_sigs: int = 2,
                 timelock_hours: int = 24,
                 wallet_manager=None,
                 audit_trail=None,
                 event_bus=None):
        self._required_sigs  = required_sigs
        self._timelock_hours = timelock_hours
        self._wallet_manager = wallet_manager
        self._audit          = audit_trail
        self._events         = event_bus
        self._lock           = threading.Lock()
        self._requests: dict[str, WithdrawalRequest] = {}
        log.info(f"CustodyService init  "
                 f"required_sigs={required_sigs}  timelock={timelock_hours}h")

    def initiate_withdrawal(self, account_id: str, wallet_id: str,
                            currency: str, amount: Decimal,
                            destination_address: str) -> WithdrawalRequest:
        """Initiate a cold-storage withdrawal request (requires multi-sig)."""
        with self._lock:
            if self._wallet_manager:
                wallet = self._wallet_manager.get_wallet(wallet_id)
                if wallet.balance < Decimal(str(amount)):
                    raise ValueError(
                        f"Insufficient cold wallet balance: "
                        f"{wallet.balance} < {amount}")

            req = WithdrawalRequest(
                request_id=str(uuid.uuid4()),
                account_id=account_id,
                wallet_id=wallet_id,
                currency=currency,
                amount=Decimal(str(amount)),
                destination_address=destination_address,
                required_sigs=self._required_sigs,
            )
            self._requests[req.request_id] = req

            if self._audit:
                self._audit.log_event("CUSTODY_WITHDRAWAL_INITIATED", {
                    "request_id":   req.request_id,
                    "account_id":   account_id,
                    "amount":       str(amount),
                    "currency":     currency,
                    "destination":  destination_address,
                })

            log.info(f"Withdrawal request {req.request_id[:8]}  "
                     f"{amount} {currency}  needs {self._required_sigs} sigs")
            return req

    def add_signature(self, request_id: str,
                      signer_id: str) -> WithdrawalRequest:
        """Add an authorising signature to a pending withdrawal."""
        with self._lock:
            req = self._get_request(request_id)
            if req.status != WithdrawalStatus.PENDING_SIGS:
                raise ValueError(
                    f"Cannot sign: request is {req.status}")
            if signer_id in req.collected_sigs:
                raise ValueError(f"Signer {signer_id} already signed")

            req.collected_sigs.append(signer_id)
            log.info(f"Signature added to {request_id[:8]}  "
                     f"{len(req.collected_sigs)}/{req.required_sigs}")

            if req.is_sig_complete:
                # Activate time-lock
                req.status = WithdrawalStatus.PENDING_LOCK
                req.timelock_until = (
                    datetime.now(timezone.utc)
                    + timedelta(hours=self._timelock_hours))
                log.info(f"Withdrawal {request_id[:8]} time-locked until "
                         f"{req.timelock_until.isoformat()}")
                if self._audit:
                    self._audit.log_event("CUSTODY_TIMELOCK_ACTIVATED", {
                        "request_id":    request_id,
                        "timelock_until": req.timelock_until.isoformat(),
                    })
            return req

    def execute_withdrawal(self, request_id: str) -> WithdrawalRequest:
        """Execute withdrawal after time-lock expires."""
        with self._lock:
            req = self._get_request(request_id)

            if req.status == WithdrawalStatus.PENDING_SIGS:
                raise ValueError("Not enough signatures collected")
            if req.status != WithdrawalStatus.PENDING_LOCK:
                raise ValueError(f"Request is not pending timelock: {req.status}")
            if not req.is_timelock_expired:
                remaining = (req.timelock_until - datetime.now(timezone.utc))
                raise ValueError(
                    f"Time-lock not expired: {remaining} remaining")

            # Debit wallet
            if self._wallet_manager:
                self._wallet_manager.debit_wallet(req.wallet_id, req.amount)

            req.status      = WithdrawalStatus.EXECUTED
            req.executed_at = datetime.now(timezone.utc)

            if self._audit:
                self._audit.log_event("CUSTODY_WITHDRAWAL_EXECUTED", {
                    "request_id": request_id,
                    "amount":     str(req.amount),
                    "currency":   req.currency,
                    "destination": req.destination_address,
                })

            log.info(f"Withdrawal {request_id[:8]} EXECUTED  "
                     f"{req.amount} {req.currency} → {req.destination_address}")
            return req

    def reject_withdrawal(self, request_id: str,
                          reason: str = "") -> WithdrawalRequest:
        with self._lock:
            req = self._get_request(request_id)
            req.status = WithdrawalStatus.REJECTED
            req.rejection_reason = reason
            return req

    def get_pending_requests(self,
                             account_id: str | None = None) -> list[WithdrawalRequest]:
        with self._lock:
            reqs = [r for r in self._requests.values()
                    if r.status in (WithdrawalStatus.PENDING_SIGS,
                                    WithdrawalStatus.PENDING_LOCK)]
            if account_id:
                reqs = [r for r in reqs if r.account_id == account_id]
            return reqs

    def _get_request(self, request_id: str) -> WithdrawalRequest:
        if request_id not in self._requests:
            raise KeyError(f"Withdrawal request not found: {request_id}")
        return self._requests[request_id]

    def summary(self) -> dict:
        reqs = list(self._requests.values())
        return {
            "total":      len(reqs),
            "pending":    sum(1 for r in reqs if r.status in (
                              WithdrawalStatus.PENDING_SIGS,
                              WithdrawalStatus.PENDING_LOCK)),
            "executed":   sum(1 for r in reqs
                              if r.status == WithdrawalStatus.EXECUTED),
            "rejected":   sum(1 for r in reqs
                              if r.status == WithdrawalStatus.REJECTED),
        }
