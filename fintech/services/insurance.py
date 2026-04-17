# fintech/services/insurance.py
"""
InsuranceModule — Terminal sink (Module counted in 15, no outgoing dependencies).
Calculates insurance premiums for transactions and manages policy records.
Does not call any other module — receives events, produces no callbacks.
"""
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("InsuranceModule")


@dataclass
class InsurancePolicy:
    policy_id: str
    account_id: str
    coverage_type: str          # "transaction", "account", "custody"
    coverage_limit: Decimal
    premium_rate: float          # fraction of covered amount
    active: bool = True
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: Optional[datetime] = None


@dataclass
class InsuranceClaim:
    claim_id: str
    policy_id: str
    account_id: str
    claimed_amount: Decimal
    description: str
    status: str = "pending"      # pending, approved, rejected
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: Optional[datetime] = None


class InsuranceModule:
    """
    Terminal Sink (no outgoing module calls) — InsuranceModule

    Provides:
    - Transaction insurance premium calculation
    - Policy issuance and management
    - Claim recording
    This module is a terminal sink: it receives data but initiates no
    calls to other modules, hence its absence from the coupling matrix.
    """

    def __init__(self,
                 premium_rate: float = 0.002,
                 coverage_limit: Decimal = Decimal("500000")):
        self._premium_rate   = premium_rate
        self._coverage_limit = coverage_limit
        self._policies: dict[str, InsurancePolicy] = {}
        self._claims:   list[InsuranceClaim] = []
        log.info(f"InsuranceModule init  premium_rate={premium_rate:.2%}  "
                 f"coverage_limit={coverage_limit}")

    def issue_policy(self, account_id: str,
                     coverage_type: str = "transaction") -> InsurancePolicy:
        policy = InsurancePolicy(
            policy_id=str(uuid.uuid4()),
            account_id=account_id,
            coverage_type=coverage_type,
            coverage_limit=self._coverage_limit,
            premium_rate=self._premium_rate,
        )
        self._policies[policy.policy_id] = policy
        return policy

    def calculate_premium(self, amount: Decimal) -> Decimal:
        """Calculate insurance premium for a given transaction amount."""
        covered = min(amount, self._coverage_limit)
        return (covered * Decimal(str(self._premium_rate))).quantize(Decimal("0.01"))

    def file_claim(self, policy_id: str, account_id: str,
                   claimed_amount: Decimal, description: str) -> InsuranceClaim:
        if policy_id not in self._policies:
            raise KeyError(f"Policy not found: {policy_id}")
        claim = InsuranceClaim(
            claim_id=str(uuid.uuid4()),
            policy_id=policy_id,
            account_id=account_id,
            claimed_amount=claimed_amount,
            description=description,
        )
        self._claims.append(claim)
        log.info(f"Claim filed: {claim.claim_id[:8]}  "
                 f"amount={claimed_amount}  policy={policy_id[:8]}")
        return claim

    def resolve_claim(self, claim_id: str, approved: bool,
                      reason: str = "") -> InsuranceClaim:
        for claim in self._claims:
            if claim.claim_id == claim_id:
                claim.status     = "approved" if approved else "rejected"
                claim.resolved_at = datetime.now(timezone.utc)
                return claim
        raise KeyError(f"Claim not found: {claim_id}")

    def get_policies(self, account_id: str) -> list[InsurancePolicy]:
        return [p for p in self._policies.values()
                if p.account_id == account_id and p.active]

    def summary(self) -> dict:
        return {
            "total_policies": len(self._policies),
            "active_policies": sum(1 for p in self._policies.values() if p.active),
            "total_claims":   len(self._claims),
            "pending_claims": sum(1 for c in self._claims if c.status == "pending"),
        }
