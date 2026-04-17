# fintech/compliance/kyc_service.py
"""
Module 4 — KYCService
Four-tier verification hierarchy (Tier 0-3) informed by FATF Recommendation 10.
Higher tiers unlock higher velocity limits and transaction capabilities.
"""
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("KYCService")


class KYCTier(int, Enum):
    UNVERIFIED     = 0  # No identity verification — severely restricted
    BASIC          = 1  # Email + phone verified
    STANDARD       = 2  # Government ID verified
    ENHANCED       = 3  # Full KYC: ID + proof of address + source of funds


TIER_DESCRIPTIONS = {
    KYCTier.UNVERIFIED: "Unverified — view-only account",
    KYCTier.BASIC:      "Basic — email + phone verified",
    KYCTier.STANDARD:   "Standard — government ID verified",
    KYCTier.ENHANCED:   "Enhanced — full KYC (ID + address + source of funds)",
}

# Documents required per tier
REQUIRED_DOCUMENTS = {
    KYCTier.BASIC:    ["email_verified", "phone_verified"],
    KYCTier.STANDARD: ["email_verified", "phone_verified", "government_id"],
    KYCTier.ENHANCED: ["email_verified", "phone_verified", "government_id",
                       "proof_of_address", "source_of_funds"],
}


@dataclass
class KYCRecord:
    account_id: str
    tier: KYCTier
    submitted_documents: list[str] = field(default_factory=list)
    verified_at: Optional[datetime] = None
    verifier_id: str = "system"
    notes: str = ""
    history: list[dict] = field(default_factory=list)


class KYCService:
    """
    Phase 2 — Regulatory Compliance: KYC Service

    Implements FATF Recommendation 10 tiered Customer Due Diligence (CDD):
    - Risk-based approach: higher-risk customers require enhanced due diligence
    - Ongoing monitoring: tier can be downgraded if compliance issues arise
    - Audit trail: all tier changes are logged
    """

    def __init__(self, account_manager, audit_trail=None, event_bus=None):
        self._accounts = account_manager
        self._audit    = audit_trail
        self._events   = event_bus
        self._records: dict[str, KYCRecord] = {}
        log.info("KYCService initialised")

    def initialise_account(self, account_id: str) -> KYCRecord:
        """Create a KYC record for a new account at Tier 0."""
        record = KYCRecord(
            account_id=account_id,
            tier=KYCTier.UNVERIFIED,
        )
        self._records[account_id] = record
        return record

    def get_record(self, account_id: str) -> KYCRecord:
        if account_id not in self._records:
            # Auto-initialise on first access
            return self.initialise_account(account_id)
        return self._records[account_id]

    def submit_document(self, account_id: str, document_type: str) -> KYCRecord:
        """Record that a document has been submitted (and assumed verified in sandbox)."""
        record = self.get_record(account_id)
        if document_type not in record.submitted_documents:
            record.submitted_documents.append(document_type)
        return record

    def verify_tier(self, account_id: str, target_tier: KYCTier,
                    verifier_id: str = "system") -> KYCRecord:
        """
        Attempt to upgrade (or downgrade) the KYC tier.
        Checks that required documents are submitted.
        """
        record = self.get_record(account_id)
        old_tier = record.tier

        if target_tier > old_tier:
            required = REQUIRED_DOCUMENTS.get(target_tier, [])
            missing  = [d for d in required if d not in record.submitted_documents]
            if missing:
                raise ValueError(
                    f"Missing documents for tier {target_tier}: {missing}")

        record.tier = target_tier
        record.verified_at = datetime.now(timezone.utc)
        record.verifier_id = verifier_id
        record.history.append({
            "ts":         record.verified_at.isoformat(),
            "old_tier":   int(old_tier),
            "new_tier":   int(target_tier),
            "verifier":   verifier_id,
        })

        # Sync to AccountManager
        try:
            self._accounts.upgrade_kyc(account_id, int(target_tier))
        except KeyError:
            pass  # Account may not exist in manager yet

        if self._audit:
            self._audit.log_event("KYC_TIER_CHANGE", {
                "account_id": account_id,
                "old_tier":   int(old_tier),
                "new_tier":   int(target_tier),
            })

        log.info(f"KYC {account_id}: tier {old_tier} → {target_tier}")
        return record

    def fast_upgrade(self, account_id: str, target_tier: int) -> KYCRecord:
        """
        Sandbox helper: add all required documents and upgrade in one call.
        Useful for test setup.
        """
        tier = KYCTier(target_tier)
        required = REQUIRED_DOCUMENTS.get(tier, [])
        for doc in required:
            self.submit_document(account_id, doc)
        return self.verify_tier(account_id, tier)

    def is_eligible(self, account_id: str, required_tier: int) -> bool:
        record = self.get_record(account_id)
        return int(record.tier) >= required_tier

    def summary(self) -> dict:
        from collections import Counter
        tier_counts = Counter(int(r.tier) for r in self._records.values())
        return {
            "total_records": len(self._records),
            "by_tier": dict(tier_counts),
        }
