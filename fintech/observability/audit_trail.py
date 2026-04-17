# fintech/observability/audit_trail.py
"""
Module 10 — AuditTrail
Tamper-evident hash chain: H_n = SHA-256(H_{n-1} || payload_n)
Every state mutation is logged with actor ID, timestamp, and payload hash.
"""
import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from fintech.infra.logging_service import get_logger

log = get_logger("AuditTrail")

GENESIS_HASH = "0" * 64   # Genesis block of the chain


@dataclass
class AuditEntry:
    entry_id: str
    sequence: int
    event_type: str
    actor_id: str
    payload: dict
    payload_hash: str       # SHA-256(canonical JSON of payload)
    chain_hash: str         # SHA-256(prev_chain_hash || payload_hash)
    prev_hash: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "entry_id":     self.entry_id,
            "sequence":     self.sequence,
            "event_type":   self.event_type,
            "actor_id":     self.actor_id,
            "timestamp":    self.timestamp.isoformat(),
            "payload":      self.payload,
            "payload_hash": self.payload_hash,
            "prev_hash":    self.prev_hash,
            "chain_hash":   self.chain_hash,
        }


class AuditTrail:
    """
    Phase 4 — Observability: Audit Trail

    Implements a tamper-evident hash chain:
      H_n = SHA-256(H_{n-1} || SHA-256(payload_n))

    Properties:
    - Tamper detection: any modification to an earlier entry invalidates
      all subsequent chain hashes
    - Non-repudiation: every LLM tool invocation is logged with actor ID
    - Linear verification: O(n) chain verification
    - Limitation: server operator can recompute chain from scratch;
      external anchoring (e.g., public ledger) needed for stronger guarantees
    """

    def __init__(self, actor_id: str = "system"):
        self._entries: list[AuditEntry] = []
        self._tail_hash: str = GENESIS_HASH
        self._lock = threading.Lock()
        self._default_actor = actor_id
        log.info("AuditTrail initialised  genesis_hash=" + GENESIS_HASH[:16] + "...")

    # ── Write ──────────────────────────────────────────────────────────────

    def log_event(self, event_type: str, payload: dict,
                  actor_id: str | None = None) -> AuditEntry:
        """Append a new entry to the chain and return it."""
        with self._lock:
            actor = actor_id or self._default_actor

            # Canonical JSON for deterministic hashing
            canonical = json.dumps(payload, sort_keys=True, default=str)
            payload_hash = hashlib.sha256(canonical.encode()).hexdigest()

            # Chain: H_n = SHA-256(H_{n-1} || payload_hash)
            chain_input = (self._tail_hash + payload_hash).encode()
            chain_hash  = hashlib.sha256(chain_input).hexdigest()

            entry = AuditEntry(
                entry_id    = str(uuid.uuid4()),
                sequence    = len(self._entries),
                event_type  = event_type,
                actor_id    = actor,
                payload     = payload,
                payload_hash= payload_hash,
                prev_hash   = self._tail_hash,
                chain_hash  = chain_hash,
            )
            self._entries.append(entry)
            self._tail_hash = chain_hash
            return entry

    # ── Read ───────────────────────────────────────────────────────────────

    def get_entry(self, sequence: int) -> AuditEntry:
        with self._lock:
            if not (0 <= sequence < len(self._entries)):
                raise IndexError(f"Sequence {sequence} out of range")
            return self._entries[sequence]

    def get_entries(self, event_type: str | None = None,
                    actor_id: str | None = None,
                    limit: int | None = None) -> list[AuditEntry]:
        with self._lock:
            entries = list(self._entries)
        if event_type:
            entries = [e for e in entries if e.event_type == event_type]
        if actor_id:
            entries = [e for e in entries if e.actor_id == actor_id]
        if limit:
            entries = entries[-limit:]
        return entries

    def tail(self, n: int = 20) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries[-n:])

    # ── Verification ───────────────────────────────────────────────────────

    def verify_chain(self) -> tuple[bool, Optional[int]]:
        """
        Verify the entire chain in O(n). Returns (is_valid, first_bad_sequence).
        Detects any modification to historical entries.
        """
        with self._lock:
            entries = list(self._entries)

        prev_hash = GENESIS_HASH
        for entry in entries:
            canonical    = json.dumps(entry.payload, sort_keys=True, default=str)
            payload_hash = hashlib.sha256(canonical.encode()).hexdigest()

            if payload_hash != entry.payload_hash:
                log.info(f"Tamper detected at sequence {entry.sequence}: "
                         "payload hash mismatch")
                return False, entry.sequence

            expected_chain = hashlib.sha256(
                (prev_hash + payload_hash).encode()).hexdigest()
            if expected_chain != entry.chain_hash:
                log.info(f"Tamper detected at sequence {entry.sequence}: "
                         "chain hash mismatch")
                return False, entry.sequence

            prev_hash = entry.chain_hash

        return True, None

    def tail_hash(self) -> str:
        with self._lock:
            return self._tail_hash

    def summary(self) -> dict:
        with self._lock:
            return {
                "total_entries": len(self._entries),
                "tail_hash":     self._tail_hash[:16] + "...",
                "chain_valid":   self.verify_chain()[0],
            }
