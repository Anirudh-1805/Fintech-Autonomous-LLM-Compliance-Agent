# fintech/crypto/wallet_manager.py
"""
Module 7 — WalletManager
HD key derivation (BIP-32 style) with hot/cold storage routing
based on configurable balance thresholds.
"""
import hashlib
import hmac
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("WalletManager")


class StorageType(str, Enum):
    HOT  = "hot"   # Online, immediately accessible
    COLD = "cold"  # Offline, time-locked for extraction


@dataclass
class DerivedKey:
    """BIP-32 style derived key pair (simulated)."""
    path: str            # e.g. "m/44'/0'/0'/0/0"
    public_key_hex: str
    private_key_hex: str   # never exposed via API — internal only
    fingerprint: str


@dataclass
class Wallet:
    wallet_id: str
    account_id: str
    currency: str          # BTC or ETH
    storage_type: StorageType
    balance: Decimal = Decimal("0")
    address: str = ""      # derived from public key
    master_fingerprint: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_active: Optional[datetime] = None


def _simulate_bip32_derive(seed: bytes, path: str) -> DerivedKey:
    """
    Simulate BIP-32 HD key derivation using HMAC-SHA512.
    In production, use python-bip32 or coincurve. This is a sandbox simulation.
    """
    key   = b"Bitcoin seed"
    data  = seed
    for component in path.split("/"):
        component = component.replace("m", "").replace("'", "").strip("/")
        if not component:
            continue
        index = int(component)
        data  = hmac.new(key, data + index.to_bytes(4, "big"), hashlib.sha512).digest()
        key   = data[:32]

    private_key = data[:32].hex()
    # Simplified: public key x-coord from deterministic hash of private key
    public_key  = hashlib.sha256(data[:32]).hexdigest()
    address     = hashlib.ripemd160(
        hashlib.sha256(bytes.fromhex(public_key)).digest()).hexdigest()[:40]
    fingerprint = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()[:8]

    return DerivedKey(
        path=path,
        public_key_hex=public_key,
        private_key_hex=private_key,
        fingerprint=fingerprint,
    )


class WalletManager:
    """
    Phase 3 — Digital Asset Infrastructure: Wallet Manager

    - Simulates BIP-32 HD key derivation per account/currency
    - Routes balances to hot or cold storage based on threshold
    - Provides address generation and balance tracking
    """

    def __init__(self,
                 cold_storage_threshold: Decimal = Decimal("10000"),
                 audit_trail=None):
        self._cold_threshold = cold_storage_threshold
        self._audit          = audit_trail
        self._wallets: dict[str, Wallet] = {}     # wallet_id → Wallet
        self._account_wallets: dict[str, list[str]] = {}  # account_id → [wallet_ids]
        self._lock           = threading.Lock()
        self._master_seed    = secrets.token_bytes(64)    # Sandbox master seed

        log.info(f"WalletManager init  cold_threshold={cold_storage_threshold}")

    def create_wallet(self, account_id: str, currency: str) -> Wallet:
        """Derive a new address for account/currency using BIP-32."""
        with self._lock:
            # Derive path: m/44'/coin'/account'/0/index
            coin      = 0 if currency == "BTC" else 60   # BIP-44 coin types
            index     = len(self._account_wallets.get(account_id, []))
            path      = f"m/44'/{coin}'/0'/0/{index}"
            derived   = _simulate_bip32_derive(self._master_seed, path)

            wallet_id = str(uuid.uuid4())
            wallet    = Wallet(
                wallet_id=wallet_id,
                account_id=account_id,
                currency=currency,
                storage_type=StorageType.HOT,
                address=derived.fingerprint + "_" + currency.lower(),
                master_fingerprint=derived.fingerprint,
            )
            self._wallets[wallet_id] = wallet
            self._account_wallets.setdefault(account_id, []).append(wallet_id)

            if self._audit:
                self._audit.log_event("WALLET_CREATED", {
                    "wallet_id":  wallet_id,
                    "account_id": account_id,
                    "currency":   currency,
                    "path":       path,
                })
            return wallet

    def get_wallet(self, wallet_id: str) -> Wallet:
        with self._lock:
            if wallet_id not in self._wallets:
                raise KeyError(f"Wallet not found: {wallet_id}")
            return self._wallets[wallet_id]

    def get_wallets_for_account(self, account_id: str) -> list[Wallet]:
        with self._lock:
            ids = self._account_wallets.get(account_id, [])
            return [self._wallets[wid] for wid in ids if wid in self._wallets]

    def credit_wallet(self, wallet_id: str, amount: Decimal) -> Wallet:
        with self._lock:
            wallet = self.get_wallet(wallet_id)
            wallet.balance += Decimal(str(amount))
            wallet.last_active = datetime.now(timezone.utc)
            self._route_storage(wallet)
            return wallet

    def debit_wallet(self, wallet_id: str, amount: Decimal) -> Wallet:
        with self._lock:
            wallet = self.get_wallet(wallet_id)
            amount = Decimal(str(amount))
            if wallet.balance < amount:
                raise ValueError(
                    f"Insufficient wallet balance: {wallet.balance} < {amount}")
            wallet.balance -= amount
            wallet.last_active = datetime.now(timezone.utc)
            self._route_storage(wallet)
            return wallet

    def _route_storage(self, wallet: Wallet):
        """Auto-route to cold storage if balance exceeds threshold."""
        new_type = (StorageType.COLD
                    if wallet.balance > self._cold_threshold
                    else StorageType.HOT)
        if new_type != wallet.storage_type:
            log.info(f"Wallet {wallet.wallet_id[:8]} routed "
                     f"{wallet.storage_type} → {new_type}  "
                     f"balance={wallet.balance}")
            wallet.storage_type = new_type

    def summary(self) -> dict:
        with self._lock:
            wallets = list(self._wallets.values())
            hot  = [w for w in wallets if w.storage_type == StorageType.HOT]
            cold = [w for w in wallets if w.storage_type == StorageType.COLD]
            return {
                "total_wallets": len(wallets),
                "hot":           len(hot),
                "cold":          len(cold),
                "total_btc":     str(sum(w.balance for w in wallets
                                        if w.currency == "BTC")),
                "total_eth":     str(sum(w.balance for w in wallets
                                        if w.currency == "ETH")),
            }
