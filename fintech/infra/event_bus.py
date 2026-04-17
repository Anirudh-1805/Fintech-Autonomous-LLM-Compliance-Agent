# fintech/infra/event_bus.py
"""
EventBus — infrastructure utility (not counted in the 15 functional modules).
Simple pub/sub event bus for decoupled inter-module communication.
"""
import asyncio
from collections import defaultdict
from typing import Callable, Any


class EventBus:
    """Lightweight synchronous + async pub/sub event bus."""

    def __init__(self):
        self._sync_handlers: dict[str, list[Callable]] = defaultdict(list)
        self._async_handlers: dict[str, list[Callable]] = defaultdict(list)

    def subscribe(self, event: str, handler: Callable):
        """Subscribe a synchronous handler to an event."""
        self._sync_handlers[event].append(handler)

    def subscribe_async(self, event: str, handler: Callable):
        """Subscribe an async handler to an event."""
        self._async_handlers[event].append(handler)

    def publish(self, event: str, **kwargs):
        """Publish event to all synchronous subscribers."""
        for handler in self._sync_handlers.get(event, []):
            try:
                handler(**kwargs)
            except Exception as e:
                pass  # isolated handler failures don't propagate

    async def publish_async(self, event: str, **kwargs):
        """Publish event to all subscribers (sync + async)."""
        self.publish(event, **kwargs)
        tasks = [
            handler(**kwargs)
            for handler in self._async_handlers.get(event, [])
        ]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


# Well-known event names
EVENTS = {
    "TRANSACTION_SUBMITTED":  "transaction.submitted",
    "TRANSACTION_SETTLED":    "transaction.settled",
    "TRANSACTION_FAILED":     "transaction.failed",
    "ACCOUNT_FROZEN":         "account.frozen",
    "ACCOUNT_UNFROZEN":       "account.unfrozen",
    "AML_ALERT_RAISED":       "aml.alert_raised",
    "KYC_UPGRADED":           "kyc.upgraded",
    "EXCHANGE_TRADE":         "exchange.trade_executed",
    "CUSTODY_WITHDRAWAL":     "custody.withdrawal_requested",
}
