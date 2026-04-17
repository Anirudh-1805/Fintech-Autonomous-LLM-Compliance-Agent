# fintech/crypto/exchange_engine.py
"""
Module 8 — ExchangeEngine
Limit order-book simulation with synthetic price feeds, Gaussian volatility
noise, and size-proportional execution slippage.
"""
import random
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Optional

from fintech.infra.logging_service import get_logger

log = get_logger("ExchangeEngine")


class OrderSide(str, Enum):
    BUY  = "buy"
    SELL = "sell"


class OrderStatus(str, Enum):
    OPEN      = "open"
    FILLED    = "filled"
    CANCELLED = "cancelled"
    PARTIAL   = "partial"


@dataclass
class PriceTick:
    currency_pair: str   # e.g. "BTC/USD"
    price: Decimal
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class Order:
    order_id: str
    account_id: str
    currency_pair: str
    side: OrderSide
    order_type: str         # "limit" or "market"
    quantity: Decimal
    limit_price: Optional[Decimal]
    status: OrderStatus = OrderStatus.OPEN
    filled_quantity: Decimal = Decimal("0")
    avg_fill_price: Decimal = Decimal("0")
    slippage: Decimal = Decimal("0")
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    filled_at: Optional[datetime] = None


@dataclass
class Trade:
    trade_id: str
    order_id: str
    account_id: str
    currency_pair: str
    side: OrderSide
    quantity: Decimal
    price: Decimal
    slippage: Decimal
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# Base prices for synthetic feeds (USD)
BASE_PRICES = {
    "BTC/USD": Decimal("45000"),
    "ETH/USD": Decimal("2500"),
    "BTC/EUR": Decimal("41000"),
    "ETH/EUR": Decimal("2300"),
}


class ExchangeEngine:
    """
    Phase 3 — Digital Asset Infrastructure: Exchange Engine

    - Maintains synthetic price feeds with Gaussian volatility noise
    - Simulates a limit order book (simplified: immediate execution at market)
    - Applies size-proportional execution slippage (market impact model)
    - Explicit simulation — NOT a real exchange or AMM
    """

    def __init__(self,
                 volatility_sigma: float = 0.02,
                 slippage_factor: float = 0.001,
                 audit_trail=None,
                 event_bus=None):
        self._sigma           = volatility_sigma
        self._slippage_factor = slippage_factor
        self._audit           = audit_trail
        self._events          = event_bus
        self._lock            = threading.Lock()

        # Price state: current price per pair
        self._prices: dict[str, Decimal] = dict(BASE_PRICES)

        # Tick history per pair (max 1000 ticks)
        self._tick_history: dict[str, deque] = {
            pair: deque(maxlen=1000) for pair in BASE_PRICES
        }

        self._orders: dict[str, Order] = {}
        self._trades: list[Trade] = []

        log.info(f"ExchangeEngine init  σ={volatility_sigma}  "
                 f"slippage_factor={slippage_factor}")

    # ── Price feed ─────────────────────────────────────────────────────────

    def tick(self, pair: str | None = None) -> dict[str, Decimal]:
        """Advance price feed by one step for all (or one) pair(s)."""
        with self._lock:
            pairs = [pair] if pair else list(BASE_PRICES.keys())
            result = {}
            for p in pairs:
                if p not in self._prices:
                    continue
                shock = random.gauss(0, self._sigma)
                self._prices[p] = max(
                    Decimal("0.01"),
                    self._prices[p] * Decimal(str(1 + shock)))
                tick = PriceTick(currency_pair=p, price=self._prices[p])
                self._tick_history[p].append(tick)
                result[p] = self._prices[p]
            return result

    def get_price(self, pair: str) -> Decimal:
        with self._lock:
            if pair not in self._prices:
                raise KeyError(f"Unknown currency pair: {pair}")
            return self._prices[pair]

    def get_price_history(self, pair: str, n: int = 100) -> list[PriceTick]:
        with self._lock:
            return list(self._tick_history.get(pair, deque()))[-n:]

    # ── Order execution ────────────────────────────────────────────────────

    def place_order(self, account_id: str, currency_pair: str,
                    side: OrderSide, quantity: Decimal,
                    limit_price: Decimal | None = None) -> Order:
        """Place and immediately execute a market or limit order."""
        with self._lock:
            quantity = Decimal(str(quantity))
            market_price = self._prices.get(currency_pair, Decimal("0"))

            order_type = "limit" if limit_price is not None else "market"
            order = Order(
                order_id=str(uuid.uuid4()),
                account_id=account_id,
                currency_pair=currency_pair,
                side=OrderSide(side) if isinstance(side, str) else side,
                order_type=order_type,
                quantity=quantity,
                limit_price=limit_price,
            )
            self._orders[order.order_id] = order

            # Limit order: only execute if price is favourable
            if order_type == "limit" and limit_price is not None:
                if order.side == OrderSide.BUY and market_price > limit_price:
                    log.info(f"Limit order {order.order_id[:8]} not filled: "
                             f"market={market_price} > limit={limit_price}")
                    return order
                if order.side == OrderSide.SELL and market_price < limit_price:
                    log.info(f"Limit order {order.order_id[:8]} not filled: "
                             f"market={market_price} < limit={limit_price}")
                    return order

            # Execute with size-proportional slippage
            # slippage = factor × quantity (market impact model)
            slippage_pct = self._slippage_factor * float(quantity)
            if order.side == OrderSide.BUY:
                fill_price = market_price * Decimal(str(1 + slippage_pct))
            else:
                fill_price = market_price * Decimal(str(1 - slippage_pct))

            slippage_abs = abs(fill_price - market_price)

            order.filled_quantity = quantity
            order.avg_fill_price  = fill_price
            order.slippage        = slippage_abs
            order.status          = OrderStatus.FILLED
            order.filled_at       = datetime.now(timezone.utc)

            trade = Trade(
                trade_id=str(uuid.uuid4()),
                order_id=order.order_id,
                account_id=account_id,
                currency_pair=currency_pair,
                side=order.side,
                quantity=quantity,
                price=fill_price,
                slippage=slippage_abs,
            )
            self._trades.append(trade)

            if self._audit:
                self._audit.log_event("EXCHANGE_TRADE", {
                    "trade_id":      trade.trade_id,
                    "account_id":    account_id,
                    "pair":          currency_pair,
                    "side":          str(order.side),
                    "quantity":      str(quantity),
                    "price":         str(fill_price),
                    "slippage":      str(slippage_abs),
                })

            log.info(f"Trade {trade.trade_id[:8]}  {side} {quantity} "
                     f"{currency_pair} @ {fill_price:.2f}  "
                     f"slippage={slippage_abs:.4f}")
            return order

    def cancel_order(self, order_id: str) -> Order:
        with self._lock:
            if order_id not in self._orders:
                raise KeyError(f"Order not found: {order_id}")
            order = self._orders[order_id]
            if order.status != OrderStatus.OPEN:
                raise ValueError(f"Cannot cancel {order.status} order")
            order.status = OrderStatus.CANCELLED
            return order

    # ── Reporting ──────────────────────────────────────────────────────────

    def summary(self) -> dict:
        trades = self._trades
        return {
            "total_trades": len(trades),
            "current_prices": {p: str(v) for p, v in self._prices.items()},
            "avg_slippage": (
                str(sum(t.slippage for t in trades) / len(trades))
                if trades else "0"),
        }
