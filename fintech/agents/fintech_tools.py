# fintech/agents/fintech_tools.py
"""
Agent tools — Pydantic-validated BaseTool subclasses for CrewAI agents.
Each tool delegates to the API gateway. No agent has direct module access.
"""
from decimal import Decimal
from typing import Optional

from pydantic import BaseModel, Field

try:
    from crewai.tools import BaseTool
except ImportError:
    # Fallback stub if crewai not installed
    class BaseTool:
        name: str = ""
        description: str = ""
        def _run(self, *args, **kwargs): raise NotImplementedError


# ── Input schemas ──────────────────────────────────────────────────────────

class FreezeAccountInput(BaseModel):
    account_id: str = Field(..., description="Account ID to freeze")
    reason: str     = Field(..., description="Reason for freezing the account")


class UnfreezeAccountInput(BaseModel):
    account_id: str = Field(..., description="Account ID to unfreeze")


class CheckComplianceInput(BaseModel):
    account_id: str = Field(..., description="Account ID to check compliance status for")


class GetAMLAlertsInput(BaseModel):
    account_id: Optional[str] = Field(
        None, description="Account ID to filter alerts (None = all open alerts)")


class GetMetricsInput(BaseModel):
    pass   # No parameters needed


class TransferFundsInput(BaseModel):
    from_account_id: str   = Field(..., description="Source account ID")
    to_account_id:   str   = Field(..., description="Destination account ID")
    amount:          float = Field(..., description="Transfer amount (positive)")
    currency:        str   = Field("USD", description="Currency code: USD, EUR, BTC, ETH")
    memo:            str   = Field("", description="Optional transaction memo")


class GetAccountsInput(BaseModel):
    pass


class PlaceExchangeOrderInput(BaseModel):
    account_id:    str   = Field(..., description="Account ID placing the order")
    currency_pair: str   = Field(..., description="Trading pair e.g. BTC/USD")
    side:          str   = Field(..., description="'buy' or 'sell'")
    quantity:      float = Field(..., description="Order quantity")
    limit_price:   Optional[float] = Field(None, description="Limit price (None = market)")


class GetExchangePriceInput(BaseModel):
    currency_pair: str = Field(..., description="Currency pair e.g. BTC/USD")


# ── Tool implementations ───────────────────────────────────────────────────

class FreezeAccountTool(BaseTool):
    name: str = "freeze_account"
    description: str = (
        "Freeze a financial account to halt all transactions. "
        "Use when an account shows signs of illicit activity or AML violations. "
        "Requires: account_id (str), reason (str)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, account_id: str, reason: str) -> str:
        try:
            result = self.sandbox.banking_api.freeze_account(
                account_id=account_id, reason=reason, caller_id="compliance_agent")
            return (f"Account {account_id} frozen successfully. "
                    f"Status: {result['status']}. Reason: {reason}")
        except Exception as e:
            return f"ERROR freezing account {account_id}: {e}"


class UnfreezeAccountTool(BaseTool):
    name: str = "unfreeze_account"
    description: str = (
        "Unfreeze a previously frozen account, restoring normal operations. "
        "Use after verifying that a freeze was applied in error or the issue is resolved. "
        "Requires: account_id (str)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, account_id: str) -> str:
        try:
            result = self.sandbox.banking_api.unfreeze_account(
                account_id=account_id, caller_id="compliance_agent")
            return f"Account {account_id} unfrozen. Status: {result['status']}"
        except Exception as e:
            return f"ERROR unfreezing account {account_id}: {e}"


class CheckComplianceTool(BaseTool):
    name: str = "check_compliance_status"
    description: str = (
        "Get the full compliance status for an account: KYC tier, open AML alerts, "
        "risk score, and limit utilisation. "
        "Requires: account_id (str)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, account_id: str) -> str:
        try:
            result = self.sandbox.banking_api.get_compliance_status(
                account_id=account_id, caller_id="risk_agent")
            return (
                f"Account {account_id} compliance status:\n"
                f"  Status: {result['status']}\n"
                f"  KYC Tier: {result['kyc_tier']}\n"
                f"  Open AML Alerts: {result['open_alerts']}\n"
                f"  Risk Score: {result['risk_score']:.3f}\n"
                f"  Daily Limit Used: {result['limits'].get('daily_util', 'N/A')}\n"
            )
        except Exception as e:
            return f"ERROR checking compliance for {account_id}: {e}"


class GetAMLAlertsTool(BaseTool):
    name: str = "get_aml_alerts"
    description: str = (
        "Retrieve open AML alerts. Optionally filter by account_id. "
        "Returns alert pattern, severity, risk score, and description. "
        "Optional: account_id (str or None for all alerts)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, account_id: Optional[str] = None) -> str:
        try:
            alerts = self.sandbox.banking_api.get_aml_alerts(
                account_id=account_id, caller_id="compliance_agent")
            if not alerts:
                scope = f"account {account_id}" if account_id else "all accounts"
                return f"No open AML alerts for {scope}."
            lines = [f"Open AML Alerts ({len(alerts)} total):"]
            for a in alerts[:10]:   # cap for context window
                lines.append(
                    f"  [{a['severity'].upper()}] {a['account_id'][:8]}..."
                    f" | Pattern: {a['pattern']}"
                    f" | Risk: {a['risk_score']:.2f}"
                    f" | {a['description'][:80]}")
            return "\n".join(lines)
        except Exception as e:
            return f"ERROR getting AML alerts: {e}"


class GetMetricsTool(BaseTool):
    name: str = "get_system_metrics"
    description: str = (
        "Get current system performance metrics: TPS, latency percentiles, "
        "success rate, and total transaction counts. No parameters required."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self) -> str:
        try:
            return self.sandbox.metrics_collector.format_dashboard()
        except Exception as e:
            return f"ERROR getting metrics: {e}"


class GetAccountsTool(BaseTool):
    name: str = "list_accounts"
    description: str = (
        "List all accounts with their status, KYC tier, and balances. "
        "No parameters required."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self) -> str:
        try:
            accounts = self.sandbox.banking_api.list_accounts(
                caller_id="risk_agent")
            if not accounts:
                return "No accounts found."
            lines = [f"Accounts ({len(accounts)} total):"]
            for a in accounts:
                balances = ", ".join(
                    f"{cur}:{bal}" for cur, bal in a["balances"].items()
                    if float(bal) > 0)
                lines.append(
                    f"  {a['account_id'][:12]}...  "
                    f"Owner: {a['owner_name']}  "
                    f"Status: {a['status']}  "
                    f"KYC: {a['kyc_tier']}  "
                    f"Balances: {balances or '(zero)'}")
            return "\n".join(lines)
        except Exception as e:
            return f"ERROR listing accounts: {e}"


class TransferFundsTool(BaseTool):
    name: str = "transfer_funds"
    description: str = (
        "Execute a funds transfer between two accounts. "
        "Requires: from_account_id, to_account_id, amount (float), "
        "currency (USD/EUR/BTC/ETH), optional memo."
    )
    sandbox: object = None
    _loop: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, from_account_id: str, to_account_id: str,
             amount: float, currency: str = "USD", memo: str = "") -> str:
        import asyncio
        try:
            loop = asyncio.get_event_loop()
            if loop.is_closed():
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
            result = loop.run_until_complete(
                self.sandbox.banking_api.transfer(
                    from_account_id=from_account_id,
                    to_account_id=to_account_id,
                    amount=amount,
                    currency=currency,
                    memo=memo,
                    caller_id="transaction_agent",
                ))
            return (f"Transfer {result['status']}: "
                    f"{result['amount']} {result['currency']} "
                    f"from {from_account_id[:8]}... to {to_account_id[:8]}...  "
                    f"Latency: {result['latency_ms']:.1f}ms"
                    f"{' ERROR: ' + result['error'] if result['error'] else ''}")
        except Exception as e:
            return f"ERROR executing transfer: {e}"


class GetExchangePriceTool(BaseTool):
    name: str = "get_exchange_price"
    description: str = (
        "Get the current price for a cryptocurrency pair (e.g. BTC/USD, ETH/USD). "
        "Requires: currency_pair (str)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, currency_pair: str) -> str:
        try:
            result = self.sandbox.crypto_api.get_price(
                pair=currency_pair, caller_id="crypto_agent")
            return f"Current price {result['pair']}: {result['price']}"
        except Exception as e:
            return f"ERROR getting price for {currency_pair}: {e}"


class PlaceExchangeOrderTool(BaseTool):
    name: str = "place_exchange_order"
    description: str = (
        "Place a buy or sell order on the exchange. "
        "Requires: account_id, currency_pair (e.g. BTC/USD), "
        "side ('buy' or 'sell'), quantity (float). "
        "Optional: limit_price (float, None = market order)."
    )
    sandbox: object = None

    class Config:
        arbitrary_types_allowed = True

    def _run(self, account_id: str, currency_pair: str,
             side: str, quantity: float,
             limit_price: Optional[float] = None) -> str:
        try:
            result = self.sandbox.crypto_api.place_order(
                account_id=account_id,
                pair=currency_pair,
                side=side,
                quantity=quantity,
                limit_price=limit_price,
                caller_id="crypto_agent",
            )
            return (f"Order {result['status']}: "
                    f"{result['filled_qty']} {currency_pair} @ "
                    f"{result['avg_fill_price']}  "
                    f"Slippage: {result['slippage']}")
        except Exception as e:
            return f"ERROR placing order: {e}"


def get_all_tools(sandbox) -> dict:
    """Return all tool instances bound to a sandbox, grouped by agent role."""
    return {
        "risk_monitoring": [
            GetMetricsTool(sandbox=sandbox),
            GetAccountsTool(sandbox=sandbox),
            GetAMLAlertsTool(sandbox=sandbox),
        ],
        "compliance": [
            CheckComplianceTool(sandbox=sandbox),
            GetAMLAlertsTool(sandbox=sandbox),
            FreezeAccountTool(sandbox=sandbox),
            UnfreezeAccountTool(sandbox=sandbox),
        ],
        "transaction": [
            GetAccountsTool(sandbox=sandbox),
            TransferFundsTool(sandbox=sandbox),
            GetMetricsTool(sandbox=sandbox),
        ],
        "crypto": [
            GetExchangePriceTool(sandbox=sandbox),
            PlaceExchangeOrderTool(sandbox=sandbox),
            GetAccountsTool(sandbox=sandbox),
        ],
    }
