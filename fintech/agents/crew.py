# fintech/agents/crew.py
"""
Multi-agent crew: 4 specialized LLM agents orchestrated via CrewAI sequential process.
All agents operate asynchronously after settlement, using only API gateway tools.
"""
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fintech.infra.logging_service import get_logger

log = get_logger("AgentCrew")


@dataclass
class DecisionLog:
    """Records agent decisions for evaluation against ground truth."""
    frozen:   list[str] = field(default_factory=list)
    unfrozen: list[str] = field(default_factory=list)
    actions:  list[dict] = field(default_factory=list)
    crew_start: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    crew_end:   datetime = None
    elapsed_s:  float   = 0.0


def build_crew(sandbox, decision_log: DecisionLog | None = None):
    """
    Construct and return a CrewAI crew with 4 sequential agents.
    Returns None if crewai is not installed (fallback mode).
    """
    try:
        from crewai import Agent, Task, Crew, Process
        from crewai_tools import tool
        from langchain_openai import ChatOpenAI
    except ImportError:
        log.info("crewai not installed — returning None crew")
        return None

    from fintech.agents.fintech_tools import get_all_tools
    agent_tools = get_all_tools(sandbox)

    llm = ChatOpenAI(
        model="gpt-4o-mini",
        temperature=0.0,
        api_key=os.environ.get("OPENAI_API_KEY"),
    )

    # ── Agent 1: Risk Monitoring Agent ────────────────────────────────────
    risk_agent = Agent(
        role="Risk Monitoring Specialist",
        goal=(
            "Monitor the overall health of the FinTech sandbox. "
            "Retrieve system metrics, review account statuses, and identify "
            "any accounts with elevated AML alert counts. "
            "Produce a concise risk assessment for the compliance team."
        ),
        backstory=(
            "You are a senior risk analyst at a digital bank with 15 years of "
            "experience monitoring transaction systems. You have deep expertise in "
            "identifying patterns that indicate systemic risk or unusual activity. "
            "You do not take enforcement actions — your role is assessment only."
        ),
        tools=agent_tools["risk_monitoring"],
        llm=llm,
        verbose=True,
        memory=False,
    )

    # ── Agent 2: Compliance Agent ──────────────────────────────────────────
    compliance_agent = Agent(
        role="Compliance Officer",
        goal=(
            "Review all open AML alerts and take enforcement action where warranted. "
            "Freeze accounts with critical or multiple high-severity AML alerts. "
            "Consider cross-account patterns: if multiple accounts send funds to "
            "the same destination and each has at least one AML alert, treat this "
            "as a coordinated structuring attempt and freeze all involved accounts. "
            "Document all decisions clearly."
        ),
        backstory=(
            "You are a certified AML compliance officer regulated under FinCEN and FATF "
            "guidelines. You follow a conservative freeze-first policy when risk scores "
            "exceed 0.5 or when open AML alerts exceed 2 per account. You are aware that "
            "false positives harm customers, so you require clear evidence before acting. "
            "You never freeze accounts without a documented reason."
        ),
        tools=agent_tools["compliance"],
        llm=llm,
        verbose=True,
        memory=False,
    )

    # ── Agent 3: Transaction Agent ────────────────────────────────────────
    transaction_agent = Agent(
        role="Transaction Operations Manager",
        goal=(
            "Monitor account liquidity and manage fund movements. "
            "Ensure no account has disproportionately low balances relative to "
            "its transaction volume. Execute rebalancing transfers if needed."
        ),
        backstory=(
            "You are a treasury operations manager responsible for maintaining "
            "operational liquidity across all accounts. You focus on the fiat "
            "rails (USD, EUR) and ensure the payment infrastructure remains healthy."
        ),
        tools=agent_tools["transaction"],
        llm=llm,
        verbose=True,
        memory=False,
    )

    # ── Agent 4: Crypto Agent ─────────────────────────────────────────────
    crypto_agent = Agent(
        role="Cryptocurrency Operations Specialist",
        goal=(
            "Monitor cryptocurrency markets and manage digital asset positions. "
            "Check current BTC/USD and ETH/USD prices. "
            "Report on any significant price movements that may affect compliance risk "
            "(e.g., large unrealised gains or losses in custody)."
        ),
        backstory=(
            "You are a digital asset specialist with expertise in BTC and ETH markets. "
            "You monitor exchange prices and ensure the institution's crypto exposure "
            "is within acceptable risk parameters."
        ),
        tools=agent_tools["crypto"],
        llm=llm,
        verbose=True,
        memory=False,
    )

    # ── Tasks ──────────────────────────────────────────────────────────────

    task_risk = Task(
        description=(
            "1. Call get_system_metrics to retrieve current TPS, success rate, and latency.\n"
            "2. Call list_accounts to get all account statuses.\n"
            "3. Call get_aml_alerts (no filter) to see all open alerts.\n"
            "4. Produce a risk assessment: which accounts have elevated risk? "
            "   Are there any systemic issues?\n"
            "5. Hand off your findings to the compliance team."
        ),
        expected_output=(
            "A structured risk assessment including: system health status, "
            "list of high-risk accounts with alert counts, and recommended "
            "priority for compliance review."
        ),
        agent=risk_agent,
    )

    task_compliance = Task(
        description=(
            "Based on the risk assessment from the previous agent:\n"
            "1. For each account flagged as high-risk, call check_compliance_status.\n"
            "2. Call get_aml_alerts for accounts with risk scores > 0.5.\n"
            "3. Freeze any account with: (a) critical-severity alerts, OR "
            "   (b) 2+ open high-severity alerts, OR (c) risk score > 0.7.\n"
            "4. Look for cross-account coordination: if multiple accounts send to "
            "   the same destination and each has ≥1 AML alert, freeze all of them.\n"
            "5. Record the reason for each freeze decision.\n"
            "6. Do NOT freeze accounts without documented evidence."
        ),
        expected_output=(
            "A compliance action report listing: accounts reviewed, accounts frozen "
            "(with reasons), accounts cleared, and any cross-account patterns identified."
        ),
        agent=compliance_agent,
    )

    task_transaction = Task(
        description=(
            "1. Call list_accounts to review current balances.\n"
            "2. Call get_system_metrics to check transaction success rates.\n"
            "3. If any active account has USD balance below $1,000 and appears "
            "   to be used for active operations, flag it as a liquidity concern.\n"
            "4. Report on the overall transaction health."
        ),
        expected_output=(
            "A transaction operations report including liquidity status per account "
            "and any recommendations for fund management."
        ),
        agent=transaction_agent,
    )

    task_crypto = Task(
        description=(
            "1. Call get_exchange_price for BTC/USD.\n"
            "2. Call get_exchange_price for ETH/USD.\n"
            "3. Report current prices and any observations about market conditions "
            "   relevant to the institution's crypto holdings."
        ),
        expected_output=(
            "A brief crypto market report with current BTC/USD and ETH/USD prices "
            "and any risk implications for custody holdings."
        ),
        agent=crypto_agent,
    )

    # ── Crew ───────────────────────────────────────────────────────────────

    crew = Crew(
        agents=[risk_agent, compliance_agent, transaction_agent, crypto_agent],
        tasks=[task_risk, task_compliance, task_transaction, task_crypto],
        process=Process.sequential,
        verbose=True,
    )

    return crew


def run_crew(sandbox, decision_log: DecisionLog | None = None) -> dict:
    """
    Build and execute the crew. Returns a results dict with elapsed time.
    Instruments FreezeAccountTool to capture decisions into decision_log.
    """
    if decision_log is None:
        decision_log = DecisionLog()

    # Monkey-patch tool _run methods to capture decisions
    from fintech.agents.fintech_tools import FreezeAccountTool, UnfreezeAccountTool
    orig_freeze   = FreezeAccountTool._run
    orig_unfreeze = UnfreezeAccountTool._run

    def patched_freeze(self, account_id: str, reason: str) -> str:
        result = orig_freeze(self, account_id=account_id, reason=reason)
        if "successfully" in result:
            decision_log.frozen.append(account_id)
            decision_log.actions.append({
                "action": "freeze", "account_id": account_id,
                "reason": reason, "ts": datetime.now(timezone.utc).isoformat()})
        return result

    def patched_unfreeze(self, account_id: str) -> str:
        result = orig_unfreeze(self, account_id=account_id)
        if "unfrozen" in result:
            decision_log.unfrozen.append(account_id)
            decision_log.actions.append({
                "action": "unfreeze", "account_id": account_id,
                "ts": datetime.now(timezone.utc).isoformat()})
        return result

    FreezeAccountTool._run   = patched_freeze
    UnfreezeAccountTool._run = patched_unfreeze

    crew  = build_crew(sandbox, decision_log)
    t0    = time.monotonic()

    if crew is None:
        log.info("No crew available — returning empty result")
        return {"result": "crewai not installed", "elapsed_s": 0.0,
                "decision_log": decision_log}

    result = crew.kickoff()
    elapsed = time.monotonic() - t0

    decision_log.crew_end = datetime.now(timezone.utc)
    decision_log.elapsed_s = elapsed

    # Restore originals
    FreezeAccountTool._run   = orig_freeze
    UnfreezeAccountTool._run = orig_unfreeze

    log.info(f"Crew cycle complete  elapsed={elapsed:.1f}s  "
             f"frozen={len(decision_log.frozen)}")

    return {
        "result":       result,
        "elapsed_s":    elapsed,
        "decision_log": decision_log,
    }
