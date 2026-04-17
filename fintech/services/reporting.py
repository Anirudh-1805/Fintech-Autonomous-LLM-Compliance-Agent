# fintech/services/reporting.py
"""
ReportingModule — Terminal sink (Module counted in 15, no outgoing dependencies).
Aggregates system state into regulatory and management reports.
Receives data; produces no callbacks to other modules.
"""
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal

from fintech.infra.logging_service import get_logger

log = get_logger("ReportingModule")


@dataclass
class Report:
    report_id: str
    report_type: str
    generated_at: datetime
    data: dict
    format: str = "json"   # "json" or "text"


class ReportingModule:
    """
    Terminal Sink (no outgoing module calls) — ReportingModule

    Generates:
    - Regulatory compliance reports (FATF, AML)
    - Executive dashboard snapshots
    - Transaction volume summaries
    - Risk exposure reports

    Terminal sink: aggregates data for reporting only; initiates no calls to
    other modules.
    """

    def __init__(self):
        self._reports: list[Report] = []
        log.info("ReportingModule initialised")

    def generate_compliance_report(self, sandbox) -> Report:
        """Generate a FATF-style compliance summary from sandbox state."""
        import uuid

        aml_summary  = sandbox.aml_engine.summary()
        acct_summary = sandbox.account_manager.summary()
        tx_summary   = sandbox.transaction_engine.summary()
        kyc_summary  = sandbox.kyc_service.summary()

        data = {
            "report_period":    datetime.now(timezone.utc).isoformat(),
            "accounts":         acct_summary,
            "kyc_distribution": kyc_summary,
            "transactions":     tx_summary,
            "aml_alerts": {
                "total_open":  aml_summary["open"],
                "by_pattern":  aml_summary["by_pattern"],
                "by_severity": aml_summary["by_severity"],
            },
            "frozen_accounts": sum(
                1 for a in sandbox.account_manager.list_accounts()
                if a.status.value == "frozen"),
        }

        report = Report(
            report_id=str(uuid.uuid4()),
            report_type="compliance_summary",
            generated_at=datetime.now(timezone.utc),
            data=data,
        )
        self._reports.append(report)
        log.info(f"Compliance report generated: {report.report_id[:8]}")
        return report

    def generate_risk_report(self, sandbox) -> Report:
        """Generate a risk exposure report highlighting high-risk accounts."""
        import uuid

        high_risk = []
        for account in sandbox.account_manager.list_accounts():
            risk_score = sandbox.aml_engine.composite_risk_score(account.account_id)
            if risk_score > 0.5:
                high_risk.append({
                    "account_id": account.account_id,
                    "owner":      account.owner_name,
                    "kyc_tier":   account.kyc_tier,
                    "status":     account.status.value
                                  if hasattr(account.status, "value")
                                  else account.status,
                    "risk_score": round(risk_score, 3),
                })

        data = {
            "generated_at":       datetime.now(timezone.utc).isoformat(),
            "total_high_risk":    len(high_risk),
            "high_risk_accounts": sorted(
                high_risk, key=lambda x: x["risk_score"], reverse=True),
        }
        report = Report(
            report_id=str(uuid.uuid4()),
            report_type="risk_exposure",
            generated_at=datetime.now(timezone.utc),
            data=data,
        )
        self._reports.append(report)
        return report

    def format_text_report(self, report: Report) -> str:
        lines = [
            f"== {report.report_type.upper().replace('_', ' ')} ==",
            f"Generated: {report.generated_at.isoformat()}",
            f"Report ID: {report.report_id}",
            "",
            json.dumps(report.data, indent=2, default=str),
        ]
        return "\n".join(lines)

    def get_reports(self, report_type: str | None = None) -> list[Report]:
        if report_type:
            return [r for r in self._reports if r.report_type == report_type]
        return list(self._reports)

    def summary(self) -> dict:
        return {
            "total_reports": len(self._reports),
            "types": list({r.report_type for r in self._reports}),
        }
