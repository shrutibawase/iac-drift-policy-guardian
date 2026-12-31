"""Unified Shift-Left Terraform Plan Audit, CIS Compliance & Waiver Gate Pipeline."""

from typing import Dict, List, Optional

from drift_guardian.cis_compliance import CISBenchmarkScorer
from drift_guardian.opa_policy_engine import OPAPolicyEngine, OPAPolicyReport
from drift_guardian.pr_gate_and_exceptions import (
    GitHubPRCommentFormatter,
    SignedExceptionLedger,
    SignedExceptionWaiver,
)
from drift_guardian.tfplan_parser import TerraformPlanParser


class PRPlanAndDriftAuditPipeline:
    """Evaluates tfplan.json against OPA rules, signed waivers, stateful drops, and CIS grades."""

    def __init__(
        self,
        plan_parser: Optional[TerraformPlanParser] = None,
        opa_engine: Optional[OPAPolicyEngine] = None,
        cis_scorer: Optional[CISBenchmarkScorer] = None,
        exception_ledger: Optional[SignedExceptionLedger] = None,
    ) -> None:
        self.plan_parser = plan_parser or TerraformPlanParser()
        self.opa_engine = opa_engine or OPAPolicyEngine()
        self.cis_scorer = cis_scorer or CISBenchmarkScorer()
        self.exception_ledger = exception_ledger or SignedExceptionLedger()
        self.pr_formatter = GitHubPRCommentFormatter()

    def audit_pull_request(
        self,
        tfplan: Dict[str, object],
        waivers: Optional[List[SignedExceptionWaiver]] = None,
        now_epoch: Optional[float] = None,
    ) -> Dict[str, object]:
        """Run tfplan parsing, OPA policy evaluation, waiver filtering, CIS scoring & PR formatting."""
        plan_res = self.plan_parser.parse_plan_json(tfplan)
        opa_resources = plan_res["opa_resources"]
        raw_policy_report = self.opa_engine.evaluate_resources(opa_resources)

        filtered = self.exception_ledger.filter_violations(
            raw_policy_report.violations,
            waivers or [],
            now_epoch=now_epoch,
        )
        active_violations = filtered["active_violations"]
        applied_waivers = filtered["applied_waivers"]

        effective_deny = sum(1 for v in active_violations if v.severity == "DENY")
        effective_warn = sum(1 for v in active_violations if v.severity == "WARN")
        effective_report = OPAPolicyReport(
            passed=(effective_deny == 0),
            deny_count=effective_deny,
            warn_count=effective_warn,
            violations=active_violations,
        )

        cis_report = self.cis_scorer.score(len(opa_resources), effective_report)
        has_stateful_replace = len(plan_res["stateful_replacements"]) > 0

        if effective_deny > 0 or has_stateful_replace:
            gate_verdict = "BLOCK"
        elif effective_warn > 0:
            gate_verdict = "WARN"
        else:
            gate_verdict = "PASS"

        pr_markdown = self.pr_formatter.render_markdown(
            gate_verdict=gate_verdict,
            plan_summary=plan_res,
            cis_report=cis_report,
            active_violations=active_violations,
            applied_waivers=applied_waivers,
        )

        return {
            "gate_verdict": gate_verdict,
            "total_changes": plan_res["total_changes"],
            "destructive_count": plan_res["destructive_count"],
            "stateful_replacements": plan_res["stateful_replacements"],
            "cis_compliance_pct": cis_report.compliance_pct,
            "cis_grade": cis_report.grade,
            "active_deny_count": effective_deny,
            "active_warn_count": effective_warn,
            "applied_waivers": applied_waivers,
            "pr_markdown": pr_markdown,
        }
