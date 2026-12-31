"""CIS Microsoft Azure v2.1 & AWS v3.0 Benchmark Compliance Scorer."""

from dataclasses import dataclass
from typing import Dict, List

from drift_guardian.opa_policy_engine import OPAPolicyReport


RULE_TO_CIS_CONTROL: Dict[str, tuple] = {
    "OPA-001-NO-PUBLIC-STORAGE": ("CIS-3.1", "Ensure public network access on storage accounts/buckets is disabled"),
    "OPA-002-TLS-1-2-MINIMUM": ("CIS-3.10", "Ensure Minimum TLS Version is set to TLS 1.2 or higher"),
    "OPA-003-NO-WILDCARD-ADMIN-INGRESS": ("CIS-5.2", "Ensure SSH/RDP access from the Internet (0.0.0.0/0) is restricted"),
    "OPA-004-KMS-ENCRYPTION-REQUIRED": ("CIS-4.1", "Ensure data disks and databases enable customer-managed encryption"),
    "OPA-005-MANDATORY-FINOPS-TAGS": ("CIS-1.15", "Ensure governance ownership and cost-center tags are populated"),
}


@dataclass(frozen=True)
class CISComplianceReport:
    """Weighted CIS benchmark score, letter grade, and non-compliant controls."""

    compliance_pct: float
    grade: str
    evaluated_controls: int
    failed_controls: List[str]


class CISBenchmarkScorer:
    """Computes CIS Cloud Benchmark compliance percentages from OPA evaluations."""

    @staticmethod
    def _grade(score: float) -> str:
        if score >= 95.0:
            return "A+"
        if score >= 90.0:
            return "A"
        if score >= 80.0:
            return "B"
        if score >= 70.0:
            return "C"
        if score >= 60.0:
            return "D"
        return "F"

    def score(self, resource_count: int, policy_report: OPAPolicyReport) -> CISComplianceReport:
        """Compute compliance percentage factoring critical DENY vs advisory WARN findings."""
        total_controls = max(len(RULE_TO_CIS_CONTROL), resource_count * 2)
        penalty = (policy_report.deny_count * 15.0) + (policy_report.warn_count * 4.0)
        score = round(max(0.0, min(100.0, 100.0 - penalty)), 2)

        failed: List[str] = []
        seen = set()
        for v in policy_report.violations:
            ctrl_id, title = RULE_TO_CIS_CONTROL.get(v.rule_id, (v.rule_id, v.message))
            entry = f"{ctrl_id} ({title}) on {v.address}"
            if entry not in seen:
                seen.add(entry)
                failed.append(entry)

        return CISComplianceReport(
            compliance_pct=score,
            grade=self._grade(score),
            evaluated_controls=total_controls,
            failed_controls=failed,
        )
