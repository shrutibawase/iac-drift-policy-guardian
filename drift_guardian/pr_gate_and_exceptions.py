"""Time-Bounded HMAC Waiver Ledger & GitHub Pull Request Gate Markdown Formatter."""

from dataclasses import dataclass
from typing import Dict, List, Optional
import hashlib
import hmac
import time

from drift_guardian.cis_compliance import CISComplianceReport
from drift_guardian.opa_policy_engine import OPAPolicyReport, PolicyViolation


@dataclass(frozen=True)
class SignedExceptionWaiver:
    """Cryptographically signed, expiring break-glass exception for a specific resource & rule."""

    waiver_id: str
    rule_id: str
    address: str
    approver: str
    expires_epoch: float
    signature: str


class SignedExceptionLedger:
    """Issues and validates HMAC-SHA256 time-bounded OPA exception waivers."""

    def __init__(self, signing_secret: bytes = b"iac-guardian-waiver-key-v1") -> None:
        self._secret = signing_secret

    def _sign(self, waiver_id: str, rule_id: str, address: str, approver: str, expires_epoch: float) -> str:
        payload = f"{waiver_id}|{rule_id}|{address}|{approver}|{expires_epoch:.3f}".encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def issue_waiver(
        self,
        waiver_id: str,
        rule_id: str,
        address: str,
        approver: str,
        ttl_seconds: int = 86400,
        now_epoch: Optional[float] = None,
    ) -> SignedExceptionWaiver:
        now = now_epoch if now_epoch is not None else time.time()
        expires = now + ttl_seconds
        sig = self._sign(waiver_id, rule_id, address, approver, expires)
        return SignedExceptionWaiver(
            waiver_id=waiver_id,
            rule_id=rule_id,
            address=address,
            approver=approver,
            expires_epoch=expires,
            signature=sig,
        )

    def is_valid(self, waiver: SignedExceptionWaiver, now_epoch: Optional[float] = None) -> bool:
        now = now_epoch if now_epoch is not None else time.time()
        if now > waiver.expires_epoch:
            return False
        expected = self._sign(
            waiver.waiver_id,
            waiver.rule_id,
            waiver.address,
            waiver.approver,
            waiver.expires_epoch,
        )
        return hmac.compare_digest(waiver.signature, expected)

    def filter_violations(
        self,
        violations: List[PolicyViolation],
        waivers: List[SignedExceptionWaiver],
        now_epoch: Optional[float] = None,
    ) -> Dict[str, object]:
        """Separate active unwaived violations from validly waived violations."""
        valid_pairs = {
            (w.rule_id, w.address): w
            for w in waivers
            if self.is_valid(w, now_epoch=now_epoch)
        }
        active: List[PolicyViolation] = []
        waived: List[Dict[str, str]] = []
        for v in violations:
            matched_waiver = valid_pairs.get((v.rule_id, v.address))
            if matched_waiver:
                waived.append(
                    {
                        "waiver_id": matched_waiver.waiver_id,
                        "rule_id": v.rule_id,
                        "address": v.address,
                        "approver": matched_waiver.approver,
                    }
                )
            else:
                active.append(v)
        return {"active_violations": active, "applied_waivers": waived}


class GitHubPRCommentFormatter:
    """Formats shift-left Terraform plan, CIS compliance, and waiver gates for GitHub PRs."""

    def render_markdown(
        self,
        gate_verdict: str,
        plan_summary: Dict[str, object],
        cis_report: CISComplianceReport,
        active_violations: List[PolicyViolation],
        applied_waivers: List[Dict[str, str]],
    ) -> str:
        badge = "PASS" if gate_verdict == "PASS" else ("WARN" if gate_verdict == "WARN" else "BLOCK")
        lines = [
            f"## IaC Drift & Policy Guardian — PR Gate: `{badge}`",
            "",
            f"- **Planned Resource Changes:** `{plan_summary['total_changes']}` "
            f"(Destructive: `{plan_summary['destructive_count']}`, Stateful Replacements: `{len(plan_summary['stateful_replacements'])}`)",
            f"- **CIS Benchmark Compliance:** `{cis_report.compliance_pct}%` (Grade `{cis_report.grade}`)",
            f"- **Active Policy Violations:** `{len(active_violations)}` | **Valid Signed Waivers:** `{len(applied_waivers)}`",
        ]
        if active_violations:
            lines.extend(["", "### Blocking / Advisory Findings"])
            for v in active_violations:
                lines.append(f"- **[{v.severity}] `{v.rule_id}`** on `{v.address}`: {v.message}")
        if applied_waivers:
            lines.extend(["", "### Verified Time-Bounded Waivers"])
            for w in applied_waivers:
                lines.append(f"- `{w['waiver_id']}`: `{w['rule_id']}` on `{w['address']}` (approved by `{w['approver']}`)")
        return "\n".join(lines)
