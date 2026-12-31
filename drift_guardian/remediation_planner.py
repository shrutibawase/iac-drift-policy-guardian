"""Automated GitOps Remediation Planner for Terraform Drift & Policy Violations."""

from dataclasses import dataclass, field
from typing import Dict, List

from drift_guardian.opa_policy_engine import OPAPolicyReport
from drift_guardian.state_drift import ResourceDriftRecord


@dataclass(frozen=True)
class RemediationAction:
    """Deterministic remediation step generated for one drifted or unmanaged resource."""

    address: str
    strategy: str  # AUTO_REVERT_APPLY, HUMAN_APPROVAL_REPAIR, IMPORT_OR_PRUNE_SHADOW
    command: str
    rationale: str
    downstream_blast_count: int


@dataclass
class RemediationPlan:
    """Ordered remediation execution plan gated by OPA policy and blast-radius safety."""

    auto_remediable_count: int
    approval_required_count: int
    shadow_prune_count: int
    policy_blocked: bool = False
    actions: List[RemediationAction] = field(default_factory=list)


class GitOpsRemediationPlanner:
    """Generates blast-radius-aware Terraform remediation commands for drifted cloud state."""

    def plan(
        self,
        drift_records: List[ResourceDriftRecord],
        policy_report: OPAPolicyReport,
    ) -> RemediationPlan:
        actions: List[RemediationAction] = []
        auto_count = 0
        approval_count = 0
        shadow_count = 0

        for rec in drift_records:
            if rec.drift_kind == "IN_SYNC":
                continue

            blast = len(rec.downstream_impacted)
            if rec.drift_kind == "UNMANAGED_SHADOW":
                shadow_count += 1
                actions.append(
                    RemediationAction(
                        address=rec.address,
                        strategy="IMPORT_OR_PRUNE_SHADOW",
                        command=f"terraform import {rec.address} <cloud-resource-id>",
                        rationale="Unmanaged click-ops shadow resource detected outside Terraform state.",
                        downstream_blast_count=0,
                    )
                )
            elif rec.drift_kind == "DELETED_OUT_OF_BAND" or blast >= 2:
                approval_count += 1
                actions.append(
                    RemediationAction(
                        address=rec.address,
                        strategy="HUMAN_APPROVAL_REPAIR",
                        command=f"terraform plan -target={rec.address} -out=repair.tfplan",
                        rationale=(
                            f"{rec.drift_kind} affects {blast} downstream resources; requires manual SRE review."
                        ),
                        downstream_blast_count=blast,
                    )
                )
            else:
                auto_count += 1
                changed = ", ".join(d.key for d in rec.deltas)
                actions.append(
                    RemediationAction(
                        address=rec.address,
                        strategy="AUTO_REVERT_APPLY",
                        command=f"terraform apply -auto-approve -target={rec.address}",
                        rationale=f"Revert out-of-band drift on [{changed}] cleanly via GitOps reconciliation.",
                        downstream_blast_count=blast,
                    )
                )

        return RemediationPlan(
            auto_remediable_count=auto_count,
            approval_required_count=approval_count,
            shadow_prune_count=shadow_count,
            policy_blocked=(not policy_report.passed),
            actions=actions,
        )
