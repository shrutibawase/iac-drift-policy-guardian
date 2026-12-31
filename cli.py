"""CLI Entrypoint for Terraform Infrastructure Drift & OPA/Rego Policy Guardian."""

import argparse
import json
from typing import Dict

from drift_guardian.opa_policy_engine import OPAPolicyEngine
from drift_guardian.remediation_planner import GitOpsRemediationPlanner
from drift_guardian.state_drift import TerraformDriftAnalyzer, TerraformResource

try:
    from rich.console import Console
    from rich.table import Table
    _HAS_RICH = True
except ImportError:  # pragma: no cover
    _HAS_RICH = False


def run_drift_and_policy_demo() -> Dict[str, object]:
    """Run Terraform state diff, OPA Rego policy audit, and blast-radius remediation planning."""
    state_resources = [
        TerraformResource(
            address="azurerm_storage_account.datalake",
            resource_type="azurerm_storage_account",
            provider="azurerm",
            attributes={
                "resource_type": "azurerm_storage_account",
                "public_network_access_enabled": False,
                "min_tls_version": "TLS1_2",
                "tags": {"Owner": "platform-sec", "Environment": "prod", "CostCenter": "CC-104"},
            },
        ),
        TerraformResource(
            address="azurerm_network_security_rule.ssh_bastion",
            resource_type="azurerm_network_security_rule",
            provider="azurerm",
            attributes={
                "resource_type": "azurerm_network_security_rule",
                "source_cidr": "10.20.0.0/16",
                "destination_port": 22,
                "tags": {"Owner": "netops", "Environment": "prod", "CostCenter": "CC-104"},
            },
        ),
        TerraformResource(
            address="azurerm_mssql_database.ledger",
            resource_type="azurerm_mssql_database",
            provider="azurerm",
            attributes={
                "resource_type": "azurerm_mssql_database",
                "encrypted": True,
                "kms_key_id": "kv-prod-cmk-01",
                "tags": {"Owner": "payments", "Environment": "prod", "CostCenter": "CC-202"},
            },
            depends_on=("azurerm_storage_account.datalake",),
        ),
    ]

    # Live cloud state exhibits click-ops public storage drift + open 0.0.0.0/0 SSH rule + shadow VM!
    live_inventory = {
        "azurerm_storage_account.datalake": {
            "resource_type": "azurerm_storage_account",
            "public_network_access_enabled": True,
            "min_tls_version": "TLS1_0",
            "tags": {"Owner": "platform-sec", "Environment": "prod", "CostCenter": "CC-104"},
        },
        "azurerm_network_security_rule.ssh_bastion": {
            "resource_type": "azurerm_network_security_rule",
            "source_cidr": "0.0.0.0/0",
            "destination_port": 22,
            "tags": {"Owner": "netops", "Environment": "prod", "CostCenter": "CC-104"},
        },
        "azurerm_mssql_database.ledger": {
            "resource_type": "azurerm_mssql_database",
            "encrypted": True,
            "kms_key_id": "kv-prod-cmk-01",
            "tags": {"Owner": "payments", "Environment": "prod", "CostCenter": "CC-202"},
        },
        "aws_s3_bucket.shadow_clickops_dump": {
            "resource_type": "aws_s3_bucket",
            "acl": "public-read",
        },
    }

    drift_res = TerraformDriftAnalyzer().analyze(state_resources, live_inventory)
    opa_engine = OPAPolicyEngine()
    policy_rep = opa_engine.evaluate_resources(live_inventory)
    plan = GitOpsRemediationPlanner().plan(drift_res["records"], policy_rep)

    return {
        "drift_summary": {
            "total_evaluated": drift_res["total_evaluated"],
            "drifted_count": drift_res["drifted_count"],
            "critical_count": drift_res["critical_count"],
            "shadow_count": drift_res["shadow_count"],
        },
        "opa_policy": {
            "passed": policy_rep.passed,
            "deny_count": policy_rep.deny_count,
            "warn_count": policy_rep.warn_count,
            "violated_rules": sorted({v.rule_id for v in policy_rep.violations}),
        },
        "remediation_plan": {
            "auto_remediable_count": plan.auto_remediable_count,
            "approval_required_count": plan.approval_required_count,
            "shadow_prune_count": plan.shadow_prune_count,
            "actions": [
                {"address": a.address, "strategy": a.strategy, "command": a.command}
                for a in plan.actions
            ],
        },
    }


def _print_human_summary(result: Dict[str, object]) -> None:
    if _HAS_RICH:
        console = Console()
        table = Table(title="IaC Drift & Policy Guardian — Remediation Report")
        table.add_column("Resource Address", style="cyan")
        table.add_column("Strategy", style="yellow")
        table.add_column("Command", style="green")

        for act in result["remediation_plan"]["actions"]:
            table.add_row(act["address"], act["strategy"], act["command"])
        console.print(table)
    else:
        print(json.dumps(result, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Terraform Drift Detection & OPA/Rego Policy-as-Code Guardian CLI"
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON drift & OPA audit report")
    args = parser.parse_args()

    result = run_drift_and_policy_demo()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_human_summary(result)


if __name__ == "__main__":
    main()
