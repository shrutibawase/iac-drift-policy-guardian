from dataclasses import replace
import unittest

from cli import run_pr_audit_demo
from drift_guardian.audit_orchestrator import PRPlanAndDriftAuditPipeline
from drift_guardian.cis_compliance import CISBenchmarkScorer
from drift_guardian.opa_policy_engine import OPAPolicyReport, PolicyViolation
from drift_guardian.pr_gate_and_exceptions import SignedExceptionLedger
from drift_guardian.tfplan_parser import TerraformPlanParser


class TestDay2PRAudit(unittest.TestCase):
    def test_tfplan_parser_detects_stateful_replacement_and_ignores_noop(self) -> None:
        plan = {
            "resource_changes": [
                {
                    "address": "azurerm_storage_account.unchanged",
                    "type": "azurerm_storage_account",
                    "change": {"actions": ["no-op"], "after": {}},
                },
                {
                    "address": "azurerm_mssql_database.core",
                    "type": "azurerm_mssql_database",
                    "change": {
                        "actions": ["delete", "create"],
                        "after": {"encrypted": True, "kms_key_id": "cmk-1"},
                    },
                },
            ]
        }
        parsed = TerraformPlanParser().parse_plan_json(plan)
        self.assertEqual(parsed["total_changes"], 1)
        self.assertEqual(parsed["destructive_count"], 1)
        self.assertEqual(parsed["stateful_replacements"], ["azurerm_mssql_database.core"])

    def test_cis_compliance_scorer_and_grade_bounds(self) -> None:
        clean_rep = CISBenchmarkScorer().score(
            3, OPAPolicyReport(passed=True, deny_count=0, warn_count=0, violations=[])
        )
        self.assertEqual(clean_rep.compliance_pct, 100.0)
        self.assertEqual(clean_rep.grade, "A+")

        bad_rep = CISBenchmarkScorer().score(
            2,
            OPAPolicyReport(
                passed=False,
                deny_count=3,
                warn_count=1,
                violations=[
                    PolicyViolation(
                        "OPA-001-NO-PUBLIC-STORAGE",
                        "azurerm_storage_account.x",
                        "azurerm_storage_account",
                        "DENY",
                        "public enabled",
                    )
                ],
            ),
        )
        self.assertEqual(bad_rep.compliance_pct, 51.0)
        self.assertEqual(bad_rep.grade, "F")
        self.assertIn("CIS-3.1", bad_rep.failed_controls[0])

    def test_signed_waiver_verification_and_expiration(self) -> None:
        ledger = SignedExceptionLedger()
        now = 1_700_000_000.0
        waiver = ledger.issue_waiver(
            "WVR-1",
            "OPA-005-MANDATORY-FINOPS-TAGS",
            "aws_s3_bucket.tmp",
            "sec-lead@org.io",
            ttl_seconds=600,
            now_epoch=now,
        )
        self.assertTrue(ledger.is_valid(waiver, now_epoch=now + 300))
        self.assertFalse(ledger.is_valid(waiver, now_epoch=now + 700))

        tampered = replace(waiver, address="aws_s3_bucket.prod")
        self.assertFalse(ledger.is_valid(tampered, now_epoch=now + 100))

    def test_unified_audit_pr_pipeline_and_cli_demo(self) -> None:
        out = run_pr_audit_demo()
        # Stateful replacement blocks PR even after FinOps WARN is waived cleanly
        self.assertEqual(out["gate_verdict"], "BLOCK")
        self.assertEqual(out["stateful_replacements"], ["azurerm_mssql_database.payments_db"])
        self.assertEqual(out["cis_compliance_pct"], 100.0)
        self.assertEqual(out["cis_grade"], "A+")
        self.assertEqual(len(out["applied_waivers"]), 1)

        # Clean non-destructive plan with zero violations returns PASS
        pipeline = PRPlanAndDriftAuditPipeline()
        clean_res = pipeline.audit_pull_request(
            {
                "resource_changes": [
                    {
                        "address": "azurerm_storage_account.ok",
                        "type": "azurerm_storage_account",
                        "change": {
                            "actions": ["create"],
                            "after": {
                                "public_network_access_enabled": False,
                                "min_tls_version": "TLS1_2",
                                "tags": {"Owner": "sre", "Environment": "prod", "CostCenter": "CC-9"},
                            },
                        },
                    }
                ]
            }
        )
        self.assertEqual(clean_res["gate_verdict"], "PASS")
        self.assertIn("PR Gate: `PASS`", clean_res["pr_markdown"])


if __name__ == "__main__":
    unittest.main()
