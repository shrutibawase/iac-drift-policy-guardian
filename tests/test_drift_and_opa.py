import unittest

from cli import run_drift_and_policy_demo
from drift_guardian.opa_policy_engine import OPAPolicyEngine
from drift_guardian.remediation_planner import GitOpsRemediationPlanner
from drift_guardian.state_drift import TerraformDriftAnalyzer, TerraformResource


class TestDriftAndOPAGuardian(unittest.TestCase):
    def test_state_drift_modified_deleted_shadow_and_blast_radius(self) -> None:
        resources = [
            TerraformResource(
                address="azurerm_virtual_network.hub",
                resource_type="azurerm_virtual_network",
                provider="azurerm",
                attributes={"address_space": "10.0.0.0/16"},
            ),
            TerraformResource(
                address="azurerm_subnet.app",
                resource_type="azurerm_subnet",
                provider="azurerm",
                attributes={"cidr": "10.0.1.0/24"},
                depends_on=("azurerm_virtual_network.hub",),
            ),
            TerraformResource(
                address="azurerm_key_vault.core",
                resource_type="azurerm_key_vault",
                provider="azurerm",
                attributes={"min_tls_version": "TLS1_2"},
                depends_on=("azurerm_subnet.app",),
            ),
        ]
        live = {
            "azurerm_virtual_network.hub": {"address_space": "10.1.0.0/16", "public_network_access_enabled": True},
            "azurerm_subnet.app": {"cidr": "10.0.1.0/24"},
            # azurerm_key_vault.core missing -> DELETED_OUT_OF_BAND
            "aws_s3_bucket.clickops": {"resource_type": "aws_s3_bucket", "acl": "public-read"},
        }

        res = TerraformDriftAnalyzer().analyze(resources, live)
        self.assertEqual(res["total_evaluated"], 4)
        self.assertEqual(res["drifted_count"], 3)
        self.assertEqual(res["shadow_count"], 1)

        by_addr = {r.address: r for r in res["records"]}
        self.assertEqual(by_addr["azurerm_virtual_network.hub"].drift_kind, "MODIFIED_OUT_OF_BAND")
        self.assertEqual(by_addr["azurerm_virtual_network.hub"].severity, "CRITICAL")
        self.assertEqual(
            by_addr["azurerm_virtual_network.hub"].downstream_impacted,
            ["azurerm_key_vault.core", "azurerm_subnet.app"],
        )
        self.assertEqual(by_addr["azurerm_key_vault.core"].drift_kind, "DELETED_OUT_OF_BAND")
        self.assertEqual(by_addr["aws_s3_bucket.clickops"].drift_kind, "UNMANAGED_SHADOW")

    def test_opa_policy_engine_blocks_insecure_infra_and_compiles_rego(self) -> None:
        engine = OPAPolicyEngine()
        infra = {
            "azurerm_storage_account.logs": {
                "resource_type": "azurerm_storage_account",
                "public_network_access_enabled": True,
                "min_tls_version": "TLS1_0",
                "tags": {"Owner": "sec"},
            },
            "aws_security_group_rule.ssh": {
                "resource_type": "aws_security_group_rule",
                "source_cidr": "0.0.0.0/0",
                "destination_port": 22,
                "tags": {"Owner": "net", "Environment": "prod", "CostCenter": "CC1"},
            },
        }
        report = engine.evaluate_resources(infra)
        self.assertFalse(report.passed)
        self.assertEqual(report.deny_count, 3)
        self.assertEqual(report.warn_count, 1)

        rego = engine.compile_rego_policy()
        self.assertIn("package terraform.zero_trust", rego)
        self.assertIn("deny[msg]", rego)

    def test_remediation_planner_and_cli_demo(self) -> None:
        out = run_drift_and_policy_demo()
        self.assertEqual(out["drift_summary"]["drifted_count"], 3)
        self.assertFalse(out["opa_policy"]["passed"])
        self.assertGreaterEqual(out["opa_policy"]["deny_count"], 3)
        self.assertEqual(out["remediation_plan"]["auto_remediable_count"], 2)
        self.assertEqual(out["remediation_plan"]["shadow_prune_count"], 1)


if __name__ == "__main__":
    unittest.main()
