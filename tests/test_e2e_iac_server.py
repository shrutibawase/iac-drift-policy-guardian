import json
from pathlib import Path
import threading
import unittest
from urllib import error, request

from drift_guardian.policy_http_server import create_policy_server


REPO_ROOT = Path(__file__).resolve().parent.parent


class TestE2EIacGuardianServerAndPackaging(unittest.TestCase):
    def test_live_http_audit_plan_status_and_prometheus_metrics(self) -> None:
        server = create_policy_server(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["service"], "iac-drift-policy-guardian")

            # Clean non-destructive plan -> PASS
            clean_plan = json.dumps(
                {
                    "resource_changes": [
                        {
                            "address": "azurerm_storage_account.clean",
                            "type": "azurerm_storage_account",
                            "change": {
                                "actions": ["create"],
                                "after": {
                                    "public_network_access_enabled": False,
                                    "min_tls_version": "TLS1_2",
                                    "tags": {"Owner": "sec", "Environment": "prod", "CostCenter": "CC-1"},
                                },
                            },
                        }
                    ]
                }
            ).encode("utf-8")
            req_pass = request.Request(
                f"http://127.0.0.1:{port}/audit-plan",
                data=clean_plan,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req_pass, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["gate_verdict"], "PASS")
                self.assertEqual(body["cis_grade"], "A+")

            # Dangerous public storage + stateful DB replace -> BLOCK
            bad_plan = json.dumps(
                {
                    "resource_changes": [
                        {
                            "address": "azurerm_storage_account.exposed",
                            "type": "azurerm_storage_account",
                            "change": {
                                "actions": ["update"],
                                "after": {
                                    "public_network_access_enabled": True,
                                    "min_tls_version": "TLS1_0",
                                    "tags": {"Owner": "dev"},
                                },
                            },
                        }
                    ]
                }
            ).encode("utf-8")
            req_block = request.Request(
                f"http://127.0.0.1:{port}/audit-plan",
                data=bad_plan,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req_block, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["gate_verdict"], "BLOCK")
                self.assertEqual(body["active_deny_count"], 2)

            with request.urlopen(f"http://127.0.0.1:{port}/status", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                status = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(status["plan_audits"]["PASS"], 1)
                self.assertEqual(status["plan_audits"]["BLOCK"], 1)

            with request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                metrics = resp.read().decode("utf-8")
                self.assertIn('iac_guardian_plan_audits_total{verdict="pass"} 1', metrics)
                self.assertIn('iac_guardian_plan_audits_total{verdict="block"} 1', metrics)
                self.assertIn('iac_guardian_policy_violations_total{severity="deny"} 2', metrics)

            bad_req = request.Request(
                f"http://127.0.0.1:{port}/audit-plan",
                data=b"{bad",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(error.HTTPError) as ctx:
                request.urlopen(bad_req, timeout=3)
            self.assertEqual(ctx.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_dockerfile_helm_cronjob_and_grafana_invariants(self) -> None:
        dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile_text)
        self.assertIn("EXPOSE 9118", dockerfile_text)
        self.assertIn("/healthz", dockerfile_text)

        cronjob_text = (
            REPO_ROOT / "deploy" / "helm" / "iac-guardian" / "templates" / "cronjob-drift-scan.yaml"
        ).read_text(encoding="utf-8")
        self.assertIn("kind: CronJob", cronjob_text)
        self.assertIn('command: ["python", "cli.py", "--json"]', cronjob_text)

        dashboard = json.loads(
            (REPO_ROOT / "deploy" / "grafana_iac_guardian_dashboard.json").read_text(encoding="utf-8")
        )
        self.assertEqual(dashboard["uid"], "iac-drift-policy-guardian-v1")
        self.assertEqual(len(dashboard["panels"]), 4)


if __name__ == "__main__":
    unittest.main()
