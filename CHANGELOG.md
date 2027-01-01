# Changelog

All notable releases of **IaC Drift & Policy Guardian** are documented in this file.

## [1.0.0] - 2027-01-02

### Added
- **Terraform State Drift & Blast-Radius Engine (`drift_guardian/state_drift.py`, `drift_guardian/remediation_planner.py`)**: Detects `MODIFIED_OUT_OF_BAND`, `DELETED_OUT_OF_BAND`, and `UNMANAGED_SHADOW` click-ops resources, maps reverse `depends_on` blast radii, and emits targeted Terraform revert/import commands.
- **OPA/Rego Guardrails & Rego Compiler (`drift_guardian/opa_policy_engine.py`)**: Evaluates public storage exposure, TLS 1.2 minimums, `0.0.0.0/0` SSH/RDP rules, KMS encryption, and FinOps tags while compiling `package terraform.zero_trust` Rego code.
- **Shift-Left `tfplan.json`, CIS Benchmarks & HMAC Waivers (`drift_guardian/tfplan_parser.py`, `drift_guardian/cis_compliance.py`, `drift_guardian/pr_gate_and_exceptions.py`, `drift_guardian/audit_orchestrator.py`)**: Blocks stateful replacements (`["delete", "create"]`), scores CIS Azure v2.1 / AWS v3.0 compliance (`A+`–`F`), enforces expiring HMAC-SHA256 waivers, and generates GitHub PR Markdown gates.
- **Live HTTP Gate, Prometheus & Packaging (`drift_guardian/policy_http_server.py`, `Dockerfile`, `deploy/`)**: Serves `/healthz`, `/status`, `/metrics`, and `POST /audit-plan` on `:9118`, accompanied by a Grafana dashboard, non-root `USER 10001:10001` Dockerfile, Kubernetes Helm Chart + daily `CronJob`, and `9/9` unit + live HTTP E2E tests.
