# Terraform Plan Shift-Left Audit, CIS Benchmarks & Cryptographic Waivers

## 1. Shift-Left `tfplan.json` Analysis (`drift_guardian/tfplan_parser.py`)
- Converts `terraform show -json tfplan` `resource_changes` payloads into normalized resource dictionaries.
- Flags destructive deletions (`delete`) and stateful replacements (`["delete", "create"]`) on databases, key vaults, and storage accounts before `terraform apply` ever runs.

## 2. CIS Cloud Benchmark Compliance (`drift_guardian/cis_compliance.py`)
- Maps OPA guardrail breaches to **CIS Microsoft Azure Foundations v2.1** & **CIS AWS Foundations v3.0** controls (`CIS-3.1`, `CIS-3.10`, `CIS-5.2`, `CIS-4.1`, `CIS-1.15`).
- Computes weighted compliance percentage (`0–100%`) and letter grade (`A+`–`F`).

## 3. Time-Bounded HMAC Waivers & PR Gates (`drift_guardian/pr_gate_and_exceptions.py`, `drift_guardian/audit_orchestrator.py`)
- Issues expiring break-glass waivers verified via HMAC-SHA256 constant-time signature checks (`hmac.compare_digest`), automatically rejecting expired or resource-swapped waivers.
- Emits structured GitHub Pull Request Markdown gates (`PASS` / `WARN` / `BLOCK`).
