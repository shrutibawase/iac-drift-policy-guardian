# Terraform Drift Graph & OPA/Rego Policy-as-Code Architecture

## 1. Out-of-Band Drift & Dependency Blast Radius (`drift_guardian/state_drift.py`)
- Compares desired `TerraformResource` attributes against live cloud API inventories.
- Distinguishes out-of-band modifications (`MODIFIED_OUT_OF_BAND`), deleted resources (`DELETED_OUT_OF_BAND`), and unmanaged click-ops creations (`UNMANAGED_SHADOW`).
- Builds a reverse `depends_on` adjacency graph so drifted root networking/IAM components immediately report all impacted downstream databases and clusters.

## 2. OPA/Rego Zero-Trust & FinOps Guardrails (`drift_guardian/opa_policy_engine.py`)
- Evaluates storage isolation, TLS version minimums (`TLS1_2`), wildcard SSH/RDP blocking, KMS encryption, and mandatory FinOps tags (`Owner`, `Environment`, `CostCenter`), paired with compiled `.rego` policy output.

## 3. Safe GitOps Remediation (`drift_guardian/remediation_planner.py`)
- Routes low-blast attribute reverts to targeted `terraform apply -auto-approve -target=...`, while gating destructive deletions or multi-hop dependencies behind `HUMAN_APPROVAL_REPAIR`.
