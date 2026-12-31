# 🛠️ IaC Drift & Policy Guardian

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Terraform](https://img.shields.io/badge/Terraform-Drift_Graph-844FBA?style=for-the-badge&logo=terraform&logoColor=white)](https://terraform.io)
[![OPA Rego](https://img.shields.io/badge/OPA-Policy_as_Code-00B4AB?style=for-the-badge)](https://openpolicyagent.org)

> **Architected by:** [Shruti Bawase](https://github.com/shrutibawase)  
> **Production Caliber:** Terraform State vs Live Cloud Drift Graph Analyzer, Blast-Radius Dependency Propagation, OPA/Rego Security Policy Engine, and Automated GitOps Remediation Planner.

---

## 🏛️ Continuous Infrastructure Governance & Self-Healing

Console click-ops changes silently bypass Terraform pull requests and introduce public endpoints or wildcard ingress rules. **IaC Drift & Policy Guardian** closes the governance loop:

1. **Terraform Drift & Blast-Radius Analyzer (`drift_guardian/state_drift.py`)**: Diffs managed Terraform resources against live Azure/AWS inventory snapshots (`IN_SYNC`, `MODIFIED_OUT_OF_BAND`, `DELETED_OUT_OF_BAND`, `UNMANAGED_SHADOW`) and traverses reverse dependency graphs (`depends_on`) to flag downstream blast radii.
2. **OPA/Rego Policy-as-Code Engine (`drift_guardian/opa_policy_engine.py`)**: Enforces Zero-Trust guardrails (no public storage buckets, minimum `TLS1_2`, zero `0.0.0.0/0` SSH/RDP ingress, KMS encryption at rest, mandatory FinOps tags) and compiles Rego modules (`package terraform.zero_trust`).
3. **GitOps Remediation Planner (`drift_guardian/remediation_planner.py`, `cli.py`)**: Classifies drift repair into targeted `AUTO_REVERT_APPLY`, blast-radius-gated `HUMAN_APPROVAL_REPAIR`, or `IMPORT_OR_PRUNE_SHADOW` commands.
4. **Shift-Left `tfplan.json` Parser & CIS Scorer (`drift_guardian/tfplan_parser.py`, `drift_guardian/cis_compliance.py`)**: Detects destructive stateful replacements (`["delete", "create"]`) before `apply` and grades compliance (`0–100%`, `A+`–`F`) against CIS Azure v2.1 & AWS v3.0 controls.
5. **Time-Bounded HMAC Waivers & PR Gate (`drift_guardian/pr_gate_and_exceptions.py`, `drift_guardian/audit_orchestrator.py`)**: Validates expiring HMAC-SHA256 policy waivers (`hmac.compare_digest`) and generates `PASS`/`WARN`/`BLOCK` GitHub Pull Request Markdown gates.

---

## 💻 Quick Start & Verification

```bash
git clone https://github.com/shrutibawase/iac-drift-policy-guardian.git
cd iac-drift-policy-guardian
pip install -r requirements.txt

# Run Drift Graph, Remediation & Shift-Left PR Audit Pipelines
python cli.py
python cli.py --audit-pr

# Execute Automated Unit & PR Audit Tests (7/7 Passing)
python -m unittest discover tests -v
```

---

## 📖 Architecture Documentation

- [Terraform Drift Graph & OPA/Rego Policy-as-Code Architecture](docs/drift-graph-and-opa-architecture.md)
- [Terraform Plan Shift-Left Audit, CIS Benchmarks & Cryptographic Waivers](docs/tfplan-cis-and-pr-governance.md)
