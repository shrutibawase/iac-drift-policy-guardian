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

---

## 💻 Quick Start & Verification

```bash
git clone https://github.com/shrutibawase/iac-drift-policy-guardian.git
cd iac-drift-policy-guardian
pip install -r requirements.txt

# Run Drift Graph, OPA Policy & Remediation Planning Simulation
python cli.py
python cli.py --json

# Execute Automated Unit & OPA Policy Tests (3/3 Passing)
python -m unittest discover tests -v
```

---

## 📖 Architecture Documentation

- [Terraform Drift Graph & OPA/Rego Policy-as-Code Architecture](docs/drift-graph-and-opa-architecture.md)
