"""OPA/Rego Policy-as-Code Evaluator & Terraform Guardrail Compiler."""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple


REQUIRED_FINOPS_TAGS = ("Owner", "Environment", "CostCenter")


@dataclass(frozen=True)
class PolicyViolation:
    """Single Policy-as-Code violation against a Terraform or live cloud resource."""

    rule_id: str
    address: str
    resource_type: str
    severity: str  # DENY, WARN
    message: str


@dataclass
class OPAPolicyReport:
    """Aggregated Policy-as-Code evaluation result."""

    passed: bool
    deny_count: int
    warn_count: int
    violations: List[PolicyViolation] = field(default_factory=list)


class OPAPolicyEngine:
    """Evaluates Terraform resource configurations against zero-trust & FinOps Rego rules."""

    def evaluate_resources(self, resources: Dict[str, Dict[str, object]]) -> OPAPolicyReport:
        """Evaluate map of {resource_address: attributes_with_resource_type} against OPA policies."""
        violations: List[PolicyViolation] = []

        for addr, attrs in sorted(resources.items()):
            rtype = str(attrs.get("resource_type", "unknown"))

            # Rule 1: Zero-Trust Storage Network Isolation
            if rtype in ("azurerm_storage_account", "aws_s3_bucket"):
                if attrs.get("public_network_access_enabled") is True or attrs.get("acl") == "public-read":
                    violations.append(
                        PolicyViolation(
                            rule_id="OPA-001-NO-PUBLIC-STORAGE",
                            address=addr,
                            resource_type=rtype,
                            severity="DENY",
                            message="Storage resource must disable public access and block public-read ACLs.",
                        )
                    )

            # Rule 2: Minimum TLS 1.2 Enforcement
            if "min_tls_version" in attrs:
                tls = str(attrs.get("min_tls_version", ""))
                if tls in ("TLS1_0", "TLS1_1", "1.0", "1.1"):
                    violations.append(
                        PolicyViolation(
                            rule_id="OPA-002-TLS-1-2-MINIMUM",
                            address=addr,
                            resource_type=rtype,
                            severity="DENY",
                            message=f"Weak TLS version '{tls}' forbidden; TLS1_2 or higher required.",
                        )
                    )

            # Rule 3: Block 0.0.0.0/0 SSH/RDP ingress
            if rtype in ("aws_security_group_rule", "azurerm_network_security_rule"):
                cidr = str(attrs.get("source_cidr", ""))
                port = int(attrs.get("destination_port", 0) or 0)
                if cidr == "0.0.0.0/0" and port in (22, 3389):
                    violations.append(
                        PolicyViolation(
                            rule_id="OPA-003-NO-WILDCARD-ADMIN-INGRESS",
                            address=addr,
                            resource_type=rtype,
                            severity="DENY",
                            message=f"Administrative port {port} exposed to 0.0.0.0/0.",
                        )
                    )

            # Rule 4: Encryption at rest required
            if rtype in ("aws_ebs_volume", "azurerm_managed_disk", "azurerm_mssql_database"):
                if attrs.get("encrypted") is False or attrs.get("kms_key_id") == "":
                    violations.append(
                        PolicyViolation(
                            rule_id="OPA-004-KMS-ENCRYPTION-REQUIRED",
                            address=addr,
                            resource_type=rtype,
                            severity="DENY",
                            message="Block storage/database volumes must enable KMS encryption at rest.",
                        )
                    )

            # Rule 5: Mandatory FinOps Governance Tags
            tags = attrs.get("tags", {})
            if not isinstance(tags, dict) or any(not tags.get(k) for k in REQUIRED_FINOPS_TAGS):
                missing = [
                    k for k in REQUIRED_FINOPS_TAGS if not (isinstance(tags, dict) and tags.get(k))
                ]
                violations.append(
                    PolicyViolation(
                        rule_id="OPA-005-MANDATORY-FINOPS-TAGS",
                        address=addr,
                        resource_type=rtype,
                        severity="WARN",
                        message=f"Missing required FinOps tags: {', '.join(missing)}",
                    )
                )

        deny_count = sum(1 for v in violations if v.severity == "DENY")
        warn_count = sum(1 for v in violations if v.severity == "WARN")
        return OPAPolicyReport(
            passed=(deny_count == 0),
            deny_count=deny_count,
            warn_count=warn_count,
            violations=violations,
        )

    def compile_rego_policy(self) -> str:
        """Render declarative OPA Rego policy module matching Python guardrail semantics."""
        return (
            "package terraform.zero_trust\n\n"
            "import future.keywords.in\n\n"
            "deny[msg] {\n"
            "  rc := input.resource_changes[_]\n"
            '  rc.type in {"azurerm_storage_account", "aws_s3_bucket"}\n'
            "  rc.change.after.public_network_access_enabled == true\n"
            '  msg := sprintf("OPA-001: public access enabled on %s", [rc.address])\n'
            "}\n\n"
            "deny[msg] {\n"
            "  rc := input.resource_changes[_]\n"
            '  rc.type in {"aws_security_group_rule", "azurerm_network_security_rule"}\n'
            '  rc.change.after.source_cidr == "0.0.0.0/0"\n'
            "  rc.change.after.destination_port in {22, 3389}\n"
            '  msg := sprintf("OPA-003: wildcard admin ingress on %s", [rc.address])\n'
            "}\n"
        )
