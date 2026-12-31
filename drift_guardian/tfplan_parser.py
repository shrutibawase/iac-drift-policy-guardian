"""Terraform tfplan.json Parser & Destructive Replacement Risk Detector."""

from dataclasses import dataclass
from typing import Dict, List


STATEFUL_TYPES = {
    "azurerm_mssql_database",
    "azurerm_postgresql_flexible_server",
    "azurerm_storage_account",
    "azurerm_key_vault",
    "aws_db_instance",
    "aws_s3_bucket",
    "aws_kms_key",
}


@dataclass(frozen=True)
class PlannedResourceChange:
    """Normalized resource_changes entry from terraform show -json tfplan."""

    address: str
    resource_type: str
    actions: tuple
    is_destructive: bool
    is_stateful_replacement: bool
    after_attributes: Dict[str, object]


class TerraformPlanParser:
    """Parses terraform show -json plan files into OPA-ready resource maps & risk flags."""

    def parse_plan_json(self, tfplan: Dict[str, object]) -> Dict[str, object]:
        """Parse tfplan resource_changes and identify destructive deletes or replacements."""
        raw_changes = tfplan.get("resource_changes", [])
        if not isinstance(raw_changes, list):
            raise ValueError("Invalid tfplan.json: 'resource_changes' must be a list")

        changes: List[PlannedResourceChange] = []
        opa_resource_map: Dict[str, Dict[str, object]] = {}
        destructive_addresses: List[str] = []

        for item in raw_changes:
            if not isinstance(item, dict):
                continue
            addr = str(item.get("address", "")).strip()
            rtype = str(item.get("type", "unknown")).strip()
            change_obj = item.get("change", {})
            if not addr or not isinstance(change_obj, dict):
                continue

            actions = tuple(str(a) for a in change_obj.get("actions", []))
            if actions == ("no-op",):
                continue

            is_delete = "delete" in actions
            is_stateful_replace = is_delete and (rtype in STATEFUL_TYPES)
            if is_delete:
                destructive_addresses.append(addr)

            after_raw = change_obj.get("after")
            after_attrs: Dict[str, object] = dict(after_raw) if isinstance(after_raw, dict) else {}
            if after_attrs or not is_delete:
                opa_resource_map[addr] = {**after_attrs, "resource_type": rtype}

            changes.append(
                PlannedResourceChange(
                    address=addr,
                    resource_type=rtype,
                    actions=actions,
                    is_destructive=is_delete,
                    is_stateful_replacement=is_stateful_replace,
                    after_attributes=after_attrs,
                )
            )

        return {
            "total_changes": len(changes),
            "destructive_count": len(destructive_addresses),
            "destructive_addresses": destructive_addresses,
            "stateful_replacements": [c.address for c in changes if c.is_stateful_replacement],
            "changes": changes,
            "opa_resources": opa_resource_map,
        }
