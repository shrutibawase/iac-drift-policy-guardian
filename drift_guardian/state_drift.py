"""Terraform State vs Live Cloud Inventory Drift & Dependency Blast-Radius Analyzer."""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple


SECURITY_CRITICAL_ATTRIBUTES = {
    "public_network_access_enabled",
    "cidr_blocks",
    "ingress",
    "acl",
    "kms_key_id",
    "encryption",
    "min_tls_version",
    "privileged",
}


@dataclass(frozen=True)
class TerraformResource:
    """Normalized Terraform managed resource with upstream dependency edges."""

    address: str
    resource_type: str
    provider: str
    attributes: Dict[str, object]
    depends_on: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AttributeDelta:
    """Single attribute difference between desired Terraform state and live cloud config."""

    key: str
    state_value: object
    live_value: object
    security_sensitive: bool


@dataclass
class ResourceDriftRecord:
    """Drift classification and dependency blast radius for a single resource."""

    address: str
    resource_type: str
    drift_kind: str  # IN_SYNC, MODIFIED_OUT_OF_BAND, DELETED_OUT_OF_BAND, UNMANAGED_SHADOW
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    deltas: List[AttributeDelta] = field(default_factory=list)
    downstream_impacted: List[str] = field(default_factory=list)


class TerraformDriftAnalyzer:
    """Detects out-of-band cloud mutations, shadow resources, and dependency blast radii."""

    def __init__(self, ignored_keys: Tuple[str, ...] = ("last_modified", "etag")) -> None:
        self.ignored_keys = set(ignored_keys)

    @staticmethod
    def _build_reverse_dependency_map(resources: List[TerraformResource]) -> Dict[str, Set[str]]:
        rev: Dict[str, Set[str]] = {r.address: set() for r in resources}
        for res in resources:
            for dep in res.depends_on:
                rev.setdefault(dep, set()).add(res.address)
        return rev

    @staticmethod
    def _collect_downstream(start: str, rev_graph: Dict[str, Set[str]]) -> List[str]:
        visited: Set[str] = set()
        stack = list(rev_graph.get(start, ()))
        while stack:
            curr = stack.pop()
            if curr not in visited:
                visited.add(curr)
                stack.extend(rev_graph.get(curr, ()))
        return sorted(visited)

    def analyze(
        self,
        state_resources: List[TerraformResource],
        live_inventory: Dict[str, Dict[str, object]],
    ) -> Dict[str, object]:
        """Diff Terraform state resources against live cloud inventory snapshots."""
        rev_graph = self._build_reverse_dependency_map(state_resources)
        state_by_addr = {r.address: r for r in state_resources}
        records: List[ResourceDriftRecord] = []

        for res in state_resources:
            if res.address not in live_inventory:
                records.append(
                    ResourceDriftRecord(
                        address=res.address,
                        resource_type=res.resource_type,
                        drift_kind="DELETED_OUT_OF_BAND",
                        severity="CRITICAL",
                        downstream_impacted=self._collect_downstream(res.address, rev_graph),
                    )
                )
                continue

            live_attrs = live_inventory[res.address]
            all_keys = sorted((set(res.attributes.keys()) | set(live_attrs.keys())) - self.ignored_keys)
            deltas: List[AttributeDelta] = []
            for key in all_keys:
                s_val = res.attributes.get(key)
                l_val = live_attrs.get(key)
                if s_val != l_val:
                    deltas.append(
                        AttributeDelta(
                            key=key,
                            state_value=s_val,
                            live_value=l_val,
                            security_sensitive=(key in SECURITY_CRITICAL_ATTRIBUTES),
                        )
                    )

            if deltas:
                has_sec = any(d.security_sensitive for d in deltas)
                records.append(
                    ResourceDriftRecord(
                        address=res.address,
                        resource_type=res.resource_type,
                        drift_kind="MODIFIED_OUT_OF_BAND",
                        severity="CRITICAL" if has_sec else "MEDIUM",
                        deltas=deltas,
                        downstream_impacted=self._collect_downstream(res.address, rev_graph),
                    )
                )
            else:
                records.append(
                    ResourceDriftRecord(
                        address=res.address,
                        resource_type=res.resource_type,
                        drift_kind="IN_SYNC",
                        severity="LOW",
                    )
                )

        # Shadow resources present in live cloud but untracked in Terraform state
        for addr, attrs in sorted(live_inventory.items()):
            if addr not in state_by_addr:
                records.append(
                    ResourceDriftRecord(
                        address=addr,
                        resource_type=str(attrs.get("resource_type", "unknown")),
                        drift_kind="UNMANAGED_SHADOW",
                        severity="HIGH",
                    )
                )

        drifted = [r for r in records if r.drift_kind != "IN_SYNC"]
        return {
            "total_evaluated": len(records),
            "drifted_count": len(drifted),
            "critical_count": sum(1 for r in drifted if r.severity == "CRITICAL"),
            "shadow_count": sum(1 for r in drifted if r.drift_kind == "UNMANAGED_SHADOW"),
            "records": records,
        }
