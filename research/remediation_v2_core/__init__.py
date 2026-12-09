"""Bounded core remediation for typed SQL lineage and R3 admission.

The package consumes public SQL, public contracts and explicitly supplied
evidence only.  It deliberately does not import generators, evaluators,
private worlds, labels or model code.
"""

from .capability import build_capability_manifest, build_fault_family_matrix
from .contracts import ContractValidationError, validate_contract
from .dependency import DependencyInput, audit_dependencies
from .ir import TypedQueryIR, build_typed_ir
from .r3 import R3Policy, assess_capacity_plan, assess_r3

__all__ = [
    "ContractValidationError",
    "DependencyInput",
    "R3Policy",
    "TypedQueryIR",
    "assess_capacity_plan",
    "assess_r3",
    "audit_dependencies",
    "build_capability_manifest",
    "build_fault_family_matrix",
    "build_typed_ir",
    "validate_contract",
]
