"""Pre-release v2 product-core primitives.

The package is intentionally independent from the HTTP shell.  It provides
strict local registration, typed detection, live-scan commitments, and
receipt-backed downstream-impact comparison without changing P0 authority.
"""

from .typed_detection import DetectionResult, DetectionState, classify_detection
from .registration import (
    CatalogValidationError,
    ConnectorRegistration,
    ContractDefinition,
    LiveScanResult,
    PlanValidationError,
    ReferenceValidationError,
    SelectPlan,
    approve_reference,
    live_scan,
    load_allowlisted_registration,
    validate_catalog,
    validate_contract_definition,
    validate_public_registration_request,
    validate_reference_record,
    validate_select_plan,
)
from .impact import (
    ImpactEvidenceError,
    ReportMeasurementSpec,
    measure_downstream_impact,
)

__all__ = [
    "CatalogValidationError",
    "ConnectorRegistration",
    "ContractDefinition",
    "DetectionResult",
    "DetectionState",
    "ImpactEvidenceError",
    "LiveScanResult",
    "PlanValidationError",
    "ReferenceValidationError",
    "ReportMeasurementSpec",
    "SelectPlan",
    "approve_reference",
    "classify_detection",
    "live_scan",
    "load_allowlisted_registration",
    "measure_downstream_impact",
    "validate_catalog",
    "validate_contract_definition",
    "validate_public_registration_request",
    "validate_reference_record",
    "validate_select_plan",
]
