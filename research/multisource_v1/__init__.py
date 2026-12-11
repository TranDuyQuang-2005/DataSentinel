"""Versioned multi-source execution boundaries for the canonical BCRV engine."""

from .adapters import (
    ConnectorCapabilities,
    DuckDBExecutionAdapter,
    ExecutionResult,
    ParquetRegistration,
    PostgresExecutionAdapter,
)
from .broker import MultiSourceBCRVBroker

__all__ = [
    "ConnectorCapabilities",
    "DuckDBExecutionAdapter",
    "ExecutionResult",
    "MultiSourceBCRVBroker",
    "ParquetRegistration",
    "PostgresExecutionAdapter",
]
