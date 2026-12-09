"""Establish the remediation dependency boundary before test collection.

Pytest imports every test module before executing the first test.  Without this
bootstrap a historical module can globally select the vendored SQLGlot 28.0.0
for otherwise current tests.  This is a dependency lock, not an outcome patch.
"""

from research.remediation_v2_bootstrap import activate_dependency_lock


REMEDIATION_DEPENDENCY_STATE = activate_dependency_lock()
