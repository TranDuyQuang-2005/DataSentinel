"""Minimal package marker for a role-scoped image.

The full package initializer imports broker/compiler symbols.  Runtime and
evaluator images intentionally expose only their allowlisted modules, so they
use this empty marker instead of widening the image inventory.
"""

__all__: list[str] = []
