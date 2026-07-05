"""SDK exception hierarchy.

Kept deliberately small. Authorization checks themselves never raise into the
host application (they fail closed); these exceptions are only used during
configuration and the initial bootstrap, where loud failure is desirable.
"""
from __future__ import annotations


class RbacError(Exception):
    """Base class for all SDK errors."""


class RbacConfigError(RbacError):
    """Raised for invalid constructor configuration."""


class RbacBootstrapError(RbacError):
    """Raised when the initial cache hydration HTTP call fails."""
