"""rbac_sdk — client-side Enforcement Plane for the capabilities-driven RBAC platform."""
from __future__ import annotations

from .rbac_sdk.client import RbacClient
from .rbac_sdk.exceptions import RbacBootstrapError, RbacConfigError, RbacError
from .rbac_sdk.types import EventType, FallbackPolicy

__all__ = [
    "RbacClient",
    "RbacError",
    "RbacConfigError",
    "RbacBootstrapError",
    "EventType",
    "FallbackPolicy",
]

__version__ = "1.0.0"
