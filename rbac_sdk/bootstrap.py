"""Bootstrap endpoint for the Enforcement Plane SDK.

Returns the flattened, tenant-scoped policy snapshot an ``RbacClient`` hydrates
its in-memory cache from at boot. The shape is intentionally minimal — just the
role -> capability map plus the resolved ``tenant_id`` the SDK uses for its
Pub/Sub subscription filter.

    GET /api/v1/bootstrap
    {
      "tenant_id": "tenant_abc_123",
      "topic_id": "rbac-policy-updates",
      "roles": {
        "role_mgr": ["invoice:create", "invoice:view"],
        "role_ro":  ["invoice:view"]
      }
    }
"""
from __future__ import annotations

from fastapi import APIRouter

from app.config import settings
from app.db.repositories import RoleRepository
from app.dependencies.tenant import TenantCtx

router = APIRouter(prefix="/bootstrap", tags=["bootstrap"])


@router.get("")
async def bootstrap_snapshot(tenant_id: TenantCtx) -> dict:
    roles = await RoleRepository().list(tenant_id)
    return {
        "tenant_id": tenant_id,
        "topic_id": settings.pubsub_topic_id,
        "roles": {role.role_id: role.capabilities for role in roles},
    }
