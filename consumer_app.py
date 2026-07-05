"""Example: a consumer FastAPI application using the RBAC SDK.

This is the "integrated application" view — a downstream backend that imports
``rbac_sdk``, hydrates from the Management Plane at startup, stays in sync over
Pub/Sub, and enforces capabilities on its routes in microseconds.

Run (with the Management Plane reachable and GCP creds configured):

    export RBAC_TENANT_API_KEY=demo-key-please-rotate
    export RBAC_BOOTSTRAP_URL=http://localhost:8000/api/v1/bootstrap
    export GCP_PROJECT_ID=your-project
    uvicorn examples.consumer_app:app --port 9000
"""
from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, status

from rbac_sdk import RbacClient

# A single SDK instance is shared across all requests/threads (it is thread-safe).
_rbac: RbacClient | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _rbac
    _rbac = RbacClient(
        tenant_api_key=os.environ["RBAC_TENANT_API_KEY"],
        bootstrap_url=os.environ["RBAC_BOOTSTRAP_URL"],
        gcp_project_id=os.environ["GCP_PROJECT_ID"],
        # pubsub_topic_id defaults to "rbac-policy-updates"
        # fallback_policy defaults to "DENY"
    )
    yield
    _rbac.close()


app = FastAPI(lifespan=lifespan)


def rbac() -> RbacClient:
    assert _rbac is not None
    return _rbac


def require(action: str):
    """Dependency factory: enforce that the caller's role grants ``action``.

    In a real app the caller's ``role_id`` comes from a verified session/JWT
    claim. Here we read it from a header for illustration.
    """

    def _dep(
        x_role_id: str = Header(..., alias="X-Role-Id"),
        client: RbacClient = Depends(rbac),
    ) -> None:
        if not client.check_access(x_role_id, action):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{x_role_id}' lacks capability '{action}'.",
            )

    return _dep


@app.post("/invoices", dependencies=[Depends(require("invoice:create"))])
async def create_invoice() -> dict:
    return {"status": "created"}


@app.get("/invoices", dependencies=[Depends(require("invoice:view"))])
async def list_invoices() -> dict:
    return {"invoices": []}


@app.get("/_rbac/health")
async def rbac_health(client: RbacClient = Depends(rbac)) -> dict:
    return {
        "tenant_id": client.tenant_id,
        "hydrated": client.is_hydrated,
        "live_sync": client.is_synced,
        "roles_cached": len(client.snapshot()),
    }
