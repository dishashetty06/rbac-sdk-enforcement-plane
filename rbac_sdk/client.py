"""Module 1 + 2: RbacClient (initialization, hydration) and the evaluation
engine (``check_access``).

Lifecycle::

    client = RbacClient(tenant_api_key=..., bootstrap_url=..., gcp_project_id=...)
    # -> _bootstrap_cache(): HTTP GET hydrates the in-memory store
    # -> background Pub/Sub listener starts and keeps it patched
    allowed = client.check_access("role_abc", "invoice:create")  # microseconds
    ...
    client.close()  # on shutdown
"""
from __future__ import annotations

import logging
from typing import Any, Iterable, Mapping, Optional

import httpx

from .exceptions import RbacBootstrapError, RbacConfigError
from .listener import PubSubSyncListener
from .store import PolicyStore
from .types import FallbackPolicy

logger = logging.getLogger("rbac_sdk.client")

DEFAULT_TOPIC_ID = "rbac-policy-updates"
TENANT_API_KEY_HEADER = "X-Tenant-API-Key"


class RbacClient:
    """Client-side RBAC enforcement engine.

    Parameters
    ----------
    tenant_api_key:
        Per-tenant key sent as ``X-Tenant-API-Key`` to the Management Plane.
    bootstrap_url:
        Full URL of the Management Plane bootstrap endpoint (e.g.
        ``https://mgmt.example.com/api/v1/bootstrap``).
    gcp_project_id:
        GCP project hosting the Pub/Sub topic.
    pubsub_topic_id:
        Topic carrying policy mutations. Defaults to ``rbac-policy-updates``.
    fallback_policy:
        ``"DENY"`` (default, fail-closed) or ``"ALLOW"``. Only consulted if an
        unexpected error is hit *inside* a check; normal "role/action unknown"
        always denies.
    tenant_id:
        Optional explicit tenant id used for the Pub/Sub subscription filter.
        If omitted, it is taken from the bootstrap response.
    auto_start:
        Start the background sync listener during construction (default True).
    enable_sync:
        Set False to run in pure bootstrap/poll-less mode (no Pub/Sub).
    raise_on_bootstrap_error:
        If True (default) a failed hydration raises; if False the client starts
        with an empty cache (which denies everything — fail-closed).
    """

    def __init__(
        self,
        tenant_api_key: str,
        bootstrap_url: str,
        gcp_project_id: str,
        pubsub_topic_id: str = DEFAULT_TOPIC_ID,
        fallback_policy: str = FallbackPolicy.DENY,
        *,
        tenant_id: Optional[str] = None,
        auto_start: bool = True,
        enable_sync: bool = True,
        raise_on_bootstrap_error: bool = True,
        http_timeout: float = 10.0,
    ) -> None:
        if not tenant_api_key:
            raise RbacConfigError("tenant_api_key is required.")
        if not bootstrap_url:
            raise RbacConfigError("bootstrap_url is required.")
        if not gcp_project_id:
            raise RbacConfigError("gcp_project_id is required.")

        normalized_fallback = (fallback_policy or "").strip().upper()
        if normalized_fallback not in FallbackPolicy.VALID:
            raise RbacConfigError(
                f"fallback_policy must be one of {sorted(FallbackPolicy.VALID)}."
            )

        self._tenant_api_key = tenant_api_key
        self._bootstrap_url = bootstrap_url
        self._gcp_project_id = gcp_project_id
        self._pubsub_topic_id = pubsub_topic_id
        self._fallback_policy = normalized_fallback
        self._http_timeout = http_timeout
        self._enable_sync = enable_sync

        self._store = PolicyStore()
        self._tenant_id: Optional[str] = tenant_id
        self._listener: Optional[PubSubSyncListener] = None

        # ---- Module 1: hydrate ----
        try:
            self._bootstrap_cache()
        except RbacBootstrapError:
            if raise_on_bootstrap_error:
                raise
            logger.error(
                "Bootstrap hydration failed; starting with empty cache "
                "(all checks will DENY until sync recovers)."
            )

        # ---- Module 3: start background sync ----
        if self._enable_sync and self._tenant_id:
            self._listener = PubSubSyncListener(
                store=self._store,
                gcp_project_id=self._gcp_project_id,
                topic_id=self._pubsub_topic_id,
                tenant_id=self._tenant_id,
            )
            if auto_start:
                self._listener.start()
        elif self._enable_sync and not self._tenant_id:
            logger.error(
                "tenant_id could not be resolved; live sync DISABLED to avoid "
                "cross-tenant message exposure. Cache is read-only."
            )

    # ------------------------------------------------------------------ #
    # Module 1: cache hydration
    # ------------------------------------------------------------------ #
    def _bootstrap_cache(self) -> None:
        """Hydrate the in-memory store from the Management Plane over HTTP."""
        headers = {
            TENANT_API_KEY_HEADER: self._tenant_api_key,
            "Accept": "application/json",
        }
        try:
            with httpx.Client(timeout=self._http_timeout) as http:
                response = http.get(self._bootstrap_url, headers=headers)
            response.raise_for_status()
            payload = response.json()
        except httpx.HTTPStatusError as exc:
            raise RbacBootstrapError(
                f"Bootstrap returned HTTP {exc.response.status_code} from "
                f"{self._bootstrap_url}."
            ) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise RbacBootstrapError(
                f"Bootstrap request to {self._bootstrap_url} failed: {exc}"
            ) from exc

        role_map = self._parse_bootstrap_payload(payload)
        self._store.replace_all(role_map)
        logger.info(
            "Hydrated RBAC cache: tenant=%s roles=%d",
            self._tenant_id,
            self._store.role_count(),
        )

    def _parse_bootstrap_payload(self, payload: Any) -> dict[str, Iterable[str]]:
        """Accept either the dedicated bootstrap shape or a raw role list.

        Dedicated endpoint:
            {"tenant_id": "...", "roles": {"role_id": ["cap", ...], ...}}
        Raw ``GET /roles`` list:
            [{"role_id": "...", "capabilities": ["cap", ...]}, ...]
        """
        role_map: dict[str, Iterable[str]] = {}

        if isinstance(payload, Mapping):
            # Learn our tenant_id from the snapshot if not explicitly configured.
            if not self._tenant_id and payload.get("tenant_id"):
                self._tenant_id = str(payload["tenant_id"])
            roles = payload.get("roles", {})
            if isinstance(roles, Mapping):
                for role_id, caps in roles.items():
                    role_map[str(role_id)] = list(caps or [])
            elif isinstance(roles, list):
                role_map.update(self._roles_from_list(roles))
        elif isinstance(payload, list):
            role_map.update(self._roles_from_list(payload))
        else:
            raise RbacBootstrapError("Unrecognized bootstrap payload shape.")

        return role_map

    @staticmethod
    def _roles_from_list(items: list) -> dict[str, Iterable[str]]:
        out: dict[str, Iterable[str]] = {}
        for item in items:
            if isinstance(item, Mapping) and item.get("role_id") is not None:
                out[str(item["role_id"])] = list(item.get("capabilities") or [])
        return out

    # ------------------------------------------------------------------ #
    # Module 2: evaluation engine (hot path)
    # ------------------------------------------------------------------ #
    def check_access(self, role: str, action: str) -> bool:
        """Return True iff ``role`` explicitly grants ``action``.

        Thread-safe, non-blocking, O(1). Fail-closed: empty/malformed input,
        unknown roles, and unknown actions all return False. Any unexpected
        internal error returns the configured fallback (DENY by default).
        """
        try:
            if not isinstance(role, str) or not isinstance(action, str):
                return False
            role = role.strip()
            action = action.strip()
            if not role or not action:
                return False
            return self._store.has_capability(role, action)
        except Exception as exc:  # noqa: BLE001 - never leak into the host
            logger.error("check_access internal error (failing closed-ish): %r", exc)
            return self._fallback_allows()

    def _fallback_allows(self) -> bool:
        return self._fallback_policy == FallbackPolicy.ALLOW

    # ------------------------------------------------------------------ #
    # Introspection / lifecycle
    # ------------------------------------------------------------------ #
    @property
    def tenant_id(self) -> Optional[str]:
        return self._tenant_id

    @property
    def is_synced(self) -> bool:
        """True when the background listener has a live Pub/Sub connection."""
        return bool(self._listener and self._listener.connected)

    @property
    def is_hydrated(self) -> bool:
        return self._store.hydrated

    def snapshot(self) -> dict[str, set[str]]:
        return self._store.snapshot()

    def refresh(self) -> None:
        """Force a re-hydration from the Management Plane (e.g. manual resync)."""
        self._bootstrap_cache()

    def close(self) -> None:
        if self._listener is not None:
            self._listener.stop()
            self._listener = None

    def __enter__(self) -> "RbacClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
