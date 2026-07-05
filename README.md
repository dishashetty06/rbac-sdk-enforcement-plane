# rbac-sdk — Enforcement Plane

Client-side SDK for the capabilities-driven, multi-tenant RBAC platform. Import
it into a backend (FastAPI/Flask/Django) to authorize requests **in-memory in
microseconds** — no network call on the hot path. It hydrates from the
Management Plane at boot and stays current by consuming policy mutations off
Google Cloud Pub/Sub.

## Install

```bash
pip install rbac-sdk        # from your package index
# local dev:
pip install -e .[test]
```

## Quick start

```python
from rbac_sdk import RbacClient

client = RbacClient(
    tenant_api_key="…",                                  # X-Tenant-API-Key
    bootstrap_url="https://mgmt.example/api/v1/bootstrap",
    gcp_project_id="your-project",
    pubsub_topic_id="rbac-policy-updates",               # default
    fallback_policy="DENY",                              # default, fail-closed
)

if client.check_access("role_mgr", "invoice:create"):
    ...  # allowed

client.close()  # on shutdown — stops the listener, deletes its subscription
```

`check_access(role, action)` takes a **role_id** (the stable identifier the
Management Plane uses in its events) and a capability `action` string. Your app
maps an authenticated user to their `role_id` from a verified session/JWT claim;
see `examples/consumer_app.py` for a FastAPI middleware pattern.

## How it maps to the four modules

| Module                 | File                                               | What it does                                                                                                                    |
| ---------------------- | -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| 1 — Init & hydration   | `rbac_sdk/client.py` + `store.py`                  | `RbacClient` validates config, `_bootstrap_cache()` does the `X-Tenant-API-Key` HTTP GET and loads `dict[str, frozenset[str]]`. |
| 2 — Evaluation engine  | `rbac_sdk/client.py` (`check_access`) + `store.py` | Lock-free, O(1), fail-closed lookup.                                                                                            |
| 3 — Pub/Sub sync       | `rbac_sdk/listener.py`                             | Daemon thread, filtered subscription, delta patch handler (`ROLE_CREATED/UPDATED` upsert, `ROLE_DELETED` drop).                 |
| 4 — Resilience & tests | `rbac_sdk/listener.py` + `tests/`                  | Exponential backoff + jitter, graceful stale mode, mocked pytest suite.                                                         |

## Design guarantees

- **Zero-network-latency reads.** The store is copy-on-write: writers swap a new
  map under a lock; readers take the current reference (atomic under the GIL) and
  do one dict + frozenset membership test. Readers never lock, so concurrent
  `check_access` calls never contend.
- **Fail-closed.** Empty/malformed input, unknown role, unknown action → `False`.
  Even an unexpected internal error returns the fallback (`DENY` by default).
- **Tenant isolation.** The Pub/Sub subscription is created with the server-side
  filter `attributes.tenant_id = "<id>"`; the callback re-checks the attribute as
  defense-in-depth and discards anything not addressed to this tenant.
- **Graceful stale mode.** On a Pub/Sub disconnect the listener logs a structured
  warning to stderr, keeps the last validated cache, and reconnects with backoff.
  Authorization keeps working throughout.

## Contract with the Management Plane

The two halves are wire-compatible by construction:

| Concern            | Value                                                                       |
| ------------------ | --------------------------------------------------------------------------- |
| Auth header        | `X-Tenant-API-Key`                                                          |
| Bootstrap endpoint | `GET /api/v1/bootstrap` → `{tenant_id, topic_id, roles: {role_id: [caps]}}` |
| Pub/Sub topic      | `rbac-policy-updates`                                                       |
| Message attributes | `tenant_id`, `event_type` (used for the subscription filter)                |
| Message body       | `{event_id, tenant_id, event_type, timestamp, data}`                        |
| Role event `data`  | `{role_id, action, capabilities[]}`                                         |

The SDK also accepts the raw `GET /api/v1/roles` list shape as a bootstrap
fallback, so it works even if the dedicated endpoint isn't deployed.

## Running the integrated platform locally

1. Start the **Management Plane** (the sibling package): `uvicorn app.main:app`,
   pointed at the Firestore + Pub/Sub emulators or a real project. Create the
   `rbac-policy-updates` topic and seed a tenant + API key.
2. Start a **consumer app** that uses this SDK:

   ```bash
   export RBAC_TENANT_API_KEY=demo-key-please-rotate
   export RBAC_BOOTSTRAP_URL=http://localhost:8000/api/v1/bootstrap
   export GCP_PROJECT_ID=your-project
   uvicorn examples.consumer_app:app --port 9000
   ```

3. Mutate a role via the Management Plane (`PUT /api/v1/roles/{id}`). The change
   is published to Pub/Sub and patched into the consumer's cache within the
   stream's delivery latency — visible immediately on the next `check_access`.

## Notes

- One `RbacClient` per process; it is thread-safe and shared across workers.
- Each instance creates its **own** filtered subscription (so every instance
  receives every mutation) with a TTL expiration policy, and deletes it on
  `close()`. Abandoned subscriptions self-expire.
- `enable_sync=False` runs in bootstrap-only mode; `refresh()` re-hydrates on
  demand if you prefer polling over streaming.
